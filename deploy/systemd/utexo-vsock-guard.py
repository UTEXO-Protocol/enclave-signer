#!/usr/bin/python3 -I
"""Let only the processes in utexo.slice open an AF_VSOCK socket.

`load` attaches a BPF LSM program to the socket_create hook. For an AF_VSOCK
socket that a process asks for, the program returns EPERM unless the cgroup of
the process is utexo.slice or a cgroup under it. The kernel's own sockets and
the other address families pass. A process keeps a vsock socket that it opened
before the program, so `load` attaches a first program only at boot, before the
services start. When the program is attached already, `load` changes in place
the cgroup that it allows, or replaces a program of another version. `check`
exits 1 unless the program is attached, allows the current utexo.slice cgroup,
and is the only vsock guard that is attached. Both commands need root.
The program stays attached until reboot, or until root removes its pin
/sys/fs/bpf/utexo-vsock/boot-link. Root can also move any process into utexo.slice.
"""
import ctypes
import errno
import os
import struct
import subprocess
import sys
import time

SLICE = '/sys/fs/cgroup/utexo.slice'
# The depth of SLICE under the cgroup2 root.
SLICE_LEVEL = 1
PIN_DIR = '/sys/fs/bpf/utexo-vsock'
# The one pin. A first guard gets it only at boot. The map of the guard is the
# map of the linked program.
LINK_PIN = PIN_DIR + '/boot-link'
LSM_LIST = '/sys/kernel/security/lsm'
VMLINUX_BTF = '/sys/kernel/btf/vmlinux'
HOOK = 'bpf_lsm_socket_create'
NAME = b'utexo_vsock'
# The kernel lists a link before it can be opened, and frees a link in the
# background after its last reference goes. check scans the links again while
# one is in transition: at most LINK_SCANS times, LINK_SCAN_PAUSE seconds apart.
LINK_SCANS, LINK_SCAN_PAUSE = 50, 0.1
# The longest wait for an answer of systemctl, in seconds.
SYSTEMCTL_TIMEOUT = 30

# Linux UAPI values: linux/socket.h, linux/bpf.h and linux/btf.h.
AF_VSOCK = 40
EPERM = 1
BPF_MAP_CREATE = 0
BPF_MAP_LOOKUP_ELEM = 1
BPF_MAP_UPDATE_ELEM = 2
BPF_MAP_DELETE_ELEM = 3
BPF_MAP_GET_NEXT_KEY = 4
BPF_PROG_LOAD = 5
BPF_OBJ_PIN = 6
BPF_OBJ_GET = 7
BPF_PROG_GET_FD_BY_ID = 13
BPF_MAP_GET_FD_BY_ID = 14
BPF_OBJ_GET_INFO_BY_FD = 15
BPF_RAW_TRACEPOINT_OPEN = 17
BPF_LINK_CREATE = 28
BPF_LINK_GET_FD_BY_ID = 30
BPF_LINK_GET_NEXT_ID = 31
BPF_MAP_TYPE_HASH = 1
BPF_PROG_TYPE_LSM = 29
BPF_LSM_MAC = 27
BPF_LINK_TYPE_TRACING = 2
BPF_FUNC_MAP_LOOKUP_ELEM = 1
BPF_FUNC_GET_CURRENT_ANCESTOR_CGROUP_ID = 123
BPF_PSEUDO_MAP_FD = 1
BTF_MAGIC = 0xEB9F
BTF_KIND_FUNC = 12
# Bytes after struct btf_type for each kind up to BTF_KIND_ENUM64: a fixed
# part, and a part for each of vlen members.
BTF_KIND_FIXED = {1: 4, 3: 12, 14: 4, 17: 4}
BTF_KIND_MEMBER = {4: 12, 5: 12, 6: 8, 13: 8, 15: 12, 19: 12}
BTF_KIND_LAST = 19
SYS_BPF = {'x86_64': 321, 'aarch64': 280}

u32, u64 = ctypes.c_uint32, ctypes.c_uint64
# The map that the program reads: a hash of cgroup IDs, with the cgroup of
# utexo.slice as its only key.
MAP_TYPE, MAP_ENTRIES = BPF_MAP_TYPE_HASH, 1
MAP_KEY, MAP_VALUE = u64, ctypes.c_uint8


class GuardError(Exception):
    pass


class MapCreateAttr(ctypes.Structure):
    _fields_ = [('map_type', u32), ('key_size', u32), ('value_size', u32),
                ('max_entries', u32), ('map_flags', u32), ('inner_map_fd', u32),
                ('numa_node', u32), ('map_name', ctypes.c_char * 16)]


class MapElemAttr(ctypes.Structure):
    _fields_ = [('map_fd', u32), ('key', u64), ('value', u64), ('flags', u64)]


class ProgLoadAttr(ctypes.Structure):
    _fields_ = [('prog_type', u32), ('insn_cnt', u32), ('insns', u64), ('license', u64),
                ('log_level', u32), ('log_size', u32), ('log_buf', u64),
                ('kern_version', u32), ('prog_flags', u32), ('prog_name', ctypes.c_char * 16),
                ('prog_ifindex', u32), ('expected_attach_type', u32), ('prog_btf_fd', u32),
                ('func_info_rec_size', u32), ('func_info', u64), ('func_info_cnt', u32),
                ('line_info_rec_size', u32), ('line_info', u64), ('line_info_cnt', u32),
                ('attach_btf_id', u32), ('attach_btf_obj_fd', u32)]


class ObjAttr(ctypes.Structure):
    _fields_ = [('pathname', u64), ('bpf_fd', u32), ('file_flags', u32)]


class LinkCreateAttr(ctypes.Structure):
    _fields_ = [('prog_fd', u32), ('target_fd', u32), ('attach_type', u32), ('flags', u32)]


class RawTracepointAttr(ctypes.Structure):
    _fields_ = [('name', u64), ('prog_fd', u32)]


class IdAttr(ctypes.Structure):
    _fields_ = [('id', u32), ('next_id', u32), ('open_flags', u32)]


class InfoAttr(ctypes.Structure):
    _fields_ = [('bpf_fd', u32), ('info_len', u32), ('info', u64)]


class LinkInfo(ctypes.Structure):
    # struct bpf_link_info up to the tracing member of its union.
    _fields_ = [('type', u32), ('id', u32), ('prog_id', u32), ('_pad', u32),
                ('attach_type', u32), ('target_obj_id', u32), ('target_btf_id', u32)]


class ProgInfo(ctypes.Structure):
    # struct bpf_prog_info up to its name.
    _fields_ = [('type', u32), ('id', u32), ('tag', ctypes.c_uint8 * 8),
                ('jited_prog_len', u32), ('xlated_prog_len', u32),
                ('jited_prog_insns', u64), ('xlated_prog_insns', u64), ('load_time', u64),
                ('created_by_uid', u32), ('nr_map_ids', u32), ('map_ids', u64),
                ('name', ctypes.c_char * 16)]


class MapInfo(ctypes.Structure):
    # struct bpf_map_info up to its name.
    _fields_ = [('type', u32), ('id', u32), ('key_size', u32), ('value_size', u32),
                ('max_entries', u32), ('map_flags', u32), ('name', ctypes.c_char * 16)]


def insn(code, dst=0, src=0, off=0, imm=0):
    return struct.pack('<BBhi', code, src << 4 | dst, off, imm)


def program(map_fd):
    """The socket_create program. Each argument of the hook (family, type,
    protocol, kern) fills one 64-bit slot of the context."""
    return b''.join([
        insn(0x79, 2, 1, 0),                        # r2 = family
        insn(0x56, 2, off=13, imm=AF_VSOCK),        # if (u32)r2 != AF_VSOCK goto allow
        insn(0x79, 2, 1, 24),                       # r2 = kern
        insn(0x56, 2, off=11, imm=0),               # if (u32)r2 != 0 goto allow
        insn(0xb7, 1, imm=SLICE_LEVEL),             # r1 = SLICE_LEVEL
        insn(0x85, imm=BPF_FUNC_GET_CURRENT_ANCESTOR_CGROUP_ID),
        insn(0x7b, 10, 0, -8),                      # *(u64 *)(r10 - 8) = r0
        insn(0x18, 1, BPF_PSEUDO_MAP_FD, imm=map_fd), insn(0),
        insn(0xbf, 2, 10),                          # r2 = r10
        insn(0x07, 2, imm=-8),                      # r2 += -8
        insn(0x85, imm=BPF_FUNC_MAP_LOOKUP_ELEM),
        insn(0x55, 0, off=2, imm=0),                # if r0 != 0 goto allow
        insn(0xb7, 0, imm=-EPERM),
        insn(0x95),
        insn(0xb7, 0, imm=0),                       # allow: r0 = 0
        insn(0x95),
    ])


def btf_func_id(data, name):
    """The type ID of the BTF function `name` in a BTF blob."""
    if len(data) < 24:
        raise GuardError('kernel BTF is too short')
    magic, _, _, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from('<HBBIIIII', data)
    if magic != BTF_MAGIC:
        raise GuardError('kernel BTF has no little-endian BTF header')
    strings = data[hdr_len + str_off:hdr_len + str_off + str_len]
    # The string section starts with an empty string, so every name follows a NUL.
    found = strings.find(b'\0' + name.encode() + b'\0')
    if found < 0:
        raise GuardError(f'kernel BTF has no {name}')
    name_off = found + 1
    pos, end, type_id = hdr_len + type_off, hdr_len + type_off + type_len, 1
    while pos + 12 <= end:
        type_name, info = struct.unpack_from('<II', data, pos)
        kind, vlen = info >> 24 & 0x1f, info & 0xffff
        if not 1 <= kind <= BTF_KIND_LAST:
            raise GuardError(f'kernel BTF has type kind {kind}, which this script cannot read')
        if kind == BTF_KIND_FUNC and type_name == name_off:
            return type_id
        pos += 12 + BTF_KIND_FIXED.get(kind, 0) + BTF_KIND_MEMBER.get(kind, 0) * vlen
        type_id += 1
    raise GuardError(f'kernel BTF has no function {name}')


def bpf(cmd, attr):
    number = SYS_BPF.get(os.uname().machine)
    if number is None:
        raise GuardError(f'no bpf system call number for {os.uname().machine}')
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    result = libc.syscall(ctypes.c_long(number), ctypes.c_int(cmd), ctypes.byref(attr),
                          ctypes.c_uint(ctypes.sizeof(attr)))
    if result < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return result


def obj_info(fd, info):
    bpf(BPF_OBJ_GET_INFO_BY_FD, InfoAttr(bpf_fd=fd, info_len=ctypes.sizeof(info),
                                         info=ctypes.addressof(info)))
    return info


def obj_get(path):
    name = ctypes.create_string_buffer(path.encode())
    try:
        return bpf(BPF_OBJ_GET, ObjAttr(pathname=ctypes.addressof(name)))
    except FileNotFoundError:
        raise GuardError(f'no pin at {path}: utexo-vsock-guard.service has not loaded the guard') from None


def staged(path):
    """The name that pin() gives a new pin before it renames it over path."""
    return path + '-staged'


def remove_pin(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def pin(fd, path):
    """Pin under another name, then rename it over the old pin, so the path
    always names a pin. bpffs refuses a name with a dot."""
    remove_pin(staged(path))
    name = ctypes.create_string_buffer(staged(path).encode())
    bpf(BPF_OBJ_PIN, ObjAttr(pathname=ctypes.addressof(name), bpf_fd=fd))
    os.replace(staged(path), path)


def require_bpf_lsm():
    try:
        with open(LSM_LIST) as f:
            active = f.read().strip()
    except OSError as e:
        raise GuardError(f'cannot read {LSM_LIST}: {e.strerror}') from None
    if 'bpf' not in active.split(','):
        raise GuardError(f'the kernel runs no BPF LSM (active: {active}). Add bpf to the lsm= '
                         'kernel parameter and reboot (docs/operations.md)')


def booting():
    """Whether systemd is in its early boot, before basic.target. The guard unit
    runs then, before sysinit.target and the services."""
    try:
        state = subprocess.run(['systemctl', 'is-system-running'], capture_output=True, text=True,
                               timeout=SYSTEMCTL_TIMEOUT).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return False
    return state == 'initializing'


def slice_cgroup_id():
    if not os.path.exists('/sys/fs/cgroup/cgroup.controllers'):
        raise GuardError('/sys/fs/cgroup is not a cgroup2 hierarchy')
    try:
        # On a 64-bit kernel the cgroup ID is the inode number of its directory.
        return os.stat(SLICE).st_ino
    except FileNotFoundError:
        raise GuardError(f'{SLICE} does not exist: utexo.slice has no unit') from None


def hook_btf_id():
    try:
        with open(VMLINUX_BTF, 'rb') as f:
            return btf_func_id(f.read(), HOOK)
    except OSError as e:
        raise GuardError(f'cannot read {VMLINUX_BTF}: {e.strerror}') from None


def load_program(map_fd, hook):
    """Load the program for the map, without attaching it."""
    code = ctypes.create_string_buffer(program(map_fd))
    license = ctypes.create_string_buffer(b'GPL')
    attr = ProgLoadAttr(prog_type=BPF_PROG_TYPE_LSM, insn_cnt=len(code.raw) // 8,
                        insns=ctypes.addressof(code), license=ctypes.addressof(license),
                        prog_name=NAME, expected_attach_type=BPF_LSM_MAC, attach_btf_id=hook)
    try:
        return bpf(BPF_PROG_LOAD, attr)
    except OSError as e:
        # Load again with a verifier log, to say why the kernel refused it.
        log = ctypes.create_string_buffer(1 << 16)
        attr.log_level, attr.log_size, attr.log_buf = 1, len(log), ctypes.addressof(log)
        try:
            bpf(BPF_PROG_LOAD, attr)
        except OSError:
            pass
        raise GuardError(f'the kernel refused the program ({e.strerror}): '
                         + log.value.decode(errors='replace').strip()) from None


def program_tag(map_fd, hook):
    """The tag of the program of this script. The kernel computes a tag from the
    instructions without the map descriptor, so the map does not change it."""
    return bytes(obj_info(load_program(map_fd, hook), ProgInfo()).tag)


def attached_guard(hook):
    """The ID of the link at LINK_PIN, the tag of its program and a descriptor of
    its map. GuardError unless the link attaches a guard program to the hook, and
    that program reads one map with the type, sizes and name of the guard map."""
    link = obj_info(obj_get(LINK_PIN), LinkInfo())
    if (link.type, link.attach_type, link.target_btf_id) != (BPF_LINK_TYPE_TRACING, BPF_LSM_MAC, hook):
        raise GuardError(f'{LINK_PIN} is not attached to {HOOK}')
    map_id = u32()
    prog = obj_info(bpf(BPF_PROG_GET_FD_BY_ID, IdAttr(id=link.prog_id)),
                    ProgInfo(nr_map_ids=1, map_ids=ctypes.addressof(map_id)))
    if (prog.type, prog.name, prog.nr_map_ids) != (BPF_PROG_TYPE_LSM, NAME, 1):
        raise GuardError(f'the program of {LINK_PIN} is not a vsock guard')
    map_fd = bpf(BPF_MAP_GET_FD_BY_ID, IdAttr(id=map_id.value))
    info = obj_info(map_fd, MapInfo())
    if ((info.type, info.key_size, info.value_size, info.max_entries, info.name)
            != (MAP_TYPE, ctypes.sizeof(MAP_KEY), ctypes.sizeof(MAP_VALUE), MAP_ENTRIES, NAME)):
        raise GuardError(f'the map of {LINK_PIN} is not a vsock guard map')
    return link.id, bytes(prog.tag), map_fd


def scan_guard_links(hook):
    """The IDs of the links that attach a program with the guard name to the hook,
    or None when the kernel lists a link that it cannot open: EAGAIN before the
    link is ready, ENOENT while the kernel frees it."""
    found, attr = [], IdAttr()
    while True:
        try:
            bpf(BPF_LINK_GET_NEXT_ID, attr)
        except FileNotFoundError:
            return found
        attr = IdAttr(id=attr.next_id)
        try:
            link_fd = bpf(BPF_LINK_GET_FD_BY_ID, IdAttr(id=attr.id))
        except OSError as e:
            if e.errno in (errno.EAGAIN, errno.ENOENT):
                return None
            raise
        link = obj_info(link_fd, LinkInfo())
        if (link.type, link.attach_type, link.target_btf_id) == (BPF_LINK_TYPE_TRACING, BPF_LSM_MAC, hook):
            # The open link keeps its program.
            prog_fd = bpf(BPF_PROG_GET_FD_BY_ID, IdAttr(id=link.prog_id))
            if obj_info(prog_fd, ProgInfo()).name == NAME:
                found.append(link.id)
            os.close(prog_fd)
        os.close(link_fd)


def guard_links(hook):
    """scan_guard_links once the links are settled. After a scan that finds a link
    in transition, two scans in a row must open every listed link, so that a link
    which the kernel freed has time to detach. GuardError when they do not settle."""
    settled = True
    for _ in range(LINK_SCANS):
        found = scan_guard_links(hook)
        if found is not None and settled:
            return found
        settled = found is not None
        time.sleep(LINK_SCAN_PAUSE)
    raise GuardError(f'the BPF links on {HOOK} do not settle: run vsock-guard check again')


def allow_only(map_fd, cgroup_id):
    """Make cgroup_id the key of the map, in place of the key that is there. That
    key is the cgroup of a utexo.slice that has stopped: the kernel removes only
    an empty cgroup, and does not use its ID again before reboot. When cgroup_id
    is the key already, it stays in the map, so its processes are never refused."""
    old = MAP_KEY()
    try:
        # With no key, the kernel writes the first key to next_key, the place of value.
        bpf(BPF_MAP_GET_NEXT_KEY, MapElemAttr(map_fd=map_fd, value=ctypes.addressof(old)))
    except FileNotFoundError:
        pass
    else:
        if old.value != cgroup_id:
            bpf(BPF_MAP_DELETE_ELEM, MapElemAttr(map_fd=map_fd, key=ctypes.addressof(old)))
    key, value = MAP_KEY(cgroup_id), MAP_VALUE(1)
    bpf(BPF_MAP_UPDATE_ELEM, MapElemAttr(map_fd=map_fd, key=ctypes.addressof(key),
                                         value=ctypes.addressof(value)))


def load():
    require_bpf_lsm()
    cgroup_id, hook = slice_cgroup_id(), hook_btf_id()
    try:
        _, tag, map_fd = attached_guard(hook)
    except GuardError:
        tag = map_fd = None
    if tag is not None and tag == program_tag(map_fd, hook):
        # The program runs already: change the cgroup that it allows in place.
        allow_only(map_fd, cgroup_id)
        # A load that stopped before its rename left a second guard at the staged pin.
        remove_pin(staged(LINK_PIN))
        return cgroup_id
    if tag is None and not booting():
        raise GuardError('no vsock guard is attached, and a first guard attaches only at boot '
                         '(docs/operations.md)')
    map_fd = bpf(BPF_MAP_CREATE, MapCreateAttr(
        map_type=MAP_TYPE, key_size=ctypes.sizeof(MAP_KEY), value_size=ctypes.sizeof(MAP_VALUE),
        max_entries=MAP_ENTRIES, map_name=NAME))
    # Fill the map before the program runs, so utexo.slice is never refused.
    allow_only(map_fd, cgroup_id)
    prog_fd = load_program(map_fd, hook)
    try:
        link_fd = bpf(BPF_LINK_CREATE, LinkCreateAttr(prog_fd=prog_fd, attach_type=BPF_LSM_MAC))
    except OSError as error:
        if error.errno != errno.EINVAL:
            raise
        # Older kernels attach an LSM program through RAW_TRACEPOINT_OPEN.
        # A null name uses the BTF hook fixed when the kernel loaded this same program.
        link_fd = bpf(BPF_RAW_TRACEPOINT_OPEN, RawTracepointAttr(prog_fd=prog_fd))
    os.makedirs(PIN_DIR, mode=0o700, exist_ok=True)
    # The new link runs before the old pin goes, so no socket call is unguarded.
    pin(link_fd, LINK_PIN)
    return cgroup_id


def check():
    require_bpf_lsm()
    cgroup_id, hook = slice_cgroup_id(), hook_btf_id()
    link_id, tag, map_fd = attached_guard(hook)
    if tag != program_tag(map_fd, hook):
        raise GuardError(f'the program of {LINK_PIN} is not the program of this script: '
                         'restart utexo-vsock-guard.service')
    # Another guard refuses every cgroup that its own map does not hold.
    others = [i for i in guard_links(hook) if i != link_id]
    if others:
        raise GuardError(f'vsock guard links {others} are attached besides {LINK_PIN}: '
                         'restart utexo-vsock-guard.service, or reboot if they stay')
    # Look up through the descriptor of the map that attached_guard checked.
    key, value = MAP_KEY(cgroup_id), MAP_VALUE()
    try:
        bpf(BPF_MAP_LOOKUP_ELEM, MapElemAttr(map_fd=map_fd, key=ctypes.addressof(key),
                                             value=ctypes.addressof(value)))
    except FileNotFoundError:
        raise GuardError(f'the guard does not allow the current utexo.slice cgroup {cgroup_id}: '
                         'restart utexo-vsock-guard.service') from None
    return cgroup_id


def main(argv):
    if len(argv) != 2 or argv[1] not in ('load', 'check'):
        print('usage: vsock-guard load|check', file=sys.stderr)
        return 2
    try:
        cgroup_id = load() if argv[1] == 'load' else check()
    except (GuardError, OSError) as e:
        print(f'vsock guard: {argv[1]} failed: {e}', file=sys.stderr)
        return 1
    print(f'vsock guard: only utexo.slice (cgroup {cgroup_id}) can open a vsock socket')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
