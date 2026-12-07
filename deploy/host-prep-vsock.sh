#!/usr/bin/env bash
# Host prep for vsock access (run as root before deploy-host.sh).
#
# After this script and a reboot, only the processes in utexo.slice can open a
# vsock socket. A BPF LSM program, the vsock guard, refuses the socket call of
# every other process with EPERM. The enclave, parent and proxy units start only
# while the guard runs. The kernel must run the BPF LSM: bpf in its lsm= parameter.
#
# The script:
# - creates the utexo system user with no login shell, removes ubuntu from the
#   ne group, and then adds utexo to it. It refuses a host where another account
#   has the GID of ne or utexo or the UID of utexo, or whose accounts do not all
#   come from local files or nss-systemd: only utexo can write the log directory
#   of nitro-cli, own the service files and read the private RPC path. Before
#   utexo joins ne, the metrics reporter runs as utexo;
# - installs the guard loader, utexo.slice, utexo-vsock-guard.service and
#   /usr/local/sbin/utexo-run;
# - lets only root and utexo use the Nitro device and reach the sockets of the
#   enclaves, now and at every boot;
# - gives vsock-proxy-evmrpc.service and vsock-proxy-kms.service a dynamic
#   user, utexo.slice, a sandbox, and a wait until each listens on its vsock port;
# - lets users other than root log in only after the guard check passes;
# - masks and stops sshd-vsock.socket, an SSH server on vsock that systemd can add;
# - holds the kernel packages, so that a kernel update is a planned step;
# - enables the guard. A process keeps a vsock socket that it opened before the
#   guard, so the guard attaches only at boot. After a boot with the guard, the
#   script checks it and restarts the running proxies.
#
# So the script runs before and after a reboot. The reboot stops every enclave of
# the host: follow docs/operations.md (Vsock access), so that each signer can get
# its seed again. When the guard does not load at boot, no vsock unit starts and
# only root can log in; a background process can still create a vsock socket in
# that boot, but no enclave or proxy runs for it to reach.
#
# Usage (root): bash host-prep-vsock.sh
set -euo pipefail

log(){ echo "[host-prep-vsock $(date -u +%H:%M:%S)] $*"; }
# What must hold before a reboot of the host.
before_reboot(){
  log "a reboot stops every enclave of this host. Before it, make sure that each signer can get its seed again: a burn signer from a live donor on another host (docs/operations.md, Vsock access)"
}
[ "$(id -u)" = 0 ] || { log "ERROR: run as root"; exit 1; }
# Write stdin to a hidden file next to the path with its mode, then rename it over
# the path. A run that stops leaves the old file whole.
install_file(){  # <mode> <path>
  local tmp
  tmp="$(mktemp "$(dirname "$2")/.$(basename "$2").XXXXXX")"
  cat > "$tmp"
  chmod "$1" "$tmp"
  mv -f "$tmp" "$2"
}

# --- 1. host prerequisites --------------------------------------------------
[ "$(uname -m)" = x86_64 ] || { log "ERROR: the vsock guard requires an x86_64 host"; exit 1; }
systemd-run --expand-environment=no --version >/dev/null || {
  log "ERROR: utexo-run requires systemd-run to accept --expand-environment=no"; exit 1
}
[ -r /sys/kernel/btf/vmlinux ] || { log "ERROR: the kernel has no BTF at /sys/kernel/btf/vmlinux"; exit 1; }
[ -e /sys/fs/cgroup/cgroup.controllers ] || { log "ERROR: /sys/fs/cgroup is not a cgroup2 hierarchy"; exit 1; }
LSMS="$(cat /sys/kernel/security/lsm)"
[[ "$LSMS" =~ ^[a-z0-9_]+(,[a-z0-9_]+)*$ ]] || { log "ERROR: cannot read the LSM list: '$LSMS'"; exit 1; }
[[ ",$LSMS," == *,bpf,* ]] || {
  log "ERROR: the kernel runs no BPF LSM (lsm=$LSMS)"
  before_reboot
  log "then add bpf to the lsm= kernel parameter, reboot, and run this script again (docs/operations.md)"
  exit 1
}

# --- 2. service user ---------------------------------------------------------
# getent exits 2 when the name does not exist.
if getent group ne >/dev/null; then :
elif [ $? -eq 2 ]; then groupadd -g 986 ne
else log "ERROR: cannot read group ne"; exit 1
fi
if getent passwd utexo >/dev/null; then :
elif [ $? -eq 2 ]; then
  useradd --system --user-group --home-dir /var/lib/utexo --no-create-home \
    --shell /usr/sbin/nologin utexo
else log "ERROR: cannot read the account utexo"; exit 1
fi
# utexo gets the Nitro device: it must be a service account with no other rights.
UTEXO_ENTRY="$(getent passwd utexo)" && UTEXO_GROUPS="$(id -nG utexo)" && [ -n "$UTEXO_GROUPS" ] || {
  log "ERROR: cannot read the account or the groups of user utexo"; exit 1
}
IFS=: read -r _ _ UTEXO_UID UTEXO_GID _ UTEXO_HOME UTEXO_SHELL <<< "$UTEXO_ENTRY"
# runuser gives the commands of utexo-run this home.
[ "$UTEXO_HOME" = /var/lib/utexo ] || { log "ERROR: user utexo has the home $UTEXO_HOME. Give it /var/lib/utexo"; exit 1; }
case "$UTEXO_SHELL" in
  /usr/sbin/nologin|/sbin/nologin|/bin/false|/usr/bin/false) ;;
  *) log "ERROR: user utexo has a login shell. Give it /usr/sbin/nologin"; exit 1 ;;
esac
[[ "$UTEXO_UID" =~ ^[1-9][0-9]*$ && "$UTEXO_GID" =~ ^[1-9][0-9]*$ ]] || {
  log "ERROR: user utexo must have a UID and a GID other than 0"; exit 1
}
# The checks below need every account and group, so the host reads them from
# local files or nss-systemd only: another source, such as sss, may not list all.
for database in passwd group; do
  SOURCES="$(awk -F: -v db="$database" '$1 ~ "^[ \t]*" db "[ \t]*$" { sub(/#.*/, "", $2); print $2 }' /etc/nsswitch.conf)" \
    || { log "ERROR: cannot read /etc/nsswitch.conf"; exit 1; }
  for source in $SOURCES; do
    case "$source" in
      files|compat|systemd|\[*) ;;
      *) log "ERROR: the host reads $database from $source. This script can check only the accounts of files and systemd"; exit 1 ;;
    esac
  done
done
ACCOUNTS="$(getent passwd)" || { log "ERROR: cannot read the accounts"; exit 1; }
ALL_GROUPS="$(getent group)" || { log "ERROR: cannot read the groups"; exit 1; }
# utexo owns the files of the services, so no other account may have its UID.
SHARED=
while IFS=: read -r account _ uid _; do
  if [ "$uid" = "$UTEXO_UID" ] && [ "$account" != utexo ]; then SHARED="$SHARED $account"; fi
done <<< "$ACCOUNTS"
[ -z "$SHARED" ] || { log "ERROR: the accounts$SHARED have the UID of utexo ($UTEXO_UID). Give utexo a UID of its own"; exit 1; }
# deploy-host.sh gives files to utexo:utexo, so group utexo is the primary group of utexo.
if UTEXO_GROUP_ENTRY="$(getent group utexo)"; then
  IFS=: read -r _ _ UTEXO_GROUP_GID _ <<< "$UTEXO_GROUP_ENTRY"
  [ "$UTEXO_GROUP_GID" = "$UTEXO_GID" ] || { log "ERROR: the primary group of user utexo is not group utexo"; exit 1; }
elif [ $? -eq 2 ]; then
  log "ERROR: there is no group utexo. Give user utexo the primary group utexo"; exit 1
else
  log "ERROR: cannot read group utexo"; exit 1
fi
for group in $UTEXO_GROUPS; do
  case "$group" in
    utexo|ne) ;;
    *) log "ERROR: user utexo is in group $group. It may be in utexo and ne only"; exit 1 ;;
  esac
done
# Group utexo can read the private RPC path of each release, so only utexo has its GID.
GROUP_OTHERS=
while IFS=: read -r group _ gid members; do
  [ "$gid" = "$UTEXO_GID" ] || continue
  [ "$group" = utexo ] || GROUP_OTHERS="$GROUP_OTHERS group:$group"
  for member in ${members//,/ }; do
    [ "$member" = utexo ] || GROUP_OTHERS="$GROUP_OTHERS $member"
  done
done <<< "$ALL_GROUPS"
while IFS=: read -r account _ _ gid _; do
  if [ "$gid" = "$UTEXO_GID" ] && [ "$account" != utexo ]; then GROUP_OTHERS="$GROUP_OTHERS $account"; fi
done <<< "$ACCOUNTS"
[ -z "$GROUP_OTHERS" ] || {
  log "ERROR: only utexo may have the GID of group utexo ($UTEXO_GID), which can read the private RPC path, but also$GROUP_OTHERS. Give them another group, then run this script again"
  exit 1
}
# The deploy steps run as utexo with this home, so only utexo may write in it.
if [ -L /var/lib/utexo ] || { [ -e /var/lib/utexo ] && [ ! -d /var/lib/utexo ]; }; then
  log "ERROR: /var/lib/utexo is not a directory"; exit 1
elif [ -d /var/lib/utexo ]; then
  HOME_STAT="$(stat -c '%U %a' /var/lib/utexo)" || { log "ERROR: cannot read /var/lib/utexo"; exit 1; }
  read -r HOME_OWNER HOME_MODE <<< "$HOME_STAT"
  [ "$HOME_OWNER" = utexo ] && (( (8#$HOME_MODE & 8#022) == 0 )) || {
    log "ERROR: /var/lib/utexo must belong to utexo, and only utexo may write in it"; exit 1
  }
else
  install -d -m 0750 -o utexo -g utexo /var/lib/utexo
fi
# Group ne can write the log directory of nitro-cli, and nitro-cli as root follows
# a link there. So only utexo may be in ne: ubuntu leaves it, and only then does
# utexo join it. Every group record with the GID of ne must be named ne, and the
# members of all of them, and the accounts with that primary GID, may only be
# ubuntu and utexo.
NE_ENTRY="$(getent group ne)" || { log "ERROR: cannot read group ne"; exit 1; }
IFS=: read -r _ _ NE_GID _ <<< "$NE_ENTRY"
[[ "$NE_GID" =~ ^[0-9]+$ ]] || { log "ERROR: cannot read the GID of group ne"; exit 1; }
ALIASES= NE_MEMBERS=
while IFS=: read -r group _ gid members; do
  [ "$gid" = "$NE_GID" ] || continue
  if [ "$group" = ne ]; then NE_MEMBERS="$NE_MEMBERS,$members"; else ALIASES="$ALIASES $group"; fi
done <<< "$ALL_GROUPS"
[ -z "$ALIASES" ] || {
  log "ERROR: the groups$ALIASES have the GID of ne ($NE_GID), so their members can write the log directory of nitro-cli. Give them another GID, then run this script again"
  exit 1
}
OTHERS=
for member in ${NE_MEMBERS//,/ }; do
  case "$member" in ubuntu|utexo) ;; *) OTHERS="$OTHERS $member" ;; esac
done
while IFS=: read -r account _ _ gid _; do
  if [ "$gid" = "$NE_GID" ]; then OTHERS="$OTHERS $account"; fi
done <<< "$ACCOUNTS"
[ -z "$OTHERS" ] || {
  log "ERROR: only utexo may be in group ne, which can write the log directory of nitro-cli, but it also has$OTHERS. Take ne from them, then run this script again"
  exit 1
}
UBUNTU_ENTRY=
if UBUNTU_ENTRY="$(getent passwd ubuntu)"; then :
elif [ $? -ne 2 ]; then
  log "ERROR: cannot read the account ubuntu"; exit 1
fi
if [[ ",$NE_MEMBERS," == *,ubuntu,* ]]; then
  gpasswd -d ubuntu ne >/dev/null
fi
if [ -n "$UBUNTU_ENTRY" ]; then
  UBUNTU_GIDS="$(id -G ubuntu)" || { log "ERROR: cannot read the groups of ubuntu"; exit 1; }
  [[ " $UBUNTU_GIDS " != *" $NE_GID "* ]] || { log "ERROR: ubuntu is still in group ne"; exit 1; }
fi
# The metrics reporter of deploy/host-prep-metrics.sh runs nitro-cli. Before utexo
# joins ne, each new run of the reporter runs as utexo in utexo.slice, also after a
# reboot or a stopped run of this script, and a run that started before stops. The
# timer of the reporter stays as it is.
METRICS=/etc/systemd/system/utexo-enclave-metrics.service
if [ -e "$METRICS" ]; then
  install -d -m 0755 "$METRICS.d"
  install_file 0644 "$METRICS.d/50-utexo-user.conf" <<'EOF'
# deploy/host-prep-vsock.sh installs this drop-in. The reporter runs nitro-cli,
# which must run as utexo. Its CLI needs the guard and the vsock access of utexo.slice.
[Unit]
Wants=utexo-vsock-guard.service
After=utexo-vsock-guard.service
[Service]
User=utexo
Slice=utexo.slice
ExecStartPre=+/usr/local/lib/utexo/vsock-guard check
EOF
  systemctl daemon-reload
  # systemctl stop waits until a run of the reporter ends.
  systemctl stop utexo-enclave-metrics.service
fi
usermod -aG ne utexo

# --- 3. guard, slice and run wrapper -----------------------------------------
install -d -m 0755 /usr/local/lib/utexo /usr/local/sbin
install_file 0755 /usr/local/lib/utexo/vsock-guard <<'EOF'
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
X86_64_SYS_BPF = 321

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
    if os.uname().machine != 'x86_64':
        raise GuardError('the vsock guard requires an x86_64 host')
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    result = libc.syscall(ctypes.c_long(X86_64_SYS_BPF), ctypes.c_int(cmd), ctypes.byref(attr),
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
    link_fd = bpf(BPF_LINK_CREATE, LinkCreateAttr(prog_fd=prog_fd, attach_type=BPF_LSM_MAC))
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
EOF
install_file 0644 /etc/systemd/system/utexo.slice <<'EOF'
# The vsock guard (utexo-vsock-guard.service) lets only the processes in this
# slice open a vsock socket. Only root can start a unit or a process in it.
[Unit]
Description=UTEXO services that can open a vsock socket
EOF
install_file 0644 /etc/systemd/system/utexo-vsock-guard.service <<'EOF'
# Load the vsock guard at boot. From then on, only utexo.slice can open a vsock
# socket. The guard stays attached when this unit stops. The units in the slice
# and utexo-run want this one, so after the slice stops, the next of them starts
# it again and the guard allows the new slice cgroup.
[Unit]
Description=Let only utexo.slice open vsock sockets
DefaultDependencies=no
After=local-fs.target
Before=sysinit.target shutdown.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
# The guard allows the cgroup of the slice, so the loader runs in the slice.
Slice=utexo.slice
ExecStart=/usr/local/lib/utexo/vsock-guard load

[Install]
WantedBy=sysinit.target
EOF
install_file 0755 /usr/local/sbin/utexo-run <<'EOF'
#!/usr/bin/env bash
# Run one command as the utexo user in utexo.slice, the only slice that can open
# a vsock socket. Root runs the parent CLI and nitro-cli console through it.
# The command keeps the working directory, terminal and environment of the
# caller; runuser sets HOME, SHELL, USER and LOGNAME for utexo. The command can
# read and write only what utexo can. Its exit status is the one of the command.
set -euo pipefail
[ "$#" -gt 0 ] || { echo "usage: utexo-run <command> [argument...]" >&2; exit 2; }
# A scope runs the command as a child of the caller, so timeout and Ctrl-C stop it.
# The scope starts after the guard unit, as the services do, so the guard allows
# the slice also when the slice starts again with a new cgroup. In the scope, the
# guard check runs as root, and only when it passes does the command run. The
# fixed description keeps the command and its arguments out of the journal.
exec systemd-run --quiet --scope --slice=utexo.slice --expand-environment=no --description=utexo-run \
  --property=Wants=utexo-vsock-guard.service --property=After=utexo-vsock-guard.service \
  -- /bin/sh -c '/usr/local/lib/utexo/vsock-guard check >/dev/null && exec runuser -u utexo -- "$@"' \
  utexo-run "$@"
EOF
# Only root and utexo can use the Nitro device and reach the sockets of the
# enclaves: both belong to root, and an ACL gives the UID of utexo access.
install -d -m 0755 /etc/udev/rules.d /etc/tmpfiles.d
install_file 0644 /etc/udev/rules.d/99-nitro-enclaves.rules <<'EOF'
# deploy/host-prep-vsock.sh installs this rule. The Nitro device belongs to root.
# The ACL in /etc/tmpfiles.d/10-nitro-enclaves.conf lets utexo use it, and no
# group can. The assignments are final, so a later rule, such as the one of
# nitro-cli, cannot give the device to a group. A change of the mode removes the
# access of utexo, so the rule sets the ACL again at each event of the device.
KERNEL=="nitro_enclaves", OWNER:="root", GROUP:="root", MODE:="0600", RUN+="/usr/bin/systemd-tmpfiles --create --prefix=/dev/nitro_enclaves /etc/tmpfiles.d/10-nitro-enclaves.conf"
EOF
install_file 0644 /etc/tmpfiles.d/10-nitro-enclaves.conf <<'EOF'
# deploy/host-prep-vsock.sh installs this file. Only root and utexo can use the
# Nitro device and reach the sockets of the running enclaves in
# /run/nitro_enclaves: both belong to root, and an ACL gives the UID of utexo the
# access of the owner. /run is empty after each boot, and run-enclave and
# terminate-enclave fail without the directory. /usr/local/lib/utexo/nitro-access
# checks the result.
d /run/nitro_enclaves 0700 root root -
a /run/nitro_enclaves - - - - u::rwx,u:utexo:rwx,g::-,m::rwx,o::-
a /dev/nitro_enclaves - - - - u::rw,u:utexo:rw,g::-,m::rw,o::-
EOF
install_file 0755 /usr/local/lib/utexo/nitro-access <<'EOF'
#!/usr/bin/python3 -I
"""Exit 1 unless only root and the UID of utexo can use the Nitro device and the
socket directory of nitro-cli: each belongs to root:root, and its ACL gives
utexo the access of the owner and every other user none. Each fault goes to
stderr. deploy/host-prep-vsock.sh installs this file as
/usr/local/lib/utexo/nitro-access, and deploy/deploy-host.sh runs it."""
import errno
import os
import pwd
import stat
import struct
import sys

# A path, its file type, the access of root and utexo, and whether the path can
# be absent: the device exists only while the Nitro driver is loaded.
PATHS = (('/dev/nitro_enclaves', stat.S_ISCHR, 'a character device', 0o6, True),
         ('/run/nitro_enclaves', stat.S_ISDIR, 'a directory', 0o7, False))
# The Linux format of a POSIX ACL attribute: a version, then entries of a tag, a
# permission and an ID.
VERSION, HEADER, ENTRY = 2, struct.Struct('<I'), struct.Struct('<HHI')
USER_OBJ, USER, GROUP_OBJ, GROUP, MASK, OTHER = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


def parse(data):
    """The (tag, permission, ID) entries of an ACL attribute, with an ID only for a named entry."""
    if len(data) < HEADER.size or (len(data) - HEADER.size) % ENTRY.size \
            or HEADER.unpack_from(data)[0] != VERSION:
        raise ValueError('an ACL of an unknown format')
    return [(tag, perm, id_ if tag in (USER, GROUP) else None)
            for tag, perm, id_ in ENTRY.iter_unpack(data[HEADER.size:])]


def acl(path, name):
    """The entries of the ACL attribute name of path, or None when path has none."""
    try:
        return parse(os.getxattr(path, name, follow_symlinks=False))
    except OSError as error:
        if error.errno == errno.ENODATA:
            return None
        raise


def faults(path, is_type, kind, access, optional, uid):
    """What lets another user than root and utexo use path, or keeps utexo from it."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return [] if optional else [f'{path} is missing']
    found = []
    if not is_type(st.st_mode):
        found.append(f'{path} is not {kind}')
    if (st.st_uid, st.st_gid) != (0, 0):
        found.append(f'{path} does not belong to root:root')
    if st.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX):
        found.append(f'{path} has a setuid, setgid or sticky bit')
    want = [(USER_OBJ, access, None), (USER, access, uid), (GROUP_OBJ, 0, None),
            (MASK, access, None), (OTHER, 0, None)]
    if acl(path, 'system.posix_acl_access') != want:
        bits = ''.join(letter for letter, bit in zip('rwx', (4, 2, 1)) if access & bit)
        found.append(f'{path} has an ACL other than u::{bits},u:utexo:{bits},g::-,m::{bits},o::-')
    if stat.S_ISDIR(st.st_mode) and acl(path, 'system.posix_acl_default') is not None:
        found.append(f'{path} has a default ACL')
    return found


def main():
    try:
        uid = pwd.getpwnam('utexo').pw_uid
        found = [fault for path in PATHS for fault in faults(*path, uid)]
    except (KeyError, OSError, ValueError) as error:
        found = [f'cannot check: {error}']
    for fault in found:
        print(f'nitro access: {fault}', file=sys.stderr)
    return 1 if found else 0


if __name__ == '__main__':
    sys.exit(main())
EOF
udevadm control --reload
udevadm trigger --action=change --sysname-match=nitro_enclaves
udevadm settle
systemd-tmpfiles --create /etc/tmpfiles.d/10-nitro-enclaves.conf
/usr/local/lib/utexo/nitro-access || {
  log "ERROR: users other than root and utexo can use the Nitro device or /run/nitro_enclaves"; exit 1
}
install_file 0755 /usr/local/lib/utexo/vsock-listen-wait <<'EOF'
#!/bin/sh
# Wait until a vsock proxy listens on the vsock port that the enclave uses for it.
# Usage: vsock-listen-wait <unit name without .service> <main PID of the unit>
# Exits 1 for a unit with no known port, or when the process does not listen on
# that port in time.
set -u
# The endpoint proxy units use these fixed host ports.
case "$1" in
  vsock-proxy-electrs) port=8001 ;;
  vsock-proxy-evmrpc) port=8002 ;;
  vsock-proxy-kms) port=8003 ;;
  *) echo "vsock-listen-wait: $1 has no known vsock port" >&2; exit 1 ;;
esac
for try in $(seq 100); do
  # Inspect the local endpoint and PID on the same row of a complete dump.
  if rows=$(ss -H -n -l --vsock -p); then
    printf '%s\n' "$rows" | awk -v port="$port" -v pid="\",pid=$2,fd=" '
      $2 == "LISTEN" && $5 ~ (":" port "$") && index($0, pid) { found = 1 }
      END { exit !found }' && exit 0
  fi
  sleep 0.1
done
echo "$1 does not listen on vsock port $port" >&2
exit 1
EOF
# Each proxy reads the drop-in at its next start.
SANDBOX=/etc/systemd/system/vsock-proxy-evmrpc.service.d/50-utexo-sandbox.conf
install -d -m 0755 /etc/systemd/system/vsock-proxy-evmrpc.service.d \
  /etc/systemd/system/vsock-proxy-kms.service.d
install_file 0644 "$SANDBOX" <<'EOF'
# Each endpoint proxy runs under its own dynamic user in utexo.slice,
# the only slice that can open a vsock socket.
[Unit]
Wants=utexo-vsock-guard.service
After=utexo-vsock-guard.service

[Service]
Slice=utexo.slice
DynamicUser=yes
# Refuse to start while the vsock guard does not run.
ExecStartPre=+/usr/local/lib/utexo/vsock-guard check
# The proxy counts as started once it listens on the vsock port that the enclave
# uses for it, so a unit that starts after it finds that port bound.
ExecStartPost=+/usr/local/lib/utexo/vsock-listen-wait %N $MAINPID
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_VSOCK
EOF
install_file 0644 /etc/systemd/system/vsock-proxy-kms.service.d/50-utexo-sandbox.conf < "$SANDBOX"
# Logins of users other than root wait for the guard check, from the next boot.
install -d -m 0755 /etc/systemd/system/systemd-user-sessions.service.d
install_file 0644 /etc/systemd/system/systemd-user-sessions.service.d/50-utexo-vsock-guard.conf <<'EOF'
# deploy/host-prep-vsock.sh installs this drop-in for systemd-user-sessions.service.
# Users other than root can log in only after the vsock guard check passes: until
# then /run/nologin stays, and pam_nologin refuses their logins.
[Unit]
After=utexo-vsock-guard.service

[Service]
ExecStartPre=+/usr/local/lib/utexo/vsock-guard check
EOF
# systemd-ssh-generator can add sshd-vsock.socket, an SSH server on vsock. Only
# utexo.slice may use vsock, and the guard refuses that socket, so it stays masked.
systemctl mask sshd-vsock.socket
SSHD_VSOCK_STATE="$(systemctl show -P ActiveState sshd-vsock.socket)" || {
  log "ERROR: cannot read the state of sshd-vsock.socket"; exit 1
}
case "$SSHD_VSOCK_STATE" in
  inactive) ;;
  failed) systemctl reset-failed sshd-vsock.socket ;;
  *) systemctl stop sshd-vsock.socket ;;
esac
# Each proxy reads its allowlist as its dynamic user.
for allowlist in /etc/nitro_enclaves/vsock-proxy-evmrpc.yaml /etc/nitro_enclaves/vsock-proxy-kms.yaml; do
  if [ -e "$allowlist" ]; then chmod 0644 "$allowlist"; fi
done

# --- 4. guard and proxies ----------------------------------------------------
# The guard reads the BTF of the running kernel, and a kernel whose BTF it cannot
# read stops it at boot. Hold the kernel packages: the kernel changes only by the
# steps of docs/operations.md (Kernel updates).
FLAVOUR="$(uname -r | sed -E 's/^[0-9.]+-[0-9]+-//')"
[[ "$FLAVOUR" =~ ^[a-z0-9]+(-[a-z0-9]+)*$ ]] || { log "ERROR: cannot read the kernel flavour of $(uname -r)"; exit 1; }
KERNEL_PACKAGES="$(dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' 'linux-*' | awk -v flavour="$FLAVOUR" \
  '$1 == "ii" && $2 ~ ("^linux-((image|headers|modules-extra|tools|cloud-tools)-)?" flavour "$") { print $2 }')" || {
  log "ERROR: cannot read the installed kernel packages"; exit 1
}
if [ -n "$KERNEL_PACKAGES" ]; then
  # shellcheck disable=SC2086 # one package name per word
  apt-mark hold $KERNEL_PACKAGES >/dev/null
  log "kernel packages on hold: ${KERNEL_PACKAGES//$'\n'/ }"
else
  log "no kernel package of the flavour $FLAVOUR to hold"
fi
systemctl daemon-reload
systemctl enable utexo-vsock-guard.service
# The guard has this pin only after a boot with it: a first guard attaches only at boot.
if [ ! -e /sys/fs/bpf/utexo-vsock/boot-link ]; then
  GUARD_STATE="$(systemctl show -P ActiveState utexo-vsock-guard.service)" || {
    log "ERROR: cannot read the state of utexo-vsock-guard.service"; exit 1
  }
  if [ "$GUARD_STATE" = failed ]; then
    # A unit that wants the guard starts it after boot, where the loader refuses a
    # first guard. Only a first load that ran at boot is an error.
    LOADER="$(journalctl -b -u utexo-vsock-guard.service -o cat --no-pager | grep '^vsock guard:' | head -n 1)" || true
    case "$LOADER" in
      *'a first guard attaches only at boot'*) ;;
      *) log "ERROR: the vsock guard failed in this boot: ${LOADER:-see journalctl -u utexo-vsock-guard.service}"
         exit 1 ;;
    esac
  fi
  log "the vsock guard loads at the next boot"
  before_reboot
  log "then reboot the host, and run this script again"
  exit 0
fi
# A restart loads the guard of this run when it is a new version.
systemctl restart utexo-vsock-guard.service
/usr/local/lib/utexo/vsock-guard check || { log "ERROR: the vsock guard does not run"; exit 1; }
# A running proxy starts again as its dynamic user in the slice. A proxy that
# does not run gets these settings at its next start.
for proxy in vsock-proxy-evmrpc.service vsock-proxy-kms.service; do
  STATE="$(systemctl show -P ActiveState "$proxy")" || { log "ERROR: cannot read the state of $proxy"; exit 1; }
  if [ "$STATE" = active ]; then
    systemctl try-restart "$proxy"
  fi
done
log "host-prep-vsock DONE: the vsock guard has run since boot"
log "next, for one CID at a time: deploy-host.sh, init or clone, then verify-identity.sh (docs/operations.md, Vsock access)"
