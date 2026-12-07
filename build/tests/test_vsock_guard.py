"""The vsock guard, its units and host-prep-vsock.sh, with no kernel, root or systemd."""
import ctypes
import errno
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SYSTEMD = ROOT / 'deploy/systemd'
PREP = ROOT / 'deploy/host-prep-vsock.sh'
HOST = ROOT / 'deploy/deploy-host.sh'
GUARD_PATH = '/usr/local/lib/utexo/vsock-guard'

spec = importlib.util.spec_from_file_location('vsock_guard', SYSTEMD / 'utexo-vsock-guard.py')
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

MASK = (1 << 64) - 1
CTX, FRAME, MAP, VALUE = 1 << 32, 1 << 40, 1 << 48, 1 << 52


def run_program(code, ctx, cgroup_path, allowed, map_fd=7):
    """Run the program with the eBPF instruction semantics, for one socket call.

    ctx holds the four 64-bit slots of the hook. cgroup_path holds the cgroup IDs
    of the caller from the root down. Returns the int that the hook returns and
    the ancestor levels that the program asked for."""
    insns = [struct.unpack('<BBhi', code[i:i + 8]) for i in range(0, len(code), 8)]
    regs, stack, levels, pc = [0] * 11, bytearray(512), [], 0
    regs[1], regs[10] = CTX, FRAME

    def load(addr):
        if CTX <= addr < CTX + 8 * len(ctx):
            return ctx[(addr - CTX) // 8]
        if FRAME - len(stack) <= addr <= FRAME - 8:
            return int.from_bytes(stack[addr - FRAME + len(stack):][:8], 'little')
        raise AssertionError(f'load from an address the program does not own: {addr:#x}')

    while True:
        op, reg, off, imm = insns[pc]
        dst, src = reg & 15, reg >> 4
        pc += 1
        if op == 0x79:
            regs[dst] = load((regs[src] + off) & MASK)
        elif op == 0x7b:
            addr = (regs[dst] + off) & MASK
            assert FRAME - len(stack) <= addr <= FRAME - 8
            start = addr - FRAME + len(stack)
            stack[start:start + 8] = regs[src].to_bytes(8, 'little')
        elif op == 0xb7:
            regs[dst] = imm & MASK
        elif op == 0xbf:
            regs[dst] = regs[src]
        elif op == 0x07:
            regs[dst] = (regs[dst] + imm) & MASK
        elif op == 0x18:
            assert src == guard.BPF_PSEUDO_MAP_FD and insns[pc] == (0, 0, 0, 0)
            regs[dst] = MAP + imm
            pc += 1
        elif op == 0x85:
            if imm == guard.BPF_FUNC_GET_CURRENT_ANCESTOR_CGROUP_ID:
                levels.append(regs[1])
                regs[0] = cgroup_path[regs[1]] if regs[1] < len(cgroup_path) else 0
            elif imm == guard.BPF_FUNC_MAP_LOOKUP_ELEM:
                assert regs[1] == MAP + map_fd
                regs[0] = VALUE if load(regs[2]) in allowed else 0
            else:
                raise AssertionError(f'unexpected helper {imm}')
            regs[1:6] = [0xdead] * 5
        elif op == 0x56:
            if regs[dst] & 0xffffffff != imm & 0xffffffff:
                pc += off
        elif op == 0x55:
            if regs[dst] != imm & MASK:
                pc += off
        elif op == 0x95:
            value = regs[0] & 0xffffffff
            return value - (1 << 32) if value >> 31 else value, levels
        else:
            raise AssertionError(f'unexpected opcode {op:#x}')


def btf_blob(types, strings):
    data = b''.join(struct.pack('<III', name, kind << 24 | vlen, 0) + extra
                    for name, kind, vlen, extra in types)
    header = struct.pack('<HBBIIIII', 0xEB9F, 1, 0, 24, 0, len(data), len(data), len(strings))
    return header + data + strings


def heredoc(text, target):
    match = re.search(rf"install_file \d+ {re.escape(target)} <<'EOF'\n(.*?)\nEOF\n", text, re.S)
    assert match, f'{target} heredoc not found'
    return match.group(1) + '\n'


class FakeKernel:
    """The bpf() commands of the guard, on maps, programs and links in memory. A
    pin is a file in pin_dir that holds an object ID. As in the kernel, the tag of
    a program is a hash of its instructions without the map descriptor, and a link
    stays attached while a pin or a holder keeps it. A link in transition fails its
    next opens with the errors in its 'opens'; after its last ENOENT it is gone."""

    def __init__(self, pin_dir):
        self.pin_dir, self.objects, self.fds, self.log = pin_dir, {}, {}, []
        self.link_error = None

    def new(self, kind, **fields):
        obj = dict(kind=kind, id=len(self.objects) + 1, **fields)
        self.objects[obj['id']] = obj
        return self.open(obj)

    def open(self, obj):
        fd = max(self.fds, default=99) + 1
        self.fds[fd] = obj
        return fd

    def close(self, fd):
        del self.fds[fd]

    def of_kind(self, kind):
        return [obj for obj in self.objects.values() if obj['kind'] == kind]

    def attached(self):
        pinned = {int(pin.read_text()) for pin in self.pin_dir.glob('*')}
        return [obj for obj in self.of_kind('link') if obj['id'] in pinned or obj.get('held')]

    def __call__(self, cmd, attr):
        entry = [cmd, attr, None]
        self.log.append(entry)
        entry[2] = self.run(cmd, attr)
        return entry[2]

    def run(self, cmd, attr):
        g = guard
        if cmd == g.BPF_MAP_CREATE:
            return self.new('map', type=attr.map_type, key_size=attr.key_size,
                            value_size=attr.value_size, max_entries=attr.max_entries,
                            name=attr.map_name, data={})
        if cmd in (g.BPF_MAP_LOOKUP_ELEM, g.BPF_MAP_UPDATE_ELEM, g.BPF_MAP_DELETE_ELEM,
                   g.BPF_MAP_GET_NEXT_KEY):
            m = self.fds[attr.map_fd]
            keys = list(m['data'])
            key = ctypes.string_at(attr.key, m['key_size']) if attr.key else None
            if cmd == g.BPF_MAP_GET_NEXT_KEY:
                after = keys[keys.index(key) + 1:] if key in keys else keys
                if not after:
                    raise OSError(errno.ENOENT, 'no next key')
                ctypes.memmove(attr.value, after[0], m['key_size'])
            elif cmd == g.BPF_MAP_UPDATE_ELEM:
                if key not in keys and len(keys) == m['max_entries']:
                    raise OSError(errno.E2BIG, 'the map is full')
                m['data'][key] = ctypes.string_at(attr.value, m['value_size'])
            elif key not in keys:
                raise OSError(errno.ENOENT, 'no such key')
            elif cmd == g.BPF_MAP_DELETE_ELEM:
                del m['data'][key]
            else:
                ctypes.memmove(attr.value, m['data'][key], m['value_size'])
            return 0
        if cmd == g.BPF_PROG_LOAD:
            code = bytearray(ctypes.string_at(attr.insns, attr.insn_cnt * 8))
            maps = []
            for at in range(0, len(code), 8):
                op, regs, _, imm = struct.unpack_from('<BBhi', code, at)
                if op == 0x18 and regs >> 4 == g.BPF_PSEUDO_MAP_FD:
                    maps.append(self.fds[imm]['id'])
                    struct.pack_into('<i', code, at + 4, 0)
            return self.new('prog', type=attr.prog_type, name=attr.prog_name, maps=maps,
                            hook=attr.attach_btf_id, tag=hashlib.sha256(code).digest()[:8])
        if cmd == g.BPF_LINK_CREATE:
            prog = self.fds[attr.prog_fd]
            if self.link_error:
                raise OSError(self.link_error, 'link attachment failed')
            return self.new('link', type=g.BPF_LINK_TYPE_TRACING, attach_type=attr.attach_type,
                            target_btf_id=prog['hook'], prog_id=prog['id'])
        if cmd == g.BPF_OBJ_PIN:
            Path(ctypes.string_at(attr.pathname).decode()).write_text(
                str(self.fds[attr.bpf_fd]['id']))
            return 0
        if cmd == g.BPF_OBJ_GET:
            path = Path(ctypes.string_at(attr.pathname).decode())
            if not path.exists():
                raise OSError(errno.ENOENT, 'no pin')
            return self.open(self.objects[int(path.read_text())])
        if cmd == g.BPF_LINK_GET_NEXT_ID:
            later = sorted(link['id'] for link in self.attached() if link['id'] > attr.id)
            if not later:
                raise OSError(errno.ENOENT, 'no next link')
            attr.next_id = later[0]
            return 0
        if cmd == g.BPF_LINK_GET_FD_BY_ID:
            links = [link for link in self.attached() if link['id'] == attr.id]
            if not links:
                raise OSError(errno.ENOENT, 'no such link')
            if links[0].get('opens'):
                error = links[0]['opens'].pop(0)
                if error == errno.ENOENT and not links[0]['opens']:
                    links[0]['held'] = False
                raise OSError(error, 'the link is in transition')
            return self.open(links[0])
        if cmd in (g.BPF_PROG_GET_FD_BY_ID, g.BPF_MAP_GET_FD_BY_ID):
            obj = self.objects.get(attr.id)
            if obj is None or obj['kind'] != ('prog' if cmd == g.BPF_PROG_GET_FD_BY_ID else 'map'):
                raise OSError(errno.ENOENT, 'no such object')
            return self.open(obj)
        if cmd == g.BPF_OBJ_GET_INFO_BY_FD:
            obj = self.fds[attr.bpf_fd]
            info = {'link': g.LinkInfo, 'prog': g.ProgInfo, 'map': g.MapInfo}[obj['kind']]()
            size = min(attr.info_len, ctypes.sizeof(info))
            ctypes.memmove(ctypes.addressof(info), attr.info, size)
            if obj['kind'] == 'prog':
                for i, map_id in enumerate(obj['maps'][:info.nr_map_ids]):
                    ctypes.c_uint32.from_address(info.map_ids + 4 * i).value = map_id
                info.nr_map_ids = len(obj['maps'])
                ctypes.memmove(ctypes.addressof(info.tag), obj['tag'], len(obj['tag']))
            for field, _ in info._fields_:
                if field in obj and field != 'tag':
                    setattr(info, field, obj[field])
            ctypes.memmove(attr.info, ctypes.addressof(info), size)
            return 0
        raise AssertionError(f'unexpected bpf command {cmd}')


class ProgramTests(unittest.TestCase):
    SLICE_ID, OTHER_ID = 4566, 31

    def call(self, family, kern=0, path=None):
        ctx = [family, 1, 0, kern]
        return run_program(guard.program(7), ctx, path or [1, self.OTHER_ID, 900], {self.SLICE_ID})

    def test_only_a_vsock_socket_of_a_process_outside_the_slice_is_refused(self):
        for path, expected in (([1, self.SLICE_ID], 0), ([1, self.SLICE_ID, 77, 78], 0),
                               ([1, self.OTHER_ID, 77], -guard.EPERM), ([1], -guard.EPERM)):
            with self.subTest(path=path):
                result, levels = self.call(guard.AF_VSOCK, path=path)
                self.assertEqual(result, expected)
                self.assertEqual(levels, [guard.SLICE_LEVEL])

    def test_other_families_and_kernel_sockets_pass_without_a_lookup(self):
        for family, kern in ((2, 0), (10, 0), (1, 0), (guard.AF_VSOCK, 1)):
            with self.subTest(family=family, kern=kern):
                self.assertEqual(self.call(family, kern), (0, []))

    def test_the_program_reads_only_the_low_32_bits_of_an_int_argument(self):
        # The upper half of a 64-bit slot that holds an int has no defined value.
        self.assertEqual(self.call(0xdead << 32 | guard.AF_VSOCK)[0], -guard.EPERM)
        self.assertEqual(self.call(0xdead << 32 | 2), (0, []))
        self.assertEqual(self.call(guard.AF_VSOCK, kern=0xdead << 32)[0], -guard.EPERM)

    def test_the_slice_is_a_child_of_the_cgroup_root(self):
        self.assertEqual(guard.SLICE, '/sys/fs/cgroup/utexo.slice')
        self.assertEqual(guard.SLICE_LEVEL, 1)


class BtfTests(unittest.TestCase):
    STRINGS = b'\0int\0xbpf_lsm_socket_create\0bpf_lsm_socket_create\0'
    TARGET, DECOY = STRINGS.index(b'\0bpf_lsm_socket_create\0') + 1, STRINGS.index(b'xbpf')

    def types(self, target_kind=12):
        return [
            (1, 1, 0, b'\0' * 4),            # INT
            (0, 2, 0, b''),                  # PTR
            (0, 4, 2, b'\0' * 24),           # STRUCT with two members
            (0, 13, 4, b'\0' * 32),          # FUNC_PROTO with four parameters
            (self.DECOY, 12, 0, b''),        # FUNC with a longer name
            (0, 6, 3, b'\0' * 24),           # ENUM with three values
            (0, 15, 2, b'\0' * 24),          # DATASEC with two variables
            (0, 14, 0, b'\0' * 4),           # VAR
            (0, 17, 0, b'\0' * 4),           # DECL_TAG
            (0, 3, 0, b'\0' * 12),           # ARRAY
            (0, 19, 1, b'\0' * 12),          # ENUM64 with one value
            (self.TARGET, target_kind, 0, b''),
        ]

    def test_the_function_id_follows_every_kind_size(self):
        self.assertEqual(guard.btf_func_id(btf_blob(self.types(), self.STRINGS), guard.HOOK), 12)

    def test_a_missing_name_or_a_name_of_another_kind_is_refused(self):
        with self.assertRaisesRegex(guard.GuardError, 'no function'):
            guard.btf_func_id(btf_blob(self.types(target_kind=8), self.STRINGS), guard.HOOK)
        with self.assertRaisesRegex(guard.GuardError, 'has no bpf_lsm_socket_create'):
            guard.btf_func_id(btf_blob(self.types(), b'\0int\0'), guard.HOOK)

    def test_an_unknown_kind_or_header_is_refused(self):
        types = self.types()
        types.insert(0, (0, guard.BTF_KIND_LAST + 1, 0, b''))
        with self.assertRaisesRegex(guard.GuardError, 'type kind 20'):
            guard.btf_func_id(btf_blob(types, self.STRINGS), guard.HOOK)
        with self.assertRaisesRegex(guard.GuardError, 'header'):
            guard.btf_func_id(b'\0' * 64, guard.HOOK)


class LayoutTests(unittest.TestCase):
    def test_attr_and_info_layouts_match_the_kernel_uapi(self):
        # Offsets of union bpf_attr and the info structs in include/uapi/linux/bpf.h.
        for struct_type, field, offset in (
            (guard.MapElemAttr, 'key', 8), (guard.MapElemAttr, 'flags', 24),
            (guard.MapCreateAttr, 'map_name', 28),
            (guard.ProgLoadAttr, 'license', 16), (guard.ProgLoadAttr, 'prog_name', 48),
            (guard.ProgLoadAttr, 'expected_attach_type', 68),
            (guard.ProgLoadAttr, 'func_info', 80), (guard.ProgLoadAttr, 'line_info', 96),
            (guard.ProgLoadAttr, 'attach_btf_id', 108),
            (guard.ProgLoadAttr, 'attach_btf_obj_fd', 112),
            (guard.ObjAttr, 'bpf_fd', 8), (guard.LinkCreateAttr, 'attach_type', 8),
            (guard.InfoAttr, 'info', 8),
            (guard.LinkInfo, 'prog_id', 8), (guard.LinkInfo, 'attach_type', 16),
            (guard.LinkInfo, 'target_btf_id', 24),
            (guard.ProgInfo, 'nr_map_ids', 52), (guard.ProgInfo, 'map_ids', 56),
            (guard.ProgInfo, 'name', 64), (guard.MapInfo, 'id', 4), (guard.MapInfo, 'name', 24),
        ):
            with self.subTest(struct=struct_type.__name__, field=field):
                self.assertEqual(getattr(struct_type, field).offset, offset)

    def test_the_program_is_whole_instructions(self):
        code = guard.program(7)
        self.assertEqual(len(code) % 8, 0)
        self.assertEqual(code[-8:], struct.pack('<BBhi', 0x95, 0, 0, 0))


class GuardStateTests(unittest.TestCase):
    """load and check on a FakeKernel."""
    HOOK_ID, SLICE_ID = 4242, 4566

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='vsock-guard-')
        self.addCleanup(tmp.cleanup)
        self.pins = Path(tmp.name) / 'utexo-vsock'
        self.kernel, self.slice_id, self.boot = FakeKernel(self.pins), self.SLICE_ID, True
        # The guard closes descriptors that the fake kernel gave it.
        fake_os = mock.MagicMock(wraps=os)
        fake_os.close = self.kernel.close
        for name, value in (('bpf', self.kernel), ('os', fake_os), ('PIN_DIR', str(self.pins)),
                            ('LINK_PIN', str(self.pins / 'boot-link')),
                            ('require_bpf_lsm', lambda: None),
                            ('slice_cgroup_id', lambda: self.slice_id),
                            ('hook_btf_id', lambda: self.HOOK_ID), ('LINK_SCAN_PAUSE', 0),
                            ('booting', lambda: self.boot)):
            patcher = mock.patch.object(guard, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def reset(self):
        self.kernel.__init__(self.pins)
        for pin in self.pins.glob('*'):
            pin.unlink()

    def pinned(self):
        """The link of the pin, its program and the map of the program."""
        link = self.kernel.objects[int((self.pins / 'boot-link').read_text())]
        prog = self.kernel.objects[link['prog_id']]
        return link, prog, self.kernel.objects[prog['maps'][0]]

    def allowed(self):
        return [int.from_bytes(key, 'little') for key in self.pinned()[2]['data']]

    def commands(self):
        return [cmd for cmd, _, _ in self.kernel.log]

    def scans(self):
        """For each scan of the links, whether it opened every listed link."""
        scans = []
        for cmd, attr, result in self.kernel.log:
            if cmd == guard.BPF_LINK_GET_NEXT_ID and attr.id == 0:
                scans.append(True)
            elif cmd == guard.BPF_LINK_GET_FD_BY_ID and result is None:
                scans[-1] = False
        return scans

    def replaced_guard(self):
        """The link of a guard that another program replaced at the pin."""
        guard.load()
        old, prog, _ = self.pinned()
        prog['tag'] = bytes(8)
        guard.load()
        return old

    def test_load_pins_only_the_link_and_check_finds_its_map(self):
        self.assertEqual(guard.load(), self.SLICE_ID)
        self.assertEqual([pin.name for pin in self.pins.iterdir()], ['boot-link'])
        self.assertEqual(self.allowed(), [self.SLICE_ID])
        self.assertEqual(guard.check(), self.SLICE_ID)

    def test_failed_attachment_preserves_the_existing_pinned_guard(self):
        guard.load()
        link = self.pinned()[0]
        self.kernel.link_error = errno.EINVAL
        # A different expected program tag makes the loader try to replace the guard.
        with mock.patch.object(guard, 'program_tag', return_value=bytes(8)), self.assertRaises(OSError) as failure:
            guard.load()
        self.assertEqual(failure.exception.errno, errno.EINVAL)
        self.assertEqual(self.kernel.attached(), [link])
        self.assertEqual(self.pinned()[0], link)
        self.assertEqual(guard.check(), self.SLICE_ID)

    def test_after_boot_a_first_guard_is_refused_and_nothing_is_created(self):
        self.boot = False
        with self.assertRaisesRegex(guard.GuardError, r'a first guard attaches only at boot \(docs'):
            guard.load()
        self.assertEqual(self.kernel.objects, {})
        self.assertFalse(self.pins.exists())

    def test_a_guard_pinned_at_another_path_after_boot_is_not_a_boot_guard(self):
        with mock.patch.object(guard, 'LINK_PIN', str(self.pins / 'link')):
            guard.load()
        self.boot = False
        with self.assertRaisesRegex(guard.GuardError, 'a first guard attaches only at boot'):
            guard.load()
        with self.assertRaisesRegex(guard.GuardError, 'no pin at .*boot-link'):
            guard.check()
        self.assertEqual([pin.name for pin in self.pins.iterdir()], ['link'])

    def test_after_boot_an_attached_guard_still_changes_in_place_or_is_replaced(self):
        guard.load()
        self.boot, self.slice_id = False, 4999
        self.assertEqual(guard.load(), 4999)
        self.pinned()[1]['tag'] = bytes(8)
        guard.load()
        self.assertEqual(len(self.kernel.of_kind('link')), 2)
        self.assertEqual(guard.check(), 4999)

    def test_a_new_slice_cgroup_changes_the_attached_guard_in_place(self):
        guard.load()
        self.slice_id = 4999
        with self.assertRaisesRegex(guard.GuardError, 'does not allow the current utexo.slice cgroup 4999'):
            guard.check()
        self.kernel.log.clear()
        self.assertEqual(guard.load(), 4999)
        self.assertNotIn(guard.BPF_LINK_CREATE, self.commands())
        self.assertEqual(len(self.kernel.of_kind('link')), 1)
        self.assertEqual(self.allowed(), [4999])
        self.assertEqual(guard.check(), 4999)

    def test_a_load_for_the_same_slice_keeps_its_cgroup_in_the_map(self):
        guard.load()
        self.kernel.log.clear()
        guard.load()
        self.assertNotIn(guard.BPF_MAP_DELETE_ELEM, self.commands())
        self.assertNotIn(guard.BPF_LINK_CREATE, self.commands())
        self.assertEqual(self.allowed(), [self.SLICE_ID])

    def test_another_program_is_replaced_and_check_refuses_it(self):
        guard.load()
        self.pinned()[1]['tag'] = bytes(8)
        with self.assertRaisesRegex(guard.GuardError, 'is not the program of this script'):
            guard.check()
        guard.load()
        self.assertEqual(len(self.kernel.of_kind('link')), 2)
        self.assertEqual(self.kernel.attached(), [self.pinned()[0]])
        self.assertEqual([pin.name for pin in self.pins.iterdir()], ['boot-link'])
        self.assertEqual(guard.check(), self.SLICE_ID)

    def test_a_load_removes_a_guard_that_a_stopped_load_left_at_the_staged_pin(self):
        guard.load()
        link, prog, _ = self.pinned()
        tag, prog['tag'] = prog['tag'], bytes(8)
        # A load of another program stops between its pin and its rename.
        with mock.patch.object(guard.os, 'replace', side_effect=OSError('stopped')):
            with self.assertRaises(OSError):
                guard.load()
        prog['tag'] = tag
        (staged,) = [other for other in self.kernel.attached() if other is not link]
        with self.assertRaisesRegex(guard.GuardError, rf"links \[{staged['id']}\] are attached besides"):
            guard.check()
        self.slice_id = 4999
        self.assertEqual(guard.load(), 4999)
        self.assertEqual(self.kernel.attached(), [link])
        self.assertEqual(guard.check(), 4999)

    def test_check_refuses_while_a_holder_keeps_another_guard_attached(self):
        old = self.replaced_guard()
        old['held'] = True
        with self.assertRaisesRegex(guard.GuardError, rf"links \[{old['id']}\] are attached besides"):
            guard.check()
        old['held'] = False
        self.assertEqual(guard.check(), self.SLICE_ID)

    def test_check_waits_while_the_kernel_frees_another_guard(self):
        old = self.replaced_guard()
        # The kernel lists the old link but cannot open it, then removes it.
        old.update(held=True, opens=[errno.ENOENT, errno.ENOENT])
        self.kernel.log.clear()
        self.assertEqual(guard.check(), self.SLICE_ID)
        self.assertFalse(old['held'])
        # Two scans in a row open every listed link after the last transition.
        self.assertEqual(self.scans(), [False, False, True, True])

    def test_check_waits_for_a_link_that_is_not_ready(self):
        guard.load()
        # Another program attaches a link elsewhere; the kernel lists it before it is ready.
        self.kernel.new('link', type=guard.BPF_LINK_TYPE_TRACING, attach_type=0, target_btf_id=0,
                        prog_id=0, held=True, opens=[errno.EAGAIN, errno.EAGAIN])
        self.kernel.log.clear()
        self.assertEqual(guard.check(), self.SLICE_ID)
        self.assertEqual(self.scans(), [False, False, True, True])

    def test_check_refuses_links_that_do_not_settle(self):
        guard.load()
        self.kernel.new('link', type=guard.BPF_LINK_TYPE_TRACING, attach_type=0, target_btf_id=0,
                        prog_id=0, held=True, opens=[errno.EAGAIN] * (guard.LINK_SCANS + 1))
        self.kernel.log.clear()
        with self.assertRaisesRegex(guard.GuardError, 'do not settle'):
            guard.check()
        self.assertEqual(self.scans(), [False] * guard.LINK_SCANS)
        self.assertNotIn(guard.BPF_MAP_LOOKUP_ELEM, self.commands())

    def test_check_refuses_a_link_program_or_map_that_is_not_the_guard_before_a_lookup(self):
        for part, field, value, message in (
                (0, 'target_btf_id', 1, 'is not attached to bpf_lsm_socket_create'),
                (0, 'attach_type', 1, 'is not attached to bpf_lsm_socket_create'),
                (1, 'type', 1, 'program of .* is not a vsock guard'),
                (1, 'name', b'other', 'program of .* is not a vsock guard'),
                (1, 'maps', 'twice', 'program of .* is not a vsock guard'),
                (2, 'type', 2, 'map of .* is not a vsock guard map'),
                (2, 'key_size', 4, 'map of .* is not a vsock guard map'),
                (2, 'value_size', 8, 'map of .* is not a vsock guard map'),
                (2, 'max_entries', 2, 'map of .* is not a vsock guard map'),
                (2, 'name', b'other', 'map of .* is not a vsock guard map')):
            with self.subTest(part=part, field=field):
                self.reset()
                guard.load()
                obj = self.pinned()[part]
                obj[field] = obj['maps'] * 2 if value == 'twice' else value
                self.kernel.log.clear()
                with self.assertRaisesRegex(guard.GuardError, message):
                    guard.check()
                self.assertNotIn(guard.BPF_MAP_LOOKUP_ELEM, self.commands())

    def test_check_looks_up_the_slice_through_the_map_that_it_checked(self):
        guard.load()
        self.kernel.log.clear()
        self.assertEqual(guard.check(), self.SLICE_ID)
        (checked,) = [fd for cmd, _, fd in self.kernel.log if cmd == guard.BPF_MAP_GET_FD_BY_ID]
        self.assertEqual([attr.map_fd for cmd, attr, _ in self.kernel.log
                          if cmd == guard.BPF_MAP_LOOKUP_ELEM], [checked])
        self.assertEqual(self.commands().count(guard.BPF_OBJ_GET), 1)


class BootTests(unittest.TestCase):
    def test_only_the_early_boot_of_systemd_counts(self):
        for answer, expected in (('initializing\n', True), ('starting\n', False),
                                 ('running\n', False), ('degraded\n', False), ('', False),
                                 (OSError(errno.ENOENT, 'no systemctl'), False),
                                 (subprocess.TimeoutExpired('systemctl', 1), False)):
            with self.subTest(answer=answer):
                failure = answer if isinstance(answer, Exception) else None
                reply = None if failure else mock.Mock(stdout=answer)
                with mock.patch.object(guard.subprocess, 'run', return_value=reply,
                                       side_effect=failure) as run:
                    self.assertEqual(guard.booting(), expected)
                self.assertEqual(run.call_args.args[0], ['systemctl', 'is-system-running'])


class UnitTests(unittest.TestCase):
    def unit(self, name):
        return (SYSTEMD / name).read_text().splitlines()

    def test_vsock_services_run_in_the_slice_only_while_the_guard_runs(self):
        for name, user in (('utexo-enclave@.service', 'User=utexo'),
                           ('utexo-parent@.service', 'User=utexo'),
                           ('vsock-proxy-sandbox.conf', 'DynamicUser=yes')):
            unit = self.unit(name)
            with self.subTest(unit=name):
                for line in (user, 'Slice=utexo.slice', 'Wants=utexo-vsock-guard.service',
                             f'ExecStartPre=+{GUARD_PATH} check', 'NoNewPrivileges=yes',
                             'ProtectSystem=strict', 'ProtectHome=yes', 'PrivateTmp=yes'):
                    self.assertIn(line, unit)
                self.assertTrue(any(re.fullmatch(r'After=utexo-vsock-guard\.service.*', line)
                                    for line in unit))
                families = [line for line in unit if line.startswith('RestrictAddressFamilies=')]
                self.assertEqual(len(families), 1)
                self.assertIn('AF_VSOCK', families[0].split('=')[1].split())

    def test_the_enclave_units_share_a_start_lock_that_outlives_each_unit(self):
        unit = self.unit('utexo-enclave@.service')
        self.assertIn('RuntimeDirectory=utexo', unit)
        self.assertIn('RuntimeDirectoryPreserve=yes', unit)
        for ctl in ((SYSTEMD / 'utexo-enclave-ctl.sh').read_text(), HOST.read_text()):
            self.assertIn('LOCK="${UTEXO_ENCLAVE_LOCK:-/run/utexo/enclave-start.lock}"', ctl)

    def test_the_guard_loads_in_the_slice_before_sysinit(self):
        unit = self.unit('utexo-vsock-guard.service')
        for line in ('Slice=utexo.slice', 'DefaultDependencies=no', 'RemainAfterExit=yes',
                     f'ExecStart={GUARD_PATH} load', 'WantedBy=sysinit.target'):
            self.assertIn(line, unit)
        self.assertNotIn('ExecStop', '\n'.join(unit))

    def test_users_other_than_root_log_in_only_after_the_guard_check(self):
        unit = self.unit('user-sessions-vsock-guard.conf')
        for line in ('After=utexo-vsock-guard.service', f'ExecStartPre=+{GUARD_PATH} check'):
            self.assertIn(line, unit)
        # A stop of the guard unit with its slice must not stop the user sessions.
        self.assertFalse([line for line in unit if line.startswith(('Requires=', 'BindsTo=', 'Requisite='))])

    def test_a_proxy_counts_as_started_once_it_listens_on_its_vsock_port(self):
        self.assertIn('ExecStartPost=+/usr/local/lib/utexo/vsock-listen-wait %N $MAINPID',
                      self.unit('vsock-proxy-sandbox.conf'))
        with tempfile.TemporaryDirectory() as tmp:
            stubs = Path(tmp)
            # The pauses of the wait return at once.
            (stubs / 'sleep').write_text('#!/bin/sh\n')
            (stubs / 'sleep').chmod(0o755)
            # As ss does, the stub lists the vsock listeners only for -l and --vsock,
            # the process of a socket only for -p, and a header without -H.
            (stubs / 'ss').write_text('''#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
if '-H' not in args:
    print('Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process')
if '-l' in args and '--vsock' in args:
    for local, pid in json.loads(os.environ['RECORDS']):
        users = f' users:(("vsock-proxy",pid={pid},fd=3))' if '-p' in args else ''
        print(f'v_str LISTEN 0 0 {local} *:*{users}')
''')
            (stubs / 'ss').chmod(0o755)
            for unit, records, rc in (
                    ('vsock-proxy-evmrpc', [('3:8002', 1234)], 0),
                    ('vsock-proxy-evmrpc', [('*:8002', 1234)], 0),
                    ('vsock-proxy-kms', [('3:8003', 1234)], 0),
                    # Another port, another process, or the two on different records.
                    ('vsock-proxy-evmrpc', [('3:8003', 1234)], 1),
                    ('vsock-proxy-evmrpc', [('3:8002', 12345)], 1),
                    ('vsock-proxy-evmrpc', [('3:8002', 999), ('3:8003', 1234)], 1),
                    ('vsock-proxy-kms', [], 1),
                    ('vsock-proxy-electrs', [('3:8001', 1234)], 0),
                    ('vsock-proxy-electrs', [('3:8002', 1234)], 1),
                    ('unknown-proxy', [('3:8001', 1234)], 1)):
                with self.subTest(unit=unit, records=records):
                    result = subprocess.run(['/bin/sh', str(SYSTEMD / 'vsock-listen-wait.sh'), unit, '1234'],
                                            capture_output=True, text=True, timeout=60,
                                            env=dict(PATH=f'{stubs}:{os.environ["PATH"]}',
                                                     RECORDS=json.dumps(records)))
                    self.assertEqual(result.returncode, rc, result.stderr)

    def test_host_prep_looks_for_the_pin_that_a_boot_gives_the_guard(self):
        self.assertEqual(guard.LINK_PIN, '/sys/fs/bpf/utexo-vsock/boot-link')
        self.assertIn(f'if [ ! -e {guard.LINK_PIN} ]; then', PREP.read_text())

    def test_host_prep_installs_the_standalone_files(self):
        text = PREP.read_text()
        for target, standalone in ((GUARD_PATH, 'utexo-vsock-guard.py'),
                                   ('/etc/systemd/system/utexo.slice', 'utexo.slice'),
                                   ('/etc/systemd/system/utexo-vsock-guard.service',
                                    'utexo-vsock-guard.service'),
                                   ('/usr/local/sbin/utexo-run', 'utexo-run.sh'),
                                   ('"$SANDBOX"', 'vsock-proxy-sandbox.conf'),
                                   ('/etc/systemd/system/systemd-user-sessions.service.d/50-utexo-vsock-guard.conf',
                                    'user-sessions-vsock-guard.conf'),
                                   ('/usr/local/lib/utexo/vsock-listen-wait', 'vsock-listen-wait.sh'),
                                   ('/etc/udev/rules.d/99-nitro-enclaves.rules', '99-nitro-enclaves.rules'),
                                   ('/etc/tmpfiles.d/10-nitro-enclaves.conf', '10-nitro-enclaves.tmpfiles.conf'),
                                   ('/usr/local/lib/utexo/nitro-access', 'nitro-access.py')):
            with self.subTest(file=standalone):
                self.assertEqual(heredoc(text, target), (SYSTEMD / standalone).read_text())


class EvmRpcPrepTests(unittest.TestCase):
    """deploy/host-prep-evmrpc.sh on a fake root, with stub host tools."""

    def test_a_new_allowlist_is_readable_for_the_dynamic_user_under_a_strict_umask(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root, stubs = base / 'root', base / 'bin'
            (root / 'etc/systemd/system').mkdir(parents=True)
            stubs.mkdir()
            for name, body in (('curl', 'sys.stdin.read()\nprint(\'{"result": "0xa4b1"}\')\n'),
                               ('jq', 'print(json.load(sys.stdin)["result"])\n'),
                               ('systemctl', ''), ('sleep', '')):
                (stubs / name).write_text('#!/usr/bin/env python3\nimport json, sys\n' + body)
                (stubs / name).chmod(0o755)
            script = base / 'host-prep-evmrpc.sh'
            script.write_text((ROOT / 'deploy/host-prep-evmrpc.sh').read_text().replace('/etc/', f'{root}/etc/'))
            result = subprocess.run(['bash', '-c', 'umask 077; exec bash "$0"', str(script)],
                                    capture_output=True, text=True, timeout=60,
                                    env=dict(PATH=f'{stubs}:{os.environ["PATH"]}',
                                             EVM_RPC_HOST='rpc.example.test'))
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            allowlist = root / 'etc/nitro_enclaves/vsock-proxy-evmrpc.yaml'
            self.assertEqual(allowlist.read_text(), 'allowlist:\n- {address: rpc.example.test, port: 443}\n')
            self.assertEqual(allowlist.stat().st_mode & 0o777, 0o644)


class UtexoRunTests(unittest.TestCase):
    """utexo-run with stub systemd-run, runuser and guard that log their arguments."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='utexo-run-')
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.calls = self.base / 'calls.jsonl'
        log = ('''#!/usr/bin/env python3
import json, os, pathlib, sys
with open(os.environ['CALLS'], 'a') as out:
    out.write(json.dumps([pathlib.Path(sys.argv[0]).name, sys.argv[1:]]) + '\\n')
''')
        for name, body in (('systemd-run', "command = sys.argv[sys.argv.index('--') + 1:]\n"
                                            "os.execvp(command[0], command)\n"),
                           ('runuser', "command = sys.argv[sys.argv.index('--') + 1:]\n"
                                       "os.execvp(command[0], command)\n"),
                           ('vsock-guard', "sys.exit(int(os.environ.get('GUARD_RC', '0')))\n")):
            stub = self.base / name
            stub.write_text(log + body)
            stub.chmod(0o755)
        text = (SYSTEMD / 'utexo-run.sh').read_text()
        self.assertIn(GUARD_PATH, text)
        self.wrapper = self.base / 'utexo-run'
        self.wrapper.write_text(text.replace(GUARD_PATH, str(self.base / 'vsock-guard')))

    def run_wrapper(self, *command, **env):
        return subprocess.run(['bash', str(self.wrapper), *command], cwd=self.base,
                              capture_output=True, text=True, timeout=30,
                              env=dict(PATH=f'{self.base}:{os.environ["PATH"]}',
                                       CALLS=str(self.calls), **env))

    def test_the_command_keeps_the_caller_environment_directory_and_status(self):
        # The CLI reads launch values from its environment and relative paths from
        # its directory. A transient service would start it in / with neither.
        result = self.run_wrapper('sh', '-c', 'echo "$EVM_RPC_HOST $(pwd -P)"; exit 7',
                                  EVM_RPC_HOST='rpc.example.test')
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertEqual(result.stdout, f'rpc.example.test {self.base.resolve()}\n')
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.assertEqual([name for name, _ in calls], ['systemd-run', 'vsock-guard', 'runuser'])
        # A fixed description: systemd logs it, and the command can hold a secret.
        self.assertEqual(calls[0][1][:8], ['--quiet', '--scope', '--slice=utexo.slice',
                                          '--expand-environment=no', '--description=utexo-run',
                                          '--property=Wants=utexo-vsock-guard.service',
                                          '--property=After=utexo-vsock-guard.service', '--'])
        self.assertEqual(calls[1][1], ['check'])
        self.assertEqual(calls[2][1][:4], ['-u', 'utexo', '--', 'sh'])

    def test_the_command_receives_literal_arguments(self):
        result = self.run_wrapper('printf', '%s\\n', '${HOME}')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, '${HOME}\n')

    def test_the_command_does_not_run_when_the_guard_check_fails(self):
        result = self.run_wrapper('sh', '-c', 'echo ran', GUARD_RC='1')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.assertEqual([name for name, _ in calls], ['systemd-run', 'vsock-guard'])

    def test_no_command_is_a_usage_error(self):
        result = self.run_wrapper()
        self.assertEqual(result.returncode, 2)
        self.assertIn('usage: utexo-run', result.stderr)
        self.assertFalse(self.calls.exists())


class HostPrepTests(unittest.TestCase):
    """host-prep-vsock.sh on a fake root, with stub host tools."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='host-prep-vsock-')
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.root = self.base / 'root'
        self.bin = self.base / 'bin'
        self.bin.mkdir()
        self.calls = self.base / 'calls.jsonl'
        for folder in ('etc/systemd/system', 'sys/kernel/btf', 'sys/kernel/security',
                       'sys/fs/cgroup', 'var/lib', 'usr/local'):
            (self.root / folder).mkdir(parents=True)
        (self.root / 'sys/kernel/btf/vmlinux').write_bytes(b'btf')
        (self.root / 'sys/fs/cgroup/cgroup.controllers').write_text('cpu memory\n')
        self.lsm('lockdown,capability,yama,apparmor,bpf')
        self.users = self.base / 'users.json'
        self.users.write_text(json.dumps({'groups': {'ne': ['ubuntu'], 'ubuntu': []}, 'gids': {'ubuntu': 1000},
                                          'passwd': {'ubuntu': ['/bin/bash', 1000, 1000]}}))
        self.nsswitch('passwd:         files systemd\ngroup:          files systemd\n')
        stub = self.bin / 'host-tool'
        stub.write_text('''#!/usr/bin/env python3
import json, os, pathlib, sys
base = pathlib.Path(os.environ['TEST_BASE'])
name, args = pathlib.Path(sys.argv[0]).name, sys.argv[1:]
with (base / 'calls.jsonl').open('a') as out:
    out.write(json.dumps([name, args]) + '\\n')
# FAIL names a call that fails after FAIL_SKIP calls of it pass.
if ' '.join([name] + args) == os.environ.get('FAIL'):
    seen = base / 'fail-seen'
    count = int(seen.read_text()) if seen.exists() else 0
    seen.write_text(str(count + 1))
    if count >= int(os.environ.get('FAIL_SKIP', '0')):
        sys.exit(3)
users_file = base / 'users.json'
users = json.loads(users_file.read_text())
def gid_of(group):
    return users.get('gids', {}).get(group, 986 if group == 'ne' else 999)
if name == 'uname' and args == ['-m']:
    print(os.environ.get('TEST_ARCH', 'x86_64'))
elif name == 'uname' and args == ['-r']:
    print(os.environ.get('TEST_KERNEL', '7.0.0-1018-aws'))
elif name == 'systemd-run':
    sys.exit(0 if args == ['--expand-environment=no', '--version'] else 1)
elif name == 'dpkg-query':
    print(os.environ.get('TEST_PACKAGES', 'ii  linux-aws\\nii  linux-headers-aws\\nii  linux-image-7.0.0-1018-aws\\n'
                         'ii  linux-image-aws\\nun  linux-image\\nii  linux-libc-dev\\nrc  linux-tools-aws'))
elif name == 'id':
    if args == ['-u']: print(os.environ.get('TEST_UID', '0'))
    elif args[0] == '-nG':
        if args[1] not in users['passwd']: sys.exit(1)
        print(' '.join([args[1]] + [g for g, m in users['groups'].items() if args[1] in m]))
    elif args[0] == '-G':
        if args[1] not in users['passwd']: sys.exit(1)
        entry = users['passwd'][args[1]]
        primary = entry[2] if isinstance(entry, list) and len(entry) > 2 else 999
        print(' '.join([str(primary)] + [str(gid_of(g)) for g, m in users['groups'].items() if args[1] in m]))
elif name == 'getent' and args == ['group']:
    for key, members in users['groups'].items():
        print(f"{key}:x:{gid_of(key)}:{','.join(members)}")
    for key, gid, members in users.get('records', []):
        print(f"{key}:x:{gid}:{','.join(members)}")
elif name == 'getent' and args == ['passwd']:
    for key, entry in users['passwd'].items():
        entry = [entry] if isinstance(entry, str) else entry
        shell, uid, gid, home = list(entry) + [999, 999, f'{base}/root/var/lib/{key}'][len(entry) - 1:]
        print(f"{key}:x:{uid}:{gid}::{home}:{shell}")
elif name == 'getent':
    kind, key = args
    if kind == 'group' and key in users['groups']:
        print(f"{key}:x:{gid_of(key)}:{','.join(users['groups'][key])}")
    elif kind == 'passwd' and key in users['passwd']:
        # A shell, or [shell, uid, gid] or [shell, uid, gid, home]. The default home is
        # in the fake root, like the paths of the script.
        entry = users['passwd'][key]
        entry = [entry] if isinstance(entry, str) else entry
        shell, uid, gid, home = list(entry) + [999, 999, f'{base}/root/var/lib/{key}'][len(entry) - 1:]
        print(f"{key}:x:{uid}:{gid}::{home}:{shell}")
    else:
        sys.exit(2)
elif name == 'groupadd':
    users['groups'][args[-1]] = []
elif name == 'useradd':
    users['passwd'][args[-1]] = args[args.index('--shell') + 1]
    users['groups'][args[-1]] = []
elif name == 'usermod':
    group = users['groups'][args[args.index('-aG') + 1]]
    if args[-1] not in group: group.append(args[-1])
elif name == 'gpasswd' and os.environ.get('GPASSWD_NOOP') != '1':
    users['groups'][args[-1]].remove(args[args.index('-d') + 1])
elif name == 'install':
    if '-d' in args:
        for arg in args[1:]:
            if arg.startswith('/'): pathlib.Path(arg).mkdir(parents=True, exist_ok=True)
    else:
        pathlib.Path(args[-1]).write_bytes(pathlib.Path(args[-2]).read_bytes())
elif name == 'guard-check':
    sys.exit(int(os.environ.get('GUARD_RC', '0')))
elif name == 'access-check':
    sys.exit(int(os.environ.get('ACCESS_RC', '0')))
elif name == 'mv':
    sys.exit(1)
elif name == 'stat':
    print(os.environ.get('HOME_STAT', 'utexo 750'))
elif name == 'systemctl' and args == ['daemon-reload']:
    # The drop-in of the metrics reporter that this reload loads, or None.
    dropin = base / 'root/etc/systemd/system/utexo-enclave-metrics.service.d/50-utexo-user.conf'
    with (base / 'reloads.jsonl').open('a') as out:
        out.write(json.dumps(dropin.read_text() if dropin.exists() else None) + '\\n')
elif name == 'systemctl' and args[:3] == ['show', '-P', 'ActiveState']:
    if args[3] == 'utexo-vsock-guard.service':
        print(os.environ.get('GUARD_STATE', 'inactive'))
    elif args[3] in os.environ.get('FAILED_UNITS', '').split():
        print('failed')
    else:
        print('active' if args[3] in os.environ.get('ACTIVE_UNITS', '').split() else 'inactive')
elif name == 'journalctl':
    print(os.environ.get('LOADER_LINE', 'vsock guard: load failed: the loader error'))
users_file.write_text(json.dumps(users))
''')
        stub.chmod(0o755)
        for name in ('id', 'uname', 'getent', 'groupadd', 'useradd', 'usermod', 'gpasswd', 'install',
                     'systemctl', 'systemd-run', 'guard-check', 'stat', 'journalctl', 'udevadm', 'systemd-tmpfiles',
                     'access-check', 'dpkg-query', 'apt-mark'):
            (self.bin / name).symlink_to(stub)
        prefix = f'{self.root}/'
        text = PREP.read_text()
        for folder in ('/etc/', '/sys/', '/var/lib/', '/usr/local/'):
            text = text.replace(folder, prefix + folder[1:])
        # The checks need a kernel. The stubs answer for them.
        text = text.replace(f'{prefix}usr/local/lib/utexo/vsock-guard check ||', 'guard-check ||')
        text = text.replace(f'{prefix}usr/local/lib/utexo/nitro-access ||', 'access-check ||')
        self.assertIn('guard-check ||', text)
        self.assertIn('access-check ||', text)
        self.script = self.base / 'host-prep-vsock.sh'
        self.script.write_text(text)

    def nsswitch(self, text):
        (self.root / 'etc/nsswitch.conf').write_text(text)

    def lsm(self, value):
        (self.root / 'sys/kernel/security/lsm').write_text(value)

    def run_prep(self, **env):
        return subprocess.run(
            ['bash', str(self.script)], capture_output=True, text=True, timeout=60,
            env=dict(PATH=f'{self.bin}:{os.environ["PATH"]}', TEST_BASE=str(self.base), **env))

    def guard_since_boot(self):
        """The pin that a boot with the guard leaves."""
        pin = self.root / 'sys/fs/bpf/utexo-vsock/boot-link'
        pin.parent.mkdir(parents=True)
        pin.write_text('')

    def ordered_calls(self, *names):
        return [[tool] + args for tool, args in map(json.loads, self.calls.read_text().splitlines())
                if tool in names]

    def calls_of(self, name):
        if not self.calls.exists():
            return []
        return [args for tool, args in map(json.loads, self.calls.read_text().splitlines())
                if tool == name]

    def test_the_first_run_installs_the_guard_for_the_next_boot_and_restarts_nothing(self):
        result = self.run_prep(ACTIVE_UNITS='vsock-proxy-evmrpc.service')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        users = json.loads(self.users.read_text())
        self.assertEqual(users['groups']['ne'], ['utexo'])
        self.assertEqual(users['passwd']['utexo'], '/usr/sbin/nologin')
        guard_file = self.root / 'usr/local/lib/utexo/vsock-guard'
        self.assertTrue(os.access(guard_file, os.X_OK))
        self.assertTrue(os.access(self.root / 'usr/local/sbin/utexo-run', os.X_OK))
        for proxy in ('evmrpc', 'kms'):
            dropin = self.root / f'etc/systemd/system/vsock-proxy-{proxy}.service.d/50-utexo-sandbox.conf'
            self.assertIn('DynamicUser=yes', dropin.read_text())
        # The access to the Nitro device applies at once, and its check runs after it.
        tmpfiles = self.root / 'etc/tmpfiles.d/10-nitro-enclaves.conf'
        self.assertTrue((self.root / 'etc/udev/rules.d/99-nitro-enclaves.rules').is_file())
        self.assertTrue(tmpfiles.is_file())
        self.assertTrue(os.access(self.root / 'usr/local/lib/utexo/nitro-access', os.X_OK))
        self.assertEqual(self.ordered_calls('udevadm', 'systemd-tmpfiles', 'access-check'),
                         [['udevadm', 'control', '--reload'],
                          ['udevadm', 'trigger', '--action=change', '--sysname-match=nitro_enclaves'],
                          ['udevadm', 'settle'], ['systemd-tmpfiles', '--create', str(tmpfiles)],
                          ['access-check']])
        gate = self.root / 'etc/systemd/system/systemd-user-sessions.service.d/50-utexo-vsock-guard.conf'
        self.assertRegex(gate.read_text(), rf'ExecStartPre=\+\S*{GUARD_PATH} check')
        # The guard attaches at the next boot; until then nothing starts again.
        self.assertEqual(self.ordered_calls('systemctl', 'guard-check'),
                         [['systemctl', 'mask', 'sshd-vsock.socket'],
                          ['systemctl', 'show', '-P', 'ActiveState', 'sshd-vsock.socket'],
                          ['systemctl', 'daemon-reload'],
                          ['systemctl', 'enable', 'utexo-vsock-guard.service'],
                          ['systemctl', 'show', '-P', 'ActiveState', 'utexo-vsock-guard.service']])
        self.assert_warning_before(result.stdout, 'then reboot the host, and run this script again')
        self.assertNotIn('DONE', result.stdout)
        # A second run changes no file and adds the user to no group again.
        before = {p: p.read_bytes() for p in self.root.rglob('*') if p.is_file()}
        self.assertEqual(self.run_prep().returncode, 0)
        self.assertEqual({p: p.read_bytes() for p in self.root.rglob('*') if p.is_file()}, before)
        self.assertEqual(json.loads(self.users.read_text())['groups']['ne'], ['utexo'])

    def assert_warning_before(self, out, instruction):
        warning = 'Before it, make sure that each signer can get its seed again: a burn signer from a live donor'
        self.assertIn(warning, out)
        self.assertIn(instruction, out)
        self.assertLess(out.index(warning), out.index(instruction))

    def test_the_seed_warning_comes_before_the_reboot_for_bpf(self):
        self.lsm('lockdown,capability,yama,apparmor')
        result = self.run_prep()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assert_warning_before(result.stdout, 'then add bpf to the lsm= kernel parameter, reboot')

    def loader_refusal_after_boot(self):
        """The line that the loader logs when a first guard would attach after boot."""
        stderr = io.StringIO()
        with mock.patch.multiple(guard, require_bpf_lsm=lambda: None, slice_cgroup_id=lambda: 1,
                                 hook_btf_id=lambda: 1, booting=lambda: False,
                                 attached_guard=mock.Mock(side_effect=guard.GuardError('no pin'))), \
                mock.patch('sys.stderr', stderr):
            self.assertEqual(guard.main(['vsock-guard', 'load']), 1)
        line = stderr.getvalue().strip()
        self.assertIn('a first guard attaches only at boot', line)
        return line

    def test_a_guard_unit_that_failed_after_boot_still_waits_for_the_reboot(self):
        # The metrics timer or a proxy wants the guard and starts it before the reboot.
        result = self.run_prep(GUARD_STATE='failed', LOADER_LINE=self.loader_refusal_after_boot())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_warning_before(result.stdout, 'then reboot the host, and run this script again')
        self.assertNotIn('ERROR', result.stdout)

    def test_a_guard_that_failed_at_boot_stops_the_run_with_its_first_error(self):
        first = 'vsock guard: load failed: kernel BTF has type kind 20, which this script cannot read'
        result = self.run_prep(GUARD_STATE='failed',
                               LOADER_LINE=first + '\n' + self.loader_refusal_after_boot())
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('ERROR: the vsock guard failed in this boot: ' + first + '\n', result.stdout)
        self.assertNotIn('reboot', result.stdout.lower())

    def test_the_kernel_packages_of_the_running_flavour_go_on_hold_before_the_guard(self):
        result = self.run_prep()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.calls_of('apt-mark'), [['hold', 'linux-aws', 'linux-headers-aws', 'linux-image-aws']])
        calls = self.ordered_calls('apt-mark', 'systemctl')
        self.assertLess(calls.index(['apt-mark', 'hold', 'linux-aws', 'linux-headers-aws', 'linux-image-aws']),
                        calls.index(['systemctl', 'enable', 'utexo-vsock-guard.service']))
        for kernel, packages in (('7.0.0-1018-generic', ''), ('7.0.0-1018-aws', 'un  linux-aws')):
            with self.subTest(kernel=kernel):
                self.setUp()
                result = self.run_prep(TEST_KERNEL=kernel, TEST_PACKAGES=packages)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.calls_of('apt-mark'), [])
                self.assertIn('no kernel package of the flavour', result.stdout)

    def test_a_kernel_release_without_a_flavour_is_refused_before_the_guard(self):
        result = self.run_prep(TEST_KERNEL='7.0.0')
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('cannot read the kernel flavour of 7.0.0', result.stdout)
        self.assertNotIn(['enable', 'utexo-vsock-guard.service'], self.calls_of('systemctl'))

    def test_a_guard_pinned_at_another_path_needs_a_reboot(self):
        legacy = self.root / 'sys/fs/bpf/utexo-vsock/link'
        legacy.parent.mkdir(parents=True)
        legacy.write_text('')
        result = self.run_prep(GUARD_STATE='active', ACTIVE_UNITS='vsock-proxy-evmrpc.service')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_warning_before(result.stdout, 'then reboot the host, and run this script again')
        self.assertNotIn('DONE', result.stdout)
        self.assertEqual([args for args in self.calls_of('systemctl')
                          if args[0] in ('restart', 'try-restart')], [])

    def test_after_a_boot_with_the_guard_the_run_checks_it_and_restarts_the_running_proxies(self):
        self.guard_since_boot()
        result = self.run_prep(ACTIVE_UNITS='vsock-proxy-evmrpc.service vsock-proxy-kms.service')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        # The guard of this run loads and passes its check before the proxies start again.
        self.assertEqual(self.ordered_calls('systemctl', 'guard-check'),
                         [['systemctl', 'mask', 'sshd-vsock.socket'],
                          ['systemctl', 'show', '-P', 'ActiveState', 'sshd-vsock.socket'],
                          ['systemctl', 'daemon-reload'],
                          ['systemctl', 'enable', 'utexo-vsock-guard.service'],
                          ['systemctl', 'restart', 'utexo-vsock-guard.service'], ['guard-check'],
                          ['systemctl', 'show', '-P', 'ActiveState', 'vsock-proxy-evmrpc.service'],
                          ['systemctl', 'try-restart', 'vsock-proxy-evmrpc.service'],
                          ['systemctl', 'show', '-P', 'ActiveState', 'vsock-proxy-kms.service'],
                          ['systemctl', 'try-restart', 'vsock-proxy-kms.service']])
        self.assertIn('DONE: the vsock guard has run since boot', result.stdout)
        self.assertIn('next, for one CID at a time', result.stdout)

    def test_the_ssh_server_of_systemd_on_vsock_stays_masked_and_stopped(self):
        for env, then in (({}, []), ({'ACTIVE_UNITS': 'sshd-vsock.socket'}, [['stop', 'sshd-vsock.socket']]),
                          ({'FAILED_UNITS': 'sshd-vsock.socket'}, [['reset-failed', 'sshd-vsock.socket']])):
            with self.subTest(env=env):
                self.setUp()
                result = self.run_prep(**env)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual([args for args in self.calls_of('systemctl') if 'sshd-vsock.socket' in args],
                                 [['mask', 'sshd-vsock.socket'],
                                  ['show', '-P', 'ActiveState', 'sshd-vsock.socket']] + then)
        for fail, message in (('systemctl mask sshd-vsock.socket', None),
                              ('systemctl show -P ActiveState sshd-vsock.socket',
                               'cannot read the state of sshd-vsock.socket'),
                              ('systemctl stop sshd-vsock.socket', None)):
            with self.subTest(fail=fail):
                self.setUp()
                result = self.run_prep(FAIL=fail, ACTIVE_UNITS='sshd-vsock.socket')
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertNotIn('then reboot the host', result.stdout)
                if message:
                    self.assertIn(message, result.stdout)

    def test_a_proxy_that_does_not_run_or_that_the_host_lacks_is_not_restarted(self):
        self.guard_since_boot()
        result = self.run_prep(ACTIVE_UNITS='vsock-proxy-evmrpc.service')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual([args for args in self.calls_of('systemctl') if args[0] == 'try-restart'],
                         [['try-restart', 'vsock-proxy-evmrpc.service']])

    def test_a_failed_guard_restart_check_state_query_or_proxy_restart_stops_the_run(self):
        evmrpc_state = ['systemctl', 'show', '-P', 'ActiveState', 'vsock-proxy-evmrpc.service']
        kms_state = ['systemctl', 'show', '-P', 'ActiveState', 'vsock-proxy-kms.service']
        for fail, env, after in (
                ('systemctl restart utexo-vsock-guard.service', {}, ['guard-check']),
                (None, {'GUARD_RC': '1'}, evmrpc_state),
                (' '.join(evmrpc_state), {}, ['systemctl', 'try-restart', 'vsock-proxy-evmrpc.service']),
                ('systemctl try-restart vsock-proxy-evmrpc.service', {}, kms_state)):
            with self.subTest(fail=fail, env=env):
                self.setUp()
                self.guard_since_boot()
                result = self.run_prep(ACTIVE_UNITS='vsock-proxy-evmrpc.service vsock-proxy-kms.service',
                                       **(dict(FAIL=fail) if fail else {}), **env)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertNotIn('DONE', result.stdout)
                self.assertNotIn(after, self.ordered_calls('systemctl', 'guard-check'))
        # Without the pin, a failed query of the guard state stops the run too.
        self.setUp()
        result = self.run_prep(FAIL='systemctl show -P ActiveState utexo-vsock-guard.service')
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('cannot read the state of utexo-vsock-guard.service', result.stdout)
        self.assertNotIn('then reboot the host', result.stdout)
        self.setUp()
        self.guard_since_boot()
        self.assertIn('the vsock guard does not run', self.run_prep(GUARD_RC='1').stdout)

    def test_the_proxy_allowlists_become_readable_for_the_dynamic_users(self):
        allowlist = self.root / 'etc/nitro_enclaves/vsock-proxy-evmrpc.yaml'
        allowlist.parent.mkdir(parents=True)
        allowlist.write_text('allowlist:\n- {address: rpc.example.test, port: 443}\n')
        allowlist.chmod(0o600)
        result = self.run_prep()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(allowlist.stat().st_mode & 0o777, 0o644)
        self.assertFalse((self.root / 'etc/nitro_enclaves/vsock-proxy-kms.yaml').exists())

    def test_a_stopped_install_leaves_the_old_files_whole(self):
        guard_file = self.root / 'usr/local/lib/utexo/vsock-guard'
        guard_file.parent.mkdir(parents=True)
        guard_file.write_text('the guard of an earlier run\n')
        # A run that stops before its first rename.
        (self.bin / 'mv').symlink_to(self.bin / 'host-tool')
        result = self.run_prep()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(guard_file.read_text(), 'the guard of an earlier run\n')
        self.assertEqual([p.name for p in guard_file.parent.iterdir() if not p.name.startswith('.')],
                         ['vsock-guard'])

    def test_refusals_change_nothing(self):
        cases = (
            ('non-root', lambda: None, {'TEST_UID': '1000'}, 'run as root'),
            ('unsupported architecture', lambda: None, {'TEST_ARCH': 'unknown'}, 'requires an x86_64 host'),
            ('systemd-run lacks literal arguments', lambda: None,
             {'FAIL': 'systemd-run --expand-environment=no --version'},
             'requires systemd-run to accept --expand-environment=no'),
            ('no BPF LSM', lambda: self.lsm('lockdown,capability,yama,apparmor'), {},
             'then add bpf to the lsm= kernel parameter, reboot'),
            ('no BTF', lambda: (self.root / 'sys/kernel/btf/vmlinux').unlink(), {}, 'no BTF'),
            ('cgroup v1', lambda: (self.root / 'sys/fs/cgroup/cgroup.controllers').unlink(), {},
             'not a cgroup2'),
            ('bad LSM list', lambda: self.lsm('bpf;reboot'), {}, 'cannot read the LSM list'),
        )
        for name, change, env, message in cases:
            with self.subTest(case=name):
                self.setUp()
                change()
                before = {p: p.read_bytes() for p in self.root.rglob('*') if p.is_file()}
                result = self.run_prep(**env)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(message, result.stdout)
                self.assertEqual({p: p.read_bytes() for p in self.root.rglob('*') if p.is_file()},
                                 before)
                self.assertEqual([tool for tool, _ in map(json.loads,
                                  self.calls.read_text().splitlines())
                                  if tool not in ('id', 'uname', 'systemd-run')] if self.calls.exists() else [], [])

    def test_a_utexo_account_with_other_rights_is_refused_before_it_gets_the_device(self):
        for entry, groups, message in ((['/usr/sbin/nologin', 0, 999], [], 'a GID other than 0'),
                                       (['/usr/sbin/nologin', 999, 0], [], 'a GID other than 0'),
                                       ('/usr/sbin/nologin', ['sudo'], 'is in group sudo')):
            with self.subTest(entry=entry, groups=groups):
                self.setUp()
                users = json.loads(self.users.read_text())
                users['passwd']['utexo'] = entry
                users['groups']['utexo'] = []
                for group in groups:
                    users['groups'][group] = ['utexo']
                self.users.write_text(json.dumps(users))
                result = self.run_prep()
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(message, result.stdout)
                self.assertEqual(self.calls_of('usermod'), [])
                self.assertEqual(self.calls_of('gpasswd'), [])

    def test_a_failed_account_or_group_lookup_stops_the_script(self):
        for call, skip, message in (
                ('id -nG utexo', '0', 'cannot read the account or the groups'),
                ('getent passwd utexo', '1', 'cannot read the account or the groups'),
                ('getent group ne', '1', 'cannot read group ne'),
                ('getent passwd ubuntu', '0', 'cannot read the account ubuntu'),
                ('getent group utexo', '0', 'cannot read group utexo'),
                # A lookup that fails is not a name that does not exist.
                ('getent group ne', '0', 'cannot read group ne'),
                ('getent passwd utexo', '0', 'cannot read the account utexo')):
            with self.subTest(call=call, skip=skip):
                self.setUp()
                result = self.run_prep(FAIL=call, FAIL_SKIP=skip)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(message, result.stdout)
                self.assertEqual(self.calls_of('usermod') + self.calls_of('gpasswd'), [])
                if call in ('getent group ne', 'getent passwd utexo') and skip == '0':
                    self.assertEqual(self.calls_of('groupadd') + self.calls_of('useradd'), [])

    def test_utexo_joins_ne_only_after_ubuntu_has_left_it(self):
        for name, env, message in (('gpasswd fails', {'FAIL': 'gpasswd -d ubuntu ne'}, ''),
                                   ('ubuntu stays in ne', {'GPASSWD_NOOP': '1'},
                                    'ubuntu is still in group ne')):
            with self.subTest(case=name):
                self.setUp()
                result = self.run_prep(**env)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(message, result.stdout)
                self.assertEqual(len(self.calls_of('gpasswd')), 1)
                self.assertEqual(self.calls_of('usermod'), [])

    def test_another_account_in_ne_is_refused_before_any_change(self):
        for member, primary in ((['ubuntu', 'alice'], {}), (['ubuntu'], {'bob': ['/bin/bash', 1001, 986]})):
            with self.subTest(member=member, primary=primary):
                self.setUp()
                users = json.loads(self.users.read_text())
                users['groups']['ne'] = member
                users['passwd'].update(primary)
                self.users.write_text(json.dumps(users))
                result = self.run_prep()
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                name = 'alice' if 'alice' in member else 'bob'
                self.assertIn('only utexo may be in group ne, which can write the log directory of '
                              f'nitro-cli, but it also has {name}.', result.stdout)
                self.assertEqual(self.calls_of('usermod') + self.calls_of('gpasswd'), [])

    def legacy_metrics(self):
        """The reporter unit of a host-prep-metrics.sh that runs it as root."""
        service = self.root / 'etc/systemd/system/utexo-enclave-metrics.service'
        service.write_text('[Service]\nType=oneshot\nExecStart=/usr/local/bin/utexo-enclave-metrics.sh\n')
        return service

    def test_a_root_metrics_reporter_runs_as_utexo_before_utexo_joins_ne(self):
        service = self.legacy_metrics()
        result = self.run_prep(ACTIVE_UNITS='utexo-enclave-metrics.timer utexo-enclave-metrics.service')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        dropin = Path(f'{service}.d/50-utexo-user.conf')
        directives = ['[Unit]', 'Wants=utexo-vsock-guard.service', 'After=utexo-vsock-guard.service',
                      '[Service]', 'User=utexo', 'Slice=utexo.slice',
                      f'ExecStartPre=+{self.root}/usr/local/lib/utexo/vsock-guard check']
        self.assertEqual([line for line in dropin.read_text().splitlines() if line and line[0] != '#'], directives)
        make_dir = ['install', '-d', '-m', '0755', f'{service}.d']
        calls = [call for call in self.ordered_calls('systemctl', 'usermod', 'install')
                 if call[0] != 'install' or call == make_dir]
        # The drop-in loads before the running reporter stops, so each later run is a
        # run as utexo, and only then does utexo join ne.
        self.assertEqual(calls[:4], [make_dir, ['systemctl', 'daemon-reload'],
                                     ['systemctl', 'stop', 'utexo-enclave-metrics.service'],
                                     ['usermod', '-aG', 'ne', 'utexo']])
        first_reload = json.loads((self.base / 'reloads.jsonl').read_text().splitlines()[0])
        self.assertEqual([line for line in first_reload.splitlines() if line and line[0] != '#'], directives)
        self.assertEqual(self.timer_calls(), [])

    def timer_calls(self):
        return [call for call in self.calls_of('systemctl') if 'utexo-enclave-metrics.timer' in call]

    def test_a_failed_step_keeps_utexo_out_of_ne_and_a_retry_leaves_the_timer_as_it_was(self):
        # An armed timer, and one that the operator stopped.
        for timer in ('utexo-enclave-metrics.timer', ''):
            for fail in ('systemctl daemon-reload', 'systemctl stop utexo-enclave-metrics.service'):
                with self.subTest(timer=timer, fail=fail):
                    self.setUp()
                    self.legacy_metrics()
                    units = f'{timer} utexo-enclave-metrics.service'
                    result = self.run_prep(FAIL=fail, ACTIVE_UNITS=units)
                    self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertNotIn('utexo', json.loads(self.users.read_text())['groups']['ne'])
                    # A retry in the same boot completes, and no run touches the timer.
                    result = self.run_prep(ACTIVE_UNITS=units)
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn('utexo', json.loads(self.users.read_text())['groups']['ne'])
                    self.assertEqual(self.timer_calls(), [])
        # Without a reporter unit, the script leaves the metrics alone.
        self.setUp()
        self.assertEqual(self.run_prep().returncode, 0)
        self.assertFalse((self.root / 'etc/systemd/system/utexo-enclave-metrics.service.d').exists())
        self.assertEqual([call for call in self.calls_of('systemctl') if 'utexo-enclave-metrics' in ' '.join(call)],
                         [])

    def test_another_group_with_the_gid_of_ne_is_refused_before_any_change(self):
        for members in (['alice'], []):
            with self.subTest(members=members):
                self.setUp()
                users = json.loads(self.users.read_text())
                users['groups']['nitro'] = members
                users['gids']['nitro'] = 986
                self.users.write_text(json.dumps(users))
                result = self.run_prep()
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn('the groups nitro have the GID of ne (986)', result.stdout)
                self.assertEqual(self.calls_of('usermod') + self.calls_of('gpasswd'), [])

    def test_a_member_of_ne_on_another_record_of_ne_is_refused(self):
        users = json.loads(self.users.read_text())
        users['records'] = [['ne', 986, ['carol']]]
        self.users.write_text(json.dumps(users))
        result = self.run_prep()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('nitro-cli, but it also has carol.', result.stdout)
        self.assertEqual(self.calls_of('usermod') + self.calls_of('gpasswd'), [])

    def test_another_holder_of_the_gid_of_utexo_is_refused_before_any_change(self):
        for name, change, holder in (
                ('member', lambda users: users['groups'].update(utexo=['utexo', 'mallory']), ' mallory.'),
                ('primary', lambda users: users['passwd'].update(eve=['/bin/bash', 1001, 999]), ' eve.'),
                ('alias', lambda users: users['groups'].update(web=[]), ' group:web.')):
            with self.subTest(case=name):
                self.setUp()
                users = json.loads(self.users.read_text())
                users['passwd']['utexo'] = '/usr/sbin/nologin'
                users['groups']['utexo'] = []
                change(users)
                self.users.write_text(json.dumps(users))
                result = self.run_prep()
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn('only utexo may have the GID of group utexo (999), which can read the private '
                              'RPC path, but also' + holder, result.stdout)
                self.assertEqual(self.calls_of('usermod') + self.calls_of('gpasswd'), [])

    def test_another_account_with_the_uid_of_utexo_is_refused(self):
        users = json.loads(self.users.read_text())
        users['passwd']['eve'] = ['/bin/bash', 999, 1001]
        self.users.write_text(json.dumps(users))
        result = self.run_prep()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('the accounts eve have the UID of utexo (999)', result.stdout)
        self.assertEqual(self.calls_of('usermod') + self.calls_of('gpasswd'), [])

    def test_accounts_from_another_source_than_local_files_are_refused(self):
        for text, message in (('passwd: files sss\ngroup: files\n', 'reads passwd from sss'),
                              ('passwd: files systemd\ngroup: files [SUCCESS=merge] ldap\n',
                               'reads group from ldap'),
                              ('passwd:files sss # a comment\n', 'reads passwd from sss')):
            with self.subTest(text=text):
                self.setUp()
                self.nsswitch(text)
                result = self.run_prep()
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(message, result.stdout)
                self.assertEqual(self.calls_of('usermod') + self.calls_of('gpasswd'), [])
        # The defaults of a file without these lines are local files; a comment is no source.
        for text in ('hosts: files dns\n', 'passwd: files # sss once\ngroup: files\n'):
            with self.subTest(text=text):
                self.setUp()
                self.nsswitch(text)
                self.assertEqual(self.run_prep().returncode, 0)
        self.setUp()
        (self.root / 'etc/nsswitch.conf').unlink()
        result = self.run_prep()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertRegex(result.stdout, r'cannot read \S*/etc/nsswitch\.conf')

    def test_a_failed_check_of_the_nitro_access_stops_the_script(self):
        result = self.run_prep(ACCESS_RC='1')
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('users other than root and utexo can use the Nitro device or /run/nitro_enclaves',
                      result.stdout)
        self.assertNotIn('then reboot the host', result.stdout)
        # A failed rule reload stops the script too.
        self.assertNotEqual(self.run_prep(FAIL='udevadm trigger --action=change --sysname-match=nitro_enclaves')
                            .returncode, 0)

    def test_a_failed_lookup_of_the_accounts_or_groups_stops_the_script(self):
        for call, message in (('getent passwd', 'cannot read the accounts'),
                              ('getent group', 'cannot read the groups')):
            with self.subTest(call=call):
                self.setUp()
                result = self.run_prep(FAIL=call)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(message, result.stdout)
                self.assertEqual(self.calls_of('usermod') + self.calls_of('gpasswd'), [])

    def test_a_primary_group_ne_of_ubuntu_or_another_utexo_home_is_refused(self):
        for user, entry, message in (('ubuntu', ['/bin/bash', 1000, 986], 'nitro-cli, but it also has ubuntu.'),
                                     ('utexo', ['/usr/sbin/nologin', 999, 999, '/home/utexo'],
                                      'user utexo has the home /home/utexo')):
            with self.subTest(user=user):
                self.setUp()
                users = json.loads(self.users.read_text())
                users['passwd'][user] = entry
                users['groups'].setdefault(user, [])
                self.users.write_text(json.dumps(users))
                result = self.run_prep()
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(message, result.stdout)
                self.assertEqual(self.calls_of('usermod') + self.calls_of('gpasswd'), [])

    def test_a_service_home_that_others_can_write_is_refused(self):
        for name, make, env in (
                ('link', lambda home: home.symlink_to(self.base), {}),
                ('file', lambda home: home.write_text(''), {}),
                ('owner', Path.mkdir, {'HOME_STAT': 'ubuntu 750'}),
                ('group write', Path.mkdir, {'HOME_STAT': 'utexo 770'}),
                ('other write', Path.mkdir, {'HOME_STAT': 'utexo 1757'})):
            with self.subTest(case=name):
                self.setUp()
                make(self.root / 'var/lib/utexo')
                result = self.run_prep(**env)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn('/var/lib/utexo', result.stdout)
                self.assertEqual(self.calls_of('usermod'), [])

    def test_a_utexo_user_without_its_own_group_is_refused_before_it_gets_the_device(self):
        for groups, message in (({'utexo': []}, 'the primary group of user utexo is not group utexo'),
                                ({}, 'there is no group utexo')):
            with self.subTest(groups=groups):
                self.setUp()
                users = json.loads(self.users.read_text())
                # The primary group of utexo is ne.
                users['passwd']['utexo'] = ['/usr/sbin/nologin', 999, 986]
                users['groups'].update(groups)
                self.users.write_text(json.dumps(users))
                result = self.run_prep()
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(message, result.stdout)
                self.assertEqual(self.calls_of('usermod') + self.calls_of('gpasswd'), [])

    def test_a_utexo_user_with_a_login_shell_is_refused(self):
        users = json.loads(self.users.read_text())
        users['passwd']['utexo'] = '/bin/bash'
        users['groups']['utexo'] = []
        self.users.write_text(json.dumps(users))
        result = self.run_prep()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('user utexo has a login shell', result.stdout)
        self.assertEqual(self.calls_of('usermod'), [])


if __name__ == '__main__':
    unittest.main()
