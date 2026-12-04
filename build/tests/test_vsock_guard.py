"""The vsock guard, its units and host-prep-vsock.sh, with no kernel, root or systemd."""
import ctypes
import errno
import hashlib
import importlib.util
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
    match = re.search(rf"cat > {re.escape(target)} <<'EOF'\n(.*?)\nEOF\n", text, re.S)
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
        self.kernel, self.slice_id = FakeKernel(self.pins), self.SLICE_ID
        # The guard closes descriptors that the fake kernel gave it.
        fake_os = mock.MagicMock(wraps=os)
        fake_os.close = self.kernel.close
        for name, value in (('bpf', self.kernel), ('os', fake_os), ('PIN_DIR', str(self.pins)),
                            ('LINK_PIN', str(self.pins / 'link')),
                            ('require_bpf_lsm', lambda: None),
                            ('slice_cgroup_id', lambda: self.slice_id),
                            ('hook_btf_id', lambda: self.HOOK_ID), ('LINK_SCAN_PAUSE', 0)):
            patcher = mock.patch.object(guard, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def reset(self):
        self.kernel.__init__(self.pins)
        for pin in self.pins.glob('*'):
            pin.unlink()

    def pinned(self):
        """The link of the pin, its program and the map of the program."""
        link = self.kernel.objects[int((self.pins / 'link').read_text())]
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
        self.assertEqual([pin.name for pin in self.pins.iterdir()], ['link'])
        self.assertEqual(self.allowed(), [self.SLICE_ID])
        self.assertEqual(guard.check(), self.SLICE_ID)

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
        self.assertEqual([pin.name for pin in self.pins.iterdir()], ['link'])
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


class UnitTests(unittest.TestCase):
    def unit(self, name):
        return (SYSTEMD / name).read_text().splitlines()

    def test_the_guard_loads_in_the_slice_before_sysinit(self):
        unit = self.unit('utexo-vsock-guard.service')
        for line in ('Slice=utexo.slice', 'DefaultDependencies=no', 'RemainAfterExit=yes',
                     f'ExecStart={GUARD_PATH} load', 'WantedBy=sysinit.target'):
            self.assertIn(line, unit)
        self.assertNotIn('ExecStop', '\n'.join(unit))


if __name__ == '__main__':
    unittest.main()
