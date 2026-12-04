"""deploy/systemd/nitro-access.py, the check that only root and utexo can use the
Nitro device and reach the sockets of the enclaves, and the files that set it up."""
import errno
import importlib.util
import io
import os
from pathlib import Path
import stat
import struct
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
SYSTEMD = ROOT / 'deploy/systemd'
spec = importlib.util.spec_from_file_location('nitro_access', SYSTEMD / 'nitro-access.py')
access = importlib.util.module_from_spec(spec)
spec.loader.exec_module(access)

UTEXO, UBUNTU, NE = 996, 1000, 986
DEV, RUN = '/dev/nitro_enclaves', '/run/nitro_enclaves'
# The ACL attribute format of the Linux headers posix_acl_xattr.h and posix_acl.h,
# written out here so that the tests do not take it from the check.
XATTR_VERSION, NO_ID = 0x0002, 0xFFFFFFFF
ACL_USER_OBJ, ACL_USER, ACL_GROUP_OBJ, ACL_GROUP, ACL_MASK, ACL_OTHER = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


def encode(entries):
    """An ACL attribute in the Linux format."""
    return struct.pack('<I', XATTR_VERSION) + b''.join(struct.pack('<HHI', *entry) for entry in entries)


def acl(perm, uid=UTEXO, group=0, mask=None, other=0):
    """The entries of an ACL: by default the one that host-prep sets."""
    return [(ACL_USER_OBJ, perm, NO_ID), (ACL_USER, perm, uid), (ACL_GROUP_OBJ, group, NO_ID),
            (ACL_MASK, perm if mask is None else mask, NO_ID), (ACL_OTHER, other, NO_ID)]


def text(perm):
    return ''.join(letter for letter, bit in zip('rwx', (4, 2, 1)) if perm & bit)


class NitroAccessTests(unittest.TestCase):
    def setUp(self):
        # A path, its mode, owner, group, access ACL and default ACL, as host-prep sets them.
        self.files = {DEV: [stat.S_IFCHR | 0o660, 0, 0, encode(acl(6)), None],
                      RUN: [stat.S_IFDIR | 0o770, 0, 0, encode(acl(7)), None]}
        self.user = mock.Mock(pw_uid=UTEXO)

    def lstat(self, path):
        if path not in self.files:
            raise FileNotFoundError(errno.ENOENT, 'No such file or directory', path)
        mode, uid, gid = self.files[path][:3]
        return os.stat_result((mode, 0, 0, 1, uid, gid, 0, 0, 0, 0))

    def getxattr(self, path, name, follow_symlinks=True):
        self.assertFalse(follow_symlinks)
        data = self.files[path][3 if name == 'system.posix_acl_access' else 4]
        if data is None:
            raise OSError(errno.ENODATA, 'No data available', path)
        return data

    def getpwnam(self, name):
        self.assertEqual(name, 'utexo')
        if self.user is None:
            raise KeyError("getpwnam(): name not found: 'utexo'")
        return self.user

    def check(self):
        with mock.patch.object(access.os, 'lstat', self.lstat), \
                mock.patch.object(access.os, 'getxattr', self.getxattr, create=True), \
                mock.patch.object(access.pwd, 'getpwnam', self.getpwnam), \
                mock.patch('sys.stderr', new_callable=io.StringIO) as err:
            return access.main(), err.getvalue()

    def test_the_access_that_host_prep_sets_passes_with_or_without_the_device(self):
        self.assertEqual(self.check(), (0, ''))
        del self.files[DEV]
        self.assertEqual(self.check(), (0, ''))

    def test_each_other_access_is_a_fault(self):
        other_acl = f'{RUN} has an ACL other than u::rwx,u:utexo:rwx,g::-,m::rwx,o::-'
        cases = [
            ('the device belongs to utexo', DEV, 1, UTEXO, f'{DEV} does not belong to root:root'),
            ('the device is in the ne group', DEV, 2, NE, f'{DEV} does not belong to root:root'),
            ('the directory belongs to utexo', RUN, 1, UTEXO, f'{RUN} does not belong to root:root'),
            ('the device is a file', DEV, 0, stat.S_IFREG | 0o660, f'{DEV} is not a character device'),
            ('the directory is a link', RUN, 0, stat.S_IFLNK | 0o777, f'{RUN} is not a directory'),
            ('a sticky directory', RUN, 0, stat.S_IFDIR | stat.S_ISVTX | 0o770,
             f'{RUN} has a setuid, setgid or sticky bit'),
            ('no ACL', DEV, 3, None, f'{DEV} has an ACL other than u::rw,u:utexo:rw,g::-,m::rw,o::-'),
            ('the group can use it', DEV, 3, encode(acl(6, group=6)), f'{DEV} has an ACL other than'),
            ('other users can read it', RUN, 3, encode(acl(7, other=4)), other_acl),
            ('another named user', RUN, 3, encode(acl(7)[:2] + [(ACL_USER, 7, UBUNTU)] + acl(7)[2:]),
             other_acl),
            ('a named group', RUN, 3, encode(acl(7)[:3] + [(ACL_GROUP, 7, NE)] + acl(7)[3:]), other_acl),
            ('the named user is not utexo', RUN, 3, encode(acl(7, uid=UBUNTU)), other_acl),
            ('the mask keeps utexo out', RUN, 3, encode(acl(7, mask=0)), other_acl),
            ('a default ACL', RUN, 4, encode(acl(7)), f'{RUN} has a default ACL'),
            ('an ACL of another format', RUN, 3, struct.pack('<I', 1), 'cannot check: an ACL of an unknown format'),
        ]
        for name, path, field, value, message in cases:
            with self.subTest(name):
                self.setUp()
                self.files[path][field] = value
                rc, err = self.check()
                self.assertEqual(rc, 1, err)
                self.assertIn(f'nitro access: {message}', err)
        with self.subTest('no directory'):
            self.setUp()
            del self.files[RUN]
            self.assertEqual(self.check(), (1, f'nitro access: {RUN} is missing\n'))
        with self.subTest('no utexo'):
            self.setUp()
            self.user = None
            rc, err = self.check()
            self.assertEqual(rc, 1)
            self.assertIn('nitro access: cannot check:', err)

    @unittest.skipUnless(hasattr(os, 'setxattr'), 'the kernel format needs Linux')
    def test_the_kernel_gives_back_the_acl_in_the_parsed_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            entries = acl(7, uid=os.getuid() + 1)
            try:
                os.setxattr(tmp, 'system.posix_acl_access', encode(entries))
            except OSError as error:
                # Only a file system without POSIX ACLs skips: the kernel refuses a bad ACL too.
                if error.errno not in (errno.EOPNOTSUPP, errno.ENOTSUP):
                    raise
                self.skipTest(f'this file system has no POSIX ACL: {error}')
            self.assertEqual(access.acl(tmp, 'system.posix_acl_access'),
                             [(tag, perm, uid if tag == ACL_USER else None) for tag, perm, uid in entries])
            self.assertIsNone(access.acl(tmp, 'system.posix_acl_default'))

    def test_the_rule_and_the_tmpfiles_lines_set_the_access_that_the_check_wants(self):
        def lines(name):
            return [line for line in (SYSTEMD / name).read_text().splitlines() if line and line[0] != '#']
        self.assertEqual(sorted(lines('10-nitro-enclaves.tmpfiles.conf')), sorted(
            ['d /run/nitro_enclaves 0700 root root -'] +
            [f'a {path} - - - - u::{text(perm)},u:utexo:{text(perm)},g::-,m::{text(perm)},o::-'
             for path, _, _, perm, _ in access.PATHS]))
        # Each event of the device sets the mode, so the rule sets the ACL again.
        self.assertEqual(lines('99-nitro-enclaves.rules'), [
            'KERNEL=="nitro_enclaves", OWNER:="root", GROUP:="root", MODE:="0600", '
            'RUN+="/usr/bin/systemd-tmpfiles --create --prefix=/dev/nitro_enclaves '
            '/etc/tmpfiles.d/10-nitro-enclaves.conf"'])


if __name__ == '__main__':
    unittest.main()
