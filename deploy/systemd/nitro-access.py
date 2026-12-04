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
