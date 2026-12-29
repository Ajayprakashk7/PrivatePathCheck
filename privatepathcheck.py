"""Strict, metadata-only local macOS private-path policy checker."""
import argparse
import ctypes as C
import json
import os
import stat
import struct
import sys

VERSION = "0.1.0"
MAX_DEPTH = 64
MAX_FILES = 128
MAX_PATH_BYTES = 1023
MAX_COMPONENT_BYTES = 255

# Darwin sys/attr.h and sys/mount.h. EXT_SECURITY is a variable attribute;
# the fixed-size buffer receives only its reference header and object
# identity. No credential contents or ACL-entry payload are copied to us.
RETURNED = 0x80000000
EXT_SECURITY = 0x00400000
DEVID = 0x00000002
FILEID = 0x02000000
REQUESTED = RETURNED | EXT_SECURITY | DEVID | FILEID
FSOPT = 0x1 | 0x4 | 0x8  # nofollow, report full size, pack invalid attrs
VOL_INFO = 0x80000000
VOL_CAPABILITIES = 0x00020000
EXT_SECURITY_CAP = 0x00000400
MNT_LOCAL = 0x00001000
MNT_IGNORE_OWNERSHIP = 0x00200000
ACL_LAYOUT = struct.Struct("=I5IIiIQ")
VOLUME_LAYOUT = struct.Struct("=9I")


class Fault(Exception):
    def __init__(self, code, incomplete=True):
        self.code, self.incomplete = code, incomplete


class AttrList(C.Structure):
    _fields_ = [("bitmapcount", C.c_uint16), ("reserved", C.c_uint16),
                ("common", C.c_uint32), ("volume", C.c_uint32),
                ("directory", C.c_uint32), ("file", C.c_uint32), ("fork", C.c_uint32)]


class StatFS(C.Structure):
    # Darwin LP64 sys/mount.h struct statfs. Never expose mount names.
    _fields_ = [("bsize", C.c_uint32), ("iosize", C.c_int32), ("counts", C.c_uint64 * 5),
                ("fsid", C.c_int32 * 2), ("owner", C.c_uint32), ("type", C.c_uint32),
                ("flags", C.c_uint32), ("subtype", C.c_uint32), ("fstypename", C.c_char * 16),
                ("mountname", C.c_char * 1024), ("mountsource", C.c_char * 1024),
                ("flags_ext", C.c_uint32), ("reserved", C.c_uint32 * 7)]


def reject(code):
    raise Fault(code, False)


def require(value, code):
    if not value:
        raise Fault(code)


def acl_header(data, expected):
    require(len(data) == ACL_LAYOUT.size, "acl-header-invalid")
    total, common, vol, directory, file, fork, dev, offset, length, inode = ACL_LAYOUT.unpack(data)
    require(common in (REQUESTED, REQUESTED & ~EXT_SECURITY) and not any((vol, directory, file, fork)),
            "acl-attributes-unavailable")
    require((dev, inode) == (expected.st_dev & 0xffffffff, expected.st_ino),
            "path-changed")
    # The attrreference starts at byte 28; requested file ID occupies the
    # rest of the 44-byte fixed header before any variable data.
    require(offset == 16 and total >= ACL_LAYOUT.size and total % 4 == 0,
            "acl-header-invalid")
    if not common & EXT_SECURITY:
        require(length == 0 and total == ACL_LAYOUT.size, "acl-header-invalid")
        return False
    # Nonempty extended-security metadata is a policy violation, not an
    # interpretation of allow/deny ACE order, principals, or effective access.
    require(length > 0 and ACL_LAYOUT.size + length <= total
            and total - ACL_LAYOUT.size - length < 4, "acl-header-invalid")
    return True


def volume_header(data):
    require(len(data) == VOLUME_LAYOUT.size, "volume-header-invalid")
    fields = VOLUME_LAYOUT.unpack(data)
    require(fields[0] == VOLUME_LAYOUT.size, "volume-header-invalid")
    require(fields[2] & EXT_SECURITY_CAP and fields[6] & EXT_SECURITY_CAP,
            "volume-acl-unavailable")


class Darwin:
    def __init__(self):
        require(sys.platform == "darwin" and os.uname().machine == "arm64"
                and C.sizeof(C.c_void_p) == 8
                and C.sizeof(StatFS) == 2168 and C.sizeof(AttrList) == 24,
                "unsupported-platform")
        try:
            libc = C.CDLL(None, use_errno=True)
            self.getat = libc.getattrlistat
            self.getat.argtypes = [C.c_int, C.c_char_p, C.POINTER(AttrList), C.c_void_p, C.c_size_t, C.c_ulong]
            self.getat.restype = C.c_int
            self.getfd = libc.fgetattrlist
            self.getfd.argtypes = [C.c_int, C.POINTER(AttrList), C.c_void_p, C.c_size_t, C.c_ulong]
            self.getfd.restype = C.c_int
            self.statfs = libc.fstatfs
            self.statfs.argtypes = [C.c_int, C.POINTER(StatFS)]
            self.statfs.restype = C.c_int
        except (OSError, AttributeError):
            raise Fault("metadata-api-unavailable") from None

    def check_volume(self, fd):
        info = StatFS()
        require(self.statfs(fd, C.byref(info)) == 0, "volume-unavailable")
        require(info.fstypename == b"apfs" and info.flags & MNT_LOCAL
                and not info.flags & MNT_IGNORE_OWNERSHIP, "unsupported-volume")
        attr = AttrList(5, 0, 0, VOL_INFO | VOL_CAPABILITIES, 0, 0, 0)
        buffer = C.create_string_buffer(VOLUME_LAYOUT.size)
        require(self.getfd(fd, C.byref(attr), buffer, len(buffer), 0) == 0,
                "volume-acl-unavailable")
        volume_header(buffer.raw)

    def acl(self, fd, component, expected):
        attr = AttrList(5, 0, REQUESTED, 0, 0, 0, 0)
        buffer = C.create_string_buffer(ACL_LAYOUT.size)
        if component is None:
            rc = self.getfd(fd, C.byref(attr), buffer, len(buffer), FSOPT)
        else:
            rc = self.getat(fd, component, C.byref(attr), buffer, len(buffer), FSOPT)
        require(rc == 0, "acl-query-unavailable")
        return acl_header(buffer.raw, expected)


def path_parts(raw, absolute):
    try:
        encoded = os.fsencode(raw)
    except (ValueError, UnicodeError):
        raise Fault("invalid-path") from None
    require(encoded.startswith(b"/") == absolute and 0 < len(encoded) <= MAX_PATH_BYTES,
            "invalid-path")
    parts = encoded[1:].split(b"/") if absolute else encoded.split(b"/")
    require(0 < len(parts) <= MAX_DEPTH and all(
        part not in (b"", b".", b"..") and b"\x00" not in part
        and len(part) <= MAX_COMPONENT_BYTES for part in parts), "invalid-path")
    return parts


def signature(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns, getattr(info, "st_flags", 0))


def same(a, b):
    require(signature(a) == signature(b), "path-changed")


def listed(fd, component):
    try:
        return os.stat(component, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        reject("path-missing")


def read_dir(fd, component):
    before = listed(fd, component)
    if stat.S_ISLNK(before.st_mode):
        reject("symlink")
    if not stat.S_ISDIR(before.st_mode):
        reject("not-directory")
    next_fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK,
                      dir_fd=fd)
    try:
        info = os.fstat(next_fd)
        same(before, info)
        return next_fd, info
    except BaseException:
        os.close(next_fd)
        raise


def outer_policy(info, uid):
    if info.st_uid not in (0, uid):
        reject("ancestor-owner")
    if stat.S_IMODE(info.st_mode) & 0o022:
        reject("ancestor-writable")


def private_dir_policy(info, uid):
    if info.st_uid != uid:
        reject("directory-owner")
    if stat.S_IMODE(info.st_mode) not in (0o500, 0o700):
        reject("directory-mode")


def leaf_policy(info, uid):
    if stat.S_ISLNK(info.st_mode):
        reject("symlink")
    if not stat.S_ISREG(info.st_mode):
        reject("not-regular-file")
    if info.st_nlink != 1:
        reject("hardlink")
    if info.st_uid != uid:
        reject("file-owner")
    if stat.S_IMODE(info.st_mode) not in (0o400, 0o600):
        reject("file-mode")


def recheck(fd, component, expected):
    try:
        actual = listed(fd, component)
    except Fault:
        raise Fault("path-changed") from None
    same(expected, actual)


def revalidate_chain(chain):
    # Recheck both open object metadata and its directory entry; a matching
    # descriptor alone would not detect a rename/replacement of the pathname.
    for parent, component, fd, info in chain:
        same(info, os.fstat(fd))
        if parent is not None:
            recheck(parent, component, info)


def check_file(native, root, relative, uid):
    chain = []
    place = "ancestor"
    depth = 0
    try:
        fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        info = os.fstat(fd)
        chain.append((None, None, fd, info))
        outer_policy(info, uid)
        for index, component in enumerate(root):
            is_root = index == len(root) - 1
            place = "root" if is_root else "ancestor"
            depth = 0 if is_root else index + 1
            parent = fd
            fd, info = read_dir(parent, component)
            chain.append((parent, component, fd, info))
            if is_root:
                private_dir_policy(info, uid)
            else:
                outer_policy(info, uid)
        native.check_volume(fd)
        root_dev = info.st_dev
        # Store only checked private directory descriptors (outer ACL policy is
        # explicitly outside the boundary selected by the caller).
        checked = [(fd, info)]
        if native.acl(fd, None, info):
            reject("directory-acl-present")
        for index, component in enumerate(relative[:-1], 1):
            place, depth = "directory", index
            parent = fd
            fd, info = read_dir(parent, component)
            chain.append((parent, component, fd, info))
            require(info.st_dev == root_dev, "volume-boundary")
            private_dir_policy(info, uid)
            checked.append((fd, info))
            if native.acl(fd, None, info):
                reject("directory-acl-present")
        place, depth = "file", len(relative)
        leaf = relative[-1]
        before = listed(fd, leaf)
        leaf_policy(before, uid)
        require(before.st_dev == root_dev, "volume-boundary")
        if native.acl(fd, leaf, before):
            reject("file-acl-present")
        # No file descriptor is ever opened for the leaf. Re-observe ACL/header
        # and path metadata around the directory-chain recheck.
        recheck(fd, leaf, before)
        revalidate_chain(chain)
        for directory_fd, directory_info in checked:
            if native.acl(directory_fd, None, directory_info):
                raise Fault("path-changed")
        if native.acl(fd, leaf, before):
            raise Fault("path-changed")
        recheck(fd, leaf, before)
        revalidate_chain(chain)
        place, depth = "root", 0
        native.check_volume(checked[0][0])
        place, depth = "file", len(relative)
        recheck(fd, leaf, before)
        revalidate_chain(chain)
        # Retain only ephemeral metadata signatures, never a path name or
        # contents, for the batch's final pass. Root and private directories
        # precede the leaf. Outer ancestor policy is rechecked on every walk.
        snapshot = tuple(signature(directory_info) for _, directory_info in checked)
        return None, snapshot + (signature(before),)
    except Fault as exc:
        return {"code": exc.code, "component": place, "depth": depth,
                "incomplete": exc.incomplete}, None
    except (OSError, ValueError, UnicodeError):
        return {"code": "metadata-unavailable", "component": place, "depth": depth,
                "incomplete": True}, None
    finally:
        for _, _, opened, _ in reversed(chain):
            os.close(opened)


def audit(root, files, native=None):
    try:
        root_parts = path_parts(root, True)
        require(0 < len(files) <= MAX_FILES, "invalid-file-count")
        paths = [path_parts(path, False) for path in files]
        require(len(set(map(tuple, paths))) == len(paths), "duplicate-file-path")
        require(all(len(root_parts) + len(path) <= MAX_DEPTH and
                    len(b"/".join(root_parts + path)) + 1 <= MAX_PATH_BYTES for path in paths),
                "path-limit")
        require(sys.platform == "darwin" and os.uname().machine == "arm64", "unsupported-platform")
        require(os.geteuid() == os.getuid() and os.getuid() != 0, "unprivileged-user-required")
        native = native or Darwin()
    except Fault as exc:
        return 2, {"schema_version": 1, "status": "incomplete", "checked": 0,
                   "findings": [{"code": exc.code}]}
    findings = []
    seen = set()
    observed = []
    for ordinal, parts in enumerate(paths, 1):
        finding, snapshot = check_file(native, root_parts, parts, os.getuid())
        if finding is not None:
            findings.append(dict(ordinal=ordinal, **finding))
        elif snapshot[-1][:2] in seen:
            findings.append({"ordinal": ordinal, "code": "duplicate-file-object",
                             "component": "file", "depth": len(parts), "incomplete": True})
        else:
            seen.add(snapshot[-1][:2])
            observed.append((ordinal, parts, snapshot))
    # A stable path-local result may have become stale while a later path
    # was being inspected. Repeat the same metadata-only walk and compare
    # each accepted private-chain and leaf snapshot. This is bounded, not
    # atomic: an object can still change after its own final observation.
    for ordinal, parts, earlier in observed:
        finding, current = check_file(native, root_parts, parts, os.getuid())
        if finding is not None:
            if not finding["incomplete"]:
                finding = dict(finding, code="path-changed", incomplete=True)
            findings.append(dict(ordinal=ordinal, **finding))
        elif current != earlier:
            changed = next((i for i, (a, b) in enumerate(zip(earlier, current))
                            if a != b), 0)
            component = ("root" if changed == 0 else "file" if changed == len(earlier)-1
                         else "directory")
            findings.append({"ordinal": ordinal, "code": "path-changed",
                             "component": component, "depth": changed, "incomplete": True})
    findings.sort(key=lambda item: item["ordinal"])
    code = 2 if any(f["incomplete"] for f in findings) else int(bool(findings))
    return code, {"schema_version": 1, "status": ("pass", "fail", "incomplete")[code],
                  "checked": len(paths), "findings": findings}


class PrivateParser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(2, "PrivatePathCheck: invalid arguments; use --help.\n")


def main(argv=None):
    parser = PrivateParser(prog="privatepathcheck", description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    parser.add_argument("--root", required=True, help="Explicit absolute private root, no symlinks")
    parser.add_argument("--file", action="append", required=True,
                        help="Relative regular file below root; repeat for each expected file")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    code, report = audit(args.root, args.file)
    if args.json:
        print(json.dumps(report, ensure_ascii=True, separators=(",", ":"), sort_keys=True))
    else:
        print("PrivatePathCheck:", report["status"].upper(), f"({report['checked']} explicit paths)")
        for issue in report["findings"]:
            print(f" - path #{issue.get('ordinal', 0)}: {issue['code']}")
        print(" Strict metadata policy only; not proof of effective access or absence of exposure.")
    return code


if __name__ == "__main__":
    sys.exit(main())
