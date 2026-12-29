"""Synthetic fixtures only; never inspect actual credential files."""
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import privatepathcheck as ppc

BASE = Path(__file__).resolve().parents[1]


class HeaderTests(unittest.TestCase):
    def setUp(self):
        self.info = SimpleNamespace(st_dev=17, st_ino=123)

    def acl(self, *, total=44, returned=ppc.REQUESTED & ~ppc.EXT_SECURITY,
            dev=17, offset=16, length=0, inode=123):
        return ppc.ACL_LAYOUT.pack(total, returned, 0, 0, 0, 0, dev, offset, length, inode)

    def test_native_header_clean_and_present(self):
        self.assertFalse(ppc.acl_header(self.acl(), self.info))
        self.assertTrue(ppc.acl_header(self.acl(total=112, returned=ppc.REQUESTED, length=68),
                                       self.info))

    def test_reject_unknown_returned_mask_or_wrong_identity(self):
        for value in (self.acl(returned=ppc.RETURNED), self.acl(dev=18), self.acl(inode=124)):
            with self.subTest(value=value), self.assertRaises(ppc.Fault):
                ppc.acl_header(value, self.info)

    def test_reject_malformed_or_truncated_acl_header(self):
        cases = (b"short", self.acl(total=40), self.acl(offset=-1),
                 self.acl(length=4, total=48), self.acl(returned=ppc.REQUESTED, length=0),
                 self.acl(returned=ppc.REQUESTED, length=100, total=44),
                 self.acl(returned=ppc.REQUESTED, length=4, total=52))
        for value in cases:
            with self.subTest(value=value), self.assertRaises(ppc.Fault):
                ppc.acl_header(value, self.info)

    def test_volume_requires_capability_and_valid_bit(self):
        def volume(cap, valid):
            return ppc.VOLUME_LAYOUT.pack(36, 0, cap, 0, 0, 0, valid, 0, 0)
        ppc.volume_header(volume(ppc.EXT_SECURITY_CAP, ppc.EXT_SECURITY_CAP))
        for value in (volume(0, ppc.EXT_SECURITY_CAP), volume(ppc.EXT_SECURITY_CAP, 0), b""):
            with self.assertRaises(ppc.Fault):
                ppc.volume_header(value)

    def test_private_ownership_is_explicit(self):
        for f, info in ((ppc.private_dir_policy, SimpleNamespace(st_uid=101, st_mode=0o40700)),
                        (ppc.leaf_policy, SimpleNamespace(st_uid=101, st_mode=0o100600, st_nlink=1))):
            with self.assertRaises(ppc.Fault) as err:
                f(info, 100)
            self.assertFalse(err.exception.incomplete)

    def test_path_inputs_fail_closed(self):
        for root, absolute in (("relative", True), ("/private//root", True), ("/", True),
                               ("../fixture", False), ("/absolute", False),
                               ("foo/./bar", False), ("a\x00b", False)):
            with self.subTest(root=root), self.assertRaises(ppc.Fault):
                ppc.path_parts(root, absolute)

    def test_component_depth_and_path_limits(self):
        invalid=("x"*(ppc.MAX_COMPONENT_BYTES+1),
                 "/".join(["x"]*(ppc.MAX_DEPTH+1)),
                 "/".join(["x"*255]*5))
        for path in invalid:
            with self.subTest(path_length=len(path)), self.assertRaises(ppc.Fault):
                ppc.path_parts(path,False)

    def test_batch_and_combined_limits_before_native_io(self):
        with patch("privatepathcheck.os.open",side_effect=AssertionError("unexpected open")):
            code,report=ppc.audit("/synthetic",["x"+str(i) for i in range(ppc.MAX_FILES+1)])
            self.assertEqual((code,report["findings"][0]["code"]),(2,"invalid-file-count"))
            root="/"+"/".join(["r"*200]*4)
            relative="/".join(["x"*200]*2)
            code,report=ppc.audit(root,[relative])
            self.assertEqual((code,report["findings"][0]["code"]),(2,"path-limit"))


@unittest.skipUnless(sys.platform == "darwin" and os.uname().machine == "arm64" and os.getuid() != 0, "unprivileged macOS only")
class NativeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="ppc-fixture-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.file = self.root / "synthetic-private-file"
        self.file.write_bytes(b"synthetic test data only")
        self.file.chmod(0o600)

    def audit(self, *paths, expected=0, finding=None, root=None, native=None):
        code, report = ppc.audit(str(root or self.root), list(paths) or [self.file.name], native)
        self.assertEqual(code, expected, report)
        if finding:
            self.assertIn(finding, [x["code"] for x in report["findings"]])
        self.assertNotIn(str(self.root), json.dumps(report))
        self.assertNotIn(self.file.name, json.dumps(report))
        return report

    def chmod_acl(self, path, rule):
        subprocess.run(["/bin/chmod", "+a", rule, str(path)], check=True, capture_output=True)

    def test_clean_no_leaf_open_no_content_read(self):
        before = self.file.stat()
        actual_open = os.open
        def open_dirs_only(path, flags, *args, **kwargs):
            self.assertNotIn(path, (self.file.name, os.fsencode(self.file.name), str(self.file)))
            self.assertTrue(flags & os.O_DIRECTORY)
            return actual_open(path, flags, *args, **kwargs)
        with patch("privatepathcheck.os.open", side_effect=open_dirs_only), \
                patch("privatepathcheck.os.read", side_effect=AssertionError("content read")):
            self.audit()
        after = self.file.stat()
        self.assertEqual(ppc.signature(before), ppc.signature(after))
        self.assertEqual(before.st_atime_ns, after.st_atime_ns)
        self.assertEqual(self.file.read_bytes(), b"synthetic test data only")

    def test_owner_read_only_file_and_directory(self):
        self.file.chmod(0o400)
        self.root.chmod(0o500)
        try:
            self.audit()
        finally:
            self.root.chmod(0o700)
            self.file.chmod(0o600)

    def test_file_mode(self):
        self.file.chmod(0o640)
        self.audit(expected=1, finding="file-mode")
        self.file.chmod(0o700)
        self.audit(expected=1, finding="file-mode")

    def test_root_and_nested_directory_mode(self):
        self.root.chmod(0o755)
        self.audit(expected=1, finding="directory-mode")
        self.root.chmod(0o700)
        nested = self.root / "nested"
        nested.mkdir(mode=0o700)
        nested.chmod(0o750)
        target = nested / "fixture"
        target.touch(mode=0o600)
        self.audit("nested/fixture", expected=1, finding="directory-mode")

    def test_ancestor_writable_rejected(self):
        parent = self.root
        root = parent / "root"
        root.mkdir(mode=0o700)
        leaf = root / "fixture"
        leaf.touch(mode=0o600)
        parent.chmod(0o777)
        try:
            self.audit("fixture", root=root, expected=1, finding="ancestor-writable")
        finally:
            parent.chmod(0o700)

    def test_acl_presence_even_0600(self):
        self.chmod_acl(self.file, "everyone allow read")
        self.file.chmod(0o600)
        self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o600)
        self.audit(expected=1, finding="file-acl-present")

    def test_inherited_acl_persists_after_mode_set(self):
        self.file.unlink()
        self.chmod_acl(self.root, "everyone allow read,file_inherit")
        fd = os.open(self.file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        self.file.chmod(0o600)
        subprocess.run(["/bin/chmod", "-N", str(self.root)], check=True, capture_output=True)
        self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o600)
        self.audit(expected=1, finding="file-acl-present")

    def test_conservative_directory_acl_even_deny(self):
        self.chmod_acl(self.root, "everyone deny delete")
        try:
            self.audit(expected=1, finding="directory-acl-present")
        finally:
            subprocess.run(["/bin/chmod", "-N", str(self.root)], check=True, capture_output=True)

    def test_nested_directory_acl(self):
        nested = self.root / "nested"
        nested.mkdir(mode=0o700)
        target = nested / "fixture"
        target.touch(mode=0o600)
        self.chmod_acl(nested, "everyone allow read")
        self.audit("nested/fixture", expected=1, finding="directory-acl-present")

    def test_symlinks_root_parent_and_leaf(self):
        link = self.root / "link"
        link.symlink_to(self.file)
        self.audit("link", expected=1, finding="symlink")
        link.unlink()
        link.symlink_to(self.root, target_is_directory=True)
        self.audit("link/"+self.file.name, expected=1, finding="symlink")
        self.audit(root=link, expected=1, finding="symlink")

    def test_hardlink_and_special_file(self):
        hard = self.root / "hard"
        os.link(self.file, hard)
        self.audit(expected=1, finding="hardlink")
        hard.unlink()
        fifo = self.root / "fifo"
        os.mkfifo(fifo, 0o600)
        self.audit("fifo", expected=1, finding="not-regular-file")
        folder = self.root / "folder"
        folder.mkdir(mode=0o700)
        self.audit("folder", expected=1, finding="not-regular-file")

    def test_missing_and_duplicates(self):
        self.audit("missing", expected=1, finding="path-missing")
        self.audit(self.file.name, self.file.name, expected=2, finding="duplicate-file-path")

    def test_mixed_paths_and_redacted_report(self):
        self.audit(self.file.name, "missing-synthetic", expected=1, finding="path-missing")

    def test_api_failure_incomplete(self):
        backend = ppc.Darwin()
        with patch.object(backend, "acl", side_effect=ppc.Fault("acl-query-unavailable")):
            self.audit(expected=2, finding="acl-query-unavailable", native=backend)
        with patch.object(backend, "check_volume", side_effect=ppc.Fault("unsupported-volume")):
            self.audit(expected=2, finding="unsupported-volume", native=backend)

    def test_leaf_replacement_detected(self):
        backend = ppc.Darwin()
        actual = backend.acl
        replaced = False
        def replace_after_observation(fd, name, expected):
            nonlocal replaced
            result = actual(fd, name, expected)
            if name is not None and not replaced:
                replaced = True
                self.file.rename(self.root / "old-synthetic")
                self.file.touch(mode=0o600)
            return result
        with patch.object(backend, "acl", side_effect=replace_after_observation):
            self.audit(expected=2, finding="path-changed", native=backend)

    def test_root_replacement_detected(self):
        backend = ppc.Darwin()
        actual = backend.acl
        nested = self.root / "nested"
        nested.mkdir(mode=0o700)
        target = nested / "fixture"
        target.touch(mode=0o600)
        replaced = False
        def replace_after_observation(fd, name, expected):
            nonlocal replaced
            result = actual(fd, name, expected)
            if name is not None and not replaced:
                replaced = True
                nested.rename(self.root / "old")
                nested.mkdir(mode=0o700)
                (nested / "fixture").touch(mode=0o600)
            return result
        with patch.object(backend, "acl", side_effect=replace_after_observation):
            self.audit("nested/fixture", expected=2, finding="path-changed", native=backend)

    def test_stable_batch_does_not_open_or_read_either_leaf(self):
        later=self.root/"later"
        later.touch(mode=0o600)
        first_before=self.file.stat()
        later_before=later.stat()
        actual_open=os.open
        def dirs_only(path, flags, *args, **kwargs):
            self.assertTrue(flags & os.O_DIRECTORY)
            self.assertNotIn(path,(self.file.name,os.fsencode(self.file.name),
                                   later.name,os.fsencode(later.name)))
            return actual_open(path,flags,*args,**kwargs)
        with patch("privatepathcheck.os.open",side_effect=dirs_only), \
                patch("privatepathcheck.os.read",side_effect=AssertionError("content read")):
            self.audit(self.file.name,later.name)
        self.assertEqual(ppc.signature(first_before),ppc.signature(self.file.stat()))
        self.assertEqual(ppc.signature(later_before),ppc.signature(later.stat()))
        self.assertEqual(first_before.st_atime_ns,self.file.stat().st_atime_ns)
        self.assertEqual(later_before.st_atime_ns,later.stat().st_atime_ns)

    def test_earlier_file_policy_changed_while_later_file_checked(self):
        later=self.root/"later"
        later.touch(mode=0o600)
        backend=ppc.Darwin()
        actual=backend.acl
        changed=False
        def mutate(fd, name, expected):
            nonlocal changed
            result=actual(fd,name,expected)
            if name==os.fsencode(later.name) and not changed:
                changed=True
                self.file.chmod(0o644)
            return result
        with patch.object(backend,"acl",side_effect=mutate):
            report=self.audit(self.file.name,later.name,expected=2,
                              finding="path-changed",native=backend)
        self.assertTrue(any(f["ordinal"]==1 for f in report["findings"]))

    def test_earlier_file_bytes_changed_without_mode_change_during_batch(self):
        later=self.root/"later"
        later.touch(mode=0o600)
        backend=ppc.Darwin()
        actual=backend.acl
        changed=False
        def mutate(fd, name, expected):
            nonlocal changed
            result=actual(fd,name,expected)
            if name==os.fsencode(later.name) and not changed:
                changed=True
                self.file.write_bytes(b"new synthetic fixture")
            return result
        with patch.object(backend,"acl",side_effect=mutate):
            report=self.audit(self.file.name,later.name,expected=2,
                              finding="path-changed",native=backend)
        self.assertTrue(any(f["ordinal"]==1 for f in report["findings"]))

    def test_volume_policy_change_within_path_fails_closed(self):
        backend=ppc.Darwin()
        actual=backend.check_volume
        observed=0
        def volume(fd):
            nonlocal observed
            observed+=1
            if observed>1:
                raise ppc.Fault("unsupported-volume")
            return actual(fd)
        with patch.object(backend,"check_volume",side_effect=volume):
            self.audit(expected=2,finding="unsupported-volume",native=backend)

    def test_case_alias_duplicate_identity(self):
        alias=self.file.name.upper()
        if not (self.root/alias).exists():
            self.skipTest("case-sensitive filesystem")
        self.audit(self.file.name,alias,expected=2,finding="duplicate-file-object")

    def test_acl_deny_readsecurity_never_passes(self):
        self.chmod_acl(self.file,"everyone deny readsecurity")
        try:
            code,report=ppc.audit(str(self.root),[self.file.name])
            self.assertIn(code,(1,2),report)
            self.assertNotEqual(report["status"],"pass")
        finally:
            subprocess.run(["/bin/chmod","-N",str(self.file)],check=True,capture_output=True)

    def test_cli_redaction_and_codes(self):
        cmd = [sys.executable, "-B", str(BASE / "privatepathcheck.py"), "--root", str(self.root),
               "--file", self.file.name, "--json"]
        run = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        self.assertEqual(run.returncode, 0)
        self.file.chmod(0o644)
        run = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        self.assertEqual(run.returncode, 1)
        self.assertNotIn(self.file.name, run.stdout + run.stderr)
        self.assertNotIn(str(self.root), run.stdout + run.stderr)
        run = subprocess.run(cmd + ["--UNKNOWN-SYNTHETIC"], capture_output=True, text=True, timeout=5)
        self.assertEqual(run.returncode, 2)
        self.assertNotIn("UNKNOWN-SYNTHETIC", run.stdout + run.stderr)


if __name__ == "__main__":
    unittest.main()
