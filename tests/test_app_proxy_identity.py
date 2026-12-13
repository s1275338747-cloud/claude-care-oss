"""17.1: core file identity must bind path, inode, hash and metadata."""
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))

import app_proxy_identity as ident


def reader(_path):
    return "1.12.12"


class NativeIdentityTests(unittest.TestCase):
    @unittest.skipIf(os.name == "posix", "requires a host without POSIX permissions")
    def test_unverifiable_ownership_blocks_version_execution(self):
        with self.assertRaisesRegex(ident.IdentityError, "POSIX"):
            ident.read(__file__, version_reader=lambda path: self.fail("must not run"))


class IdentityTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.core = self.root / "sing-box"
        self.core.write_bytes(b"#!/bin/sh\necho fixture\n")
        os.chmod(self.core, 0o755)
        if os.name != "posix":
            # Exercise file identity, replacement and hashing independently of
            # the native execution gate tested above. No executable is run.
            permissions = patch.object(ident, "_reject_unsafe")
            permissions.start()
            self.addCleanup(permissions.stop)

    def read(self, path=None, **kwargs):
        return ident.read(path or self.core, version_reader=reader, **kwargs)

    def test_record_carries_path_hash_and_file_metadata(self):
        record = self.read(architecture="arm64")
        self.assertEqual(record.resolved_path, str(self.core))
        self.assertEqual(record.version, "1.12.12")
        self.assertEqual(record.architecture, "arm64")
        self.assertEqual(len(record.sha256), 64)
        info = self.core.stat()
        self.assertEqual((record.device, record.inode, record.size, record.mtime_ns),
                         (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns))
        self.assertEqual(record.owner_uid, info.st_uid)
        if os.name == "posix":
            self.assertEqual(record.owner_uid, os.getuid())
        self.assertFalse(record.symlinked)
        self.assertIsNone(record.package_sha256)

    def test_symlink_is_resolved_and_flagged(self):
        link = self.root / "bin" / "sing-box"
        link.parent.mkdir()
        link.symlink_to(self.core)
        record = self.read(link)
        self.assertTrue(record.symlinked)
        self.assertEqual(record.requested_path, str(link))
        self.assertEqual(record.resolved_path, str(self.core))
        self.assertEqual(record.sha256, self.read().sha256)

    def test_relative_path_is_not_mistaken_for_a_symlink(self):
        import os as _os
        cwd = _os.getcwd()
        try:
            _os.chdir(self.root)
            record = ident.read(Path("sing-box"), version_reader=reader)
        finally:
            _os.chdir(cwd)
        self.assertFalse(record.symlinked)
        self.assertEqual(record.resolved_path, str(self.core))

    def test_broken_symlink_is_refused(self):
        link = self.root / "dangling"
        link.symlink_to(self.root / "missing")
        with self.assertRaises(ident.IdentityError):
            self.read(link)

    def test_repointed_symlink_invalidates_the_record(self):
        link = self.root / "current"
        link.symlink_to(self.core)
        record = self.read(link)
        other = self.root / "other"
        other.write_bytes(b"#!/bin/sh\necho other\n")
        os.chmod(other, 0o755)
        link.unlink()
        link.symlink_to(other)
        with self.assertRaises(ident.IdentityError) as caught:
            ident.verify(record, version_reader=reader)
        self.assertIn("resolved_path", str(caught.exception))

    def test_replaced_file_changes_inode_and_hash(self):
        record = self.read()
        # Allocate while the old file still exists so its inode cannot be reused.
        replacement = self.root / "replacement"
        replacement.write_bytes(b"#!/bin/sh\necho replaced\n")
        os.chmod(replacement, 0o755)
        replacement.replace(self.core)
        changed = ident.differences(record, self.read())
        self.assertIn("sha256", changed)
        self.assertIn("inode", changed)
        with self.assertRaises(ident.IdentityError):
            ident.verify(record, version_reader=reader)

    def test_same_size_rewrite_still_changes_the_hash(self):
        record = self.read(architecture="arm64")
        data = bytearray(self.core.read_bytes())
        data[0] = ord("#")
        data[-1] = ord("#")
        self.core.write_bytes(bytes(data))
        os.chmod(self.core, 0o755)
        self.assertIn("sha256", ident.differences(record, self.read(architecture="arm64")))

    @unittest.skipUnless(os.name == "posix", "requires POSIX executable mode bits")
    def test_executable_ownership_and_permission_are_enforced(self):
        os.chmod(self.core, 0o644)
        with self.assertRaises(ident.IdentityError):
            self.read()
        os.chmod(self.core, 0o775)
        with self.assertRaises(ident.IdentityError):
            self.read()
        os.chmod(self.core, 0o755)
        directory = self.root / "dir-as-core"
        directory.mkdir()
        with self.assertRaises(ident.IdentityError):
            self.read(directory)

    @unittest.skipUnless(os.name == "posix", "requires POSIX UID")
    def test_foreign_owner_is_refused(self):
        with self.assertRaises(ident.IdentityError):
            ident.read(self.core, version_reader=reader, uid=os.getuid() + 1)

    def test_missing_version_is_refused(self):
        with self.assertRaises(ident.IdentityError):
            ident.read(self.core, version_reader=lambda path: "")

    def test_changed_identity_after_check_invalidates_the_result(self):
        record = self.read()
        os.chmod(self.core, 0o755)
        self.core.write_bytes(b"#!/bin/sh\necho tampered\n")
        os.chmod(self.core, 0o755)
        with self.assertRaises(ident.IdentityError) as caught:
            ident.verify(record, version_reader=reader)
        self.assertIn("核心文件身份已变化", str(caught.exception))

    def test_differences_reports_nothing_for_an_unchanged_file(self):
        record = self.read()
        self.assertEqual(ident.differences(record, ident.verify(record, version_reader=reader)), [])


if __name__ == "__main__":
    unittest.main()
