import os
import hashlib
import tarfile
import tempfile
import unittest
from pathlib import Path

from snapshot import SnapshotLimitError, SnapshotSymlinkError, create_snapshot


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self.tempdir.name)
        self.source = self.root / "source"
        self.source.mkdir()

    def tearDown(self):
        self.tempdir.cleanup()

    def test_copies_regular_files_and_excludes_sensitive_paths(self):
        (self.source / ".claude").mkdir()
        (self.source / ".claude" / "settings.json").write_text(
            '{"permissions":{"allow":["Read"]}}',
            encoding="utf-8",
        )
        (self.source / ".env.local").write_text("TOKEN=secret", encoding="utf-8")
        (self.source / "private.pem").write_bytes(b"private")
        (self.source / "private.pfx").write_bytes(b"private")
        (self.source / "id_rsa").write_bytes(b"key")
        for directory in (".ssh", ".aws", ".gnupg"):
            sensitive_directory = self.source / directory
            sensitive_directory.mkdir()
            (sensitive_directory / "credentials").write_text("secret", encoding="utf-8")
        (self.source / ".netrc").write_text("machine example login user", encoding="utf-8")
        (self.source / "node_modules").mkdir()
        (self.source / "node_modules" / "package.js").write_text("x", encoding="utf-8")
        (self.source / ".git").mkdir()
        (self.source / ".git" / "objects").mkdir()
        (self.source / ".git" / "objects" / "blob").write_bytes(b"git")
        (self.source / ".git" / "config").write_text("[core]", encoding="utf-8")

        archive = self.root / "snapshot.tar"
        result = create_snapshot(self.source, archive)

        self.assertEqual(result["fileCount"], 2)
        with tarfile.open(archive, "r") as tar:
            names = tar.getnames()
            self.assertIn(".claude/settings.json", names)
            self.assertIn(".git/config", names)
            self.assertNotIn(".env.local", names)
            self.assertNotIn("private.pem", names)
            self.assertNotIn("private.pfx", names)
            self.assertNotIn("id_rsa", names)
            self.assertFalse(any(name.startswith((".ssh/", ".aws/", ".gnupg/")) for name in names))
            self.assertNotIn(".netrc", names)
            self.assertNotIn("node_modules/package.js", names)
            self.assertNotIn(".git/objects/blob", names)
            for member in tar.getmembers():
                self.assertEqual(member.mtime, 0)
                self.assertEqual(member.uid, 0)
                self.assertEqual(member.gid, 0)

    def test_rejects_symlinks_that_escape_the_source_root(self):
        outside = self.root / "outside.txt"
        outside.write_text("secret", encoding="utf-8")
        os.symlink(outside, self.source / "escape.txt")

        with self.assertRaises(SnapshotSymlinkError):
            create_snapshot(self.source, self.root / "snapshot.tar")

    def test_preserves_a_symlink_that_resolves_inside_the_source_root(self):
        (self.source / "target.txt").write_text("inside", encoding="utf-8")
        os.symlink("target.txt", self.source / "link.txt")

        archive = self.root / "snapshot.tar"
        create_snapshot(self.source, archive)

        with tarfile.open(archive, "r") as tar:
            member = tar.getmember("link.txt")
            self.assertTrue(member.issym())
            self.assertEqual(member.linkname, "target.txt")

    def test_rejects_oversized_files_and_caps_total_bytes(self):
        (self.source / "large.bin").write_bytes(b"x" * 20)

        with self.assertRaises(SnapshotLimitError):
            create_snapshot(
                self.source,
                self.root / "snapshot.tar",
                max_file_bytes=10,
            )

        (self.source / "large.bin").unlink()
        (self.source / "a").write_bytes(b"a" * 7)
        (self.source / "b").write_bytes(b"b" * 7)

        with self.assertRaises(SnapshotLimitError):
            create_snapshot(
                self.source,
                self.root / "snapshot.tar",
                max_total_bytes=10,
            )

    def test_rejects_too_many_files(self):
        for index in range(4):
            (self.source / str(index)).write_text("x", encoding="utf-8")

        with self.assertRaises(SnapshotLimitError):
            create_snapshot(
                self.source,
                self.root / "snapshot.tar",
                max_files=3,
            )

    def test_archive_is_byte_reproducible_and_destination_is_not_included(self):
        (self.source / "b.txt").write_text("b", encoding="utf-8")
        (self.source / "a.txt").write_text("a", encoding="utf-8")
        first = self.root / "snapshot-one.tar"
        second = self.root / "snapshot-two.tar"

        create_snapshot(self.source, first)
        create_snapshot(self.source, second)

        self.assertEqual(
            hashlib.sha256(first.read_bytes()).digest(),
            hashlib.sha256(second.read_bytes()).digest(),
        )
        with tarfile.open(first, "r") as tar:
            self.assertEqual(tar.getnames(), ["a.txt", "b.txt"])

    def test_destination_inside_source_is_not_archived(self):
        (self.source / "keep.txt").write_text("keep", encoding="utf-8")
        archive = self.source / "output.tar"

        create_snapshot(self.source, archive)

        with tarfile.open(archive, "r") as tar:
            self.assertEqual(tar.getnames(), ["keep.txt"])


if __name__ == "__main__":
    unittest.main()
