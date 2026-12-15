# SPDX-License-Identifier: GPL-3.0-only
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from mock_backup_fixture import create, inventory, verify


class MockFixtureTests(unittest.TestCase):
    def test_repeatable_generation_and_exact_restore_validation(self):
        with tempfile.TemporaryDirectory(prefix="mock-fixture-test-") as scratch:
            parent = Path(scratch).resolve()
            first = create(parent, files=8, kib=1, build_app=False)
            second = create(parent, files=8, kib=1, build_app=False)
            self.assertNotEqual(first, second)
            self.assertEqual(json.loads((first / "manifest.json").read_text()),
                             json.loads((second / "manifest.json").read_text()))
            for source, leaf in (("file", "Mock file.bin"), ("folder", "Mock folder")):
                original = first / "sources" / leaf
                restored = first / "restores" / leaf
                if original.is_dir():
                    shutil.copytree(original, restored)
                else:
                    shutil.copyfile(original, restored)
                verify(first / "manifest.json", source, restored)
            changed = first / "restores/Mock folder/Group 0/nested/sample-0000.bin"
            changed.write_bytes(b"x" * changed.stat().st_size)
            with self.assertRaisesRegex(ValueError, "1 changed"):
                verify(first / "manifest.json", "folder", first / "restores/Mock folder")

    def test_missing_empty_directory_extra_file_and_symlink_are_rejected(self):
        with tempfile.TemporaryDirectory(prefix="mock-fixture-test-") as scratch:
            root = create(Path(scratch), files=2, kib=1, build_app=False)
            restored = root / "restores/folder"
            shutil.copytree(root / "sources/Mock folder", restored)
            (restored / "Empty folder").rmdir()
            with self.assertRaises(ValueError):
                verify(root / "manifest.json", "folder", restored)
            (restored / "Empty folder").mkdir()
            (restored / "extra").write_bytes(b"unexpected")
            with self.assertRaisesRegex(ValueError, "1 extra"):
                verify(root / "manifest.json", "folder", restored)
            (restored / "extra").unlink()
            (restored / "link").symlink_to(root / "sources/Mock file.bin")
            with self.assertRaises(ValueError):
                inventory(restored)

    def test_invalid_budget_creates_nothing(self):
        with tempfile.TemporaryDirectory(prefix="mock-fixture-test-") as scratch:
            for files, kib in [(0, 1), (2001, 1), (2000, 1024), (2, 0)]:
                with self.assertRaises(ValueError):
                    create(Path(scratch), files, kib, build_app=False)
            self.assertEqual(list(Path(scratch).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
