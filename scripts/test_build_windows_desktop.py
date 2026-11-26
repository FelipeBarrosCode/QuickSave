# SPDX-License-Identifier: GPL-3.0-only
"""Offline tests for the local Windows rclone build input."""
from contextlib import redirect_stdout
import hashlib
import io
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

import build_windows_desktop as build


class StageRcloneTests(unittest.TestCase):
    target = "x86_64-pc-windows-msvc"
    stem = "rclone-v1.76.0-windows-amd64"
    member = f"{stem}/rclone.exe"

    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(tmp)
        self.target_dir = self.root / "output"
        self.debug = self.target_dir / "debug"
        self.resource = self.debug / "resources" / "rclone.exe"
        self.cache = self.target_dir / "rclone-cache" / f"{self.stem}.zip"
        self.archive = self.root / "approved.zip"
        self.enterContext(redirect_stdout(io.StringIO()))
        self.download = self.enterContext(patch.object(build, "download", side_effect=AssertionError("unexpected download")))

    def make_archive(self, entries):
        with warnings.catch_warnings(), zipfile.ZipFile(self.archive, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            warnings.filterwarnings("ignore", "Duplicate name:", UserWarning)
            for name, data in entries:
                archive.writestr(name, data)
        zip_digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.enterContext(patch.dict(build.RELEASES, {self.target: ("amd64", zip_digest)}))

    def stage(self, explicit=None, offline=True):
        return build.stage_rclone(self.target, self.target_dir, self.debug, explicit, offline)

    def test_explicit_archive_takes_priority_and_extracts_only_exact_member(self):
        expected = b"synthetic exe bytes"
        self.make_archive([("../escape.exe", b"unexpected"), ("rclone.exe", b"wrong"), (self.member, expected)])
        self.cache.parent.mkdir(parents=True)
        self.cache.write_bytes(b"invalid cached archive")
        self.assertEqual(self.stage(self.archive), hashlib.sha256(expected).hexdigest())
        self.assertEqual(list(self.resource.parent.iterdir()), [self.resource])
        self.assertEqual(self.resource.read_bytes(), expected)
        self.assertFalse((self.target_dir / "escape.exe").exists())
        stamp = self.resource.stat().st_mtime_ns
        self.stage(self.archive)
        self.assertEqual(self.resource.stat().st_mtime_ns, stamp)
        self.assertEqual(self.cache.read_bytes(), b"invalid cached archive")

    def test_valid_download_is_cached_and_reverified_offline(self):
        self.make_archive([(self.member, b"synthetic exe bytes")])

        def download_fixture(name, destination):
            self.assertEqual(name, self.cache.name)
            data = self.archive.read_bytes()
            destination.write(data)
            return hashlib.sha256(data).hexdigest()

        self.download.side_effect = download_fixture
        self.assertEqual(self.stage(offline=False), self.stage())
        self.assertEqual(self.cache.read_bytes(), self.archive.read_bytes())
        self.download.assert_called_once()
        self.cache.write_bytes(b"tampered")
        with patch.object(build.zipfile, "ZipFile") as open_zip:
            with self.assertRaisesRegex(ValueError, "ZIP SHA-256 mismatch"):
                self.stage(offline=False)
            open_zip.assert_not_called()
        self.download.assert_called_once()
        self.assertEqual(self.resource.read_bytes(), b"synthetic exe bytes")

    def test_offline_cache_miss_and_missing_explicit_archive_do_not_download(self):
        with self.assertRaisesRegex(ValueError, "No cached archive"):
            self.stage()
        with self.assertRaisesRegex(ValueError, "does not exist"):
            self.stage(self.archive, offline=False)
        self.download.assert_not_called()

    def test_duplicate_exact_member_is_rejected(self):
        self.make_archive([(self.member, b"first"), (self.member, b"second")])
        with self.assertRaisesRegex(ValueError, "Expected one bounded ZIP member"):
            self.stage(self.archive)
        self.assertFalse(self.resource.exists())

    def test_zip_and_exe_byte_limits(self):
        self.make_archive([(self.member, b"too long for this test's limit")])
        with patch.object(build, "MAX_ZIP_BYTES", 16):
            with self.assertRaisesRegex(ValueError, "16-byte limit"):
                self.stage(self.archive)
        with patch.object(build, "MAX_EXE_BYTES", 16):
            with self.assertRaisesRegex(ValueError, "Expected one bounded ZIP member"):
                self.stage(self.archive)
        self.assertFalse(self.resource.exists())


@unittest.skipUnless(os.name == "nt", "Windows helper CLI")
class BuildCommandTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.output = self.root / "output"
        dist = self.root / "apps/desktop/dist"
        dist.mkdir(parents=True)
        (dist / "index.html").write_text("fixture", encoding="utf-8")
        self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(patch.object(build, "ROOT", self.root))
        self.native = self.enterContext(patch.object(build, "native_target", return_value="x86_64-pc-windows-msvc"))
        self.stage = self.enterContext(patch.object(build, "stage_rclone", return_value="1" * 64))
        self.cargo = self.enterContext(patch.object(build.subprocess, "run"))

    def run_helper(self, *args):
        with patch.object(sys, "argv", ["build_windows_desktop.py", "--target-dir", str(self.output), *args]):
            self.assertEqual(build.main(), 0)

    def test_native_build_reuses_debug_directory_and_overrides_inherited_pin(self):
        with patch.dict(os.environ, {build.PIN_ENV: "incorrect"}):
            self.run_helper()
            self.assertEqual(os.environ[build.PIN_ENV], "incorrect")
        self.stage.assert_called_once_with("x86_64-pc-windows-msvc", self.output, self.output / "debug", None, False)
        command, = self.cargo.call_args.args
        self.assertNotIn("--target", command)
        self.assertIn("--frozen", command)
        self.assertEqual(self.cargo.call_args.kwargs["env"][build.PIN_ENV], "1" * 64)

    def test_explicit_stage_only_uses_target_subdirectory_without_cargo_or_rustc(self):
        target = "aarch64-pc-windows-msvc"
        self.run_helper("--target", target, "--stage-only", "--offline")
        self.stage.assert_called_once_with(target, self.output, self.output / target / "debug", None, True)
        self.native.assert_not_called()
        self.cargo.assert_not_called()


if __name__ == "__main__":
    unittest.main()
