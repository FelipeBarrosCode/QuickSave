# SPDX-License-Identifier: GPL-3.0-only
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[1] / 'scripts'), *sys.path]):
    import release


class ReleaseTests(unittest.TestCase):
    def test_signing_plan_covers_each_target_once_with_the_right_signer(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            release.main('plan')
        plan = dict(line.split('=', 1) for line in output.getvalue().splitlines())
        native = json.loads(plan['native'])['include']
        linux = json.loads(plan['linux'])['include']
        self.assertCountEqual(native + linux, release.ROWS)
        self.assertEqual({r['name'] for r in linux}, {'linux-x64', 'linux-arm64'})
        self.assertTrue(all(r['name'].startswith(('windows-', 'macos-')) for r in native))

    def test_linux_signing_rejects_incomplete_mixed_or_pre_signed_inputs(self):
        tag = 'v' + release.version()
        with tempfile.TemporaryDirectory() as tmp, patch.object(release, 'OUTPUT', Path(tmp)):
            root = Path(tmp)
            deb = root / f'QuickSave-{tag}-linux-arm64.deb'
            rpm = deb.with_suffix('.rpm')
            with patch.dict(os.environ, TARGET='aarch64-unknown-linux-gnu'):
                deb.write_bytes(b'deb')
                with self.assertRaises(ValueError):
                    release.main('verify-linux')
                rpm.touch()
                with self.assertRaises(ValueError):
                    release.main('verify-linux')
                rpm.write_bytes(b'rpm')
                release.main('verify-linux')
                for extra in (root / f'QuickSave-{tag}-linux-x64.deb', deb.with_suffix('.deb.asc')):
                    extra.write_bytes(b'unexpected')
                    with self.assertRaises(ValueError):
                        release.main('verify-linux')
                    extra.unlink()
            for target in ('x86_64-unknown-linux-gnu', 'aarch64-apple-darwin'):
                with patch.dict(os.environ, TARGET=target), self.assertRaises(ValueError):
                    release.main('verify-linux')

    def test_complete_inventory_only(self):
        tag = 'v' + release.version()
        self.assertEqual({row['target'] for row in release.ROWS}, set(release.TARGETS))
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for row in release.ROWS:
                for name in release.assets(row, tag).values():
                    (directory / name).write_bytes(b'package')
                    if name.endswith(('.rpm', '.deb')):
                        (directory / (name + '.asc')).write_bytes(b'signature')
            self.assertEqual(len(release.inventory(directory, tag).splitlines()), 13)
            extra = directory / 'unexpected'
            extra.touch()
            with self.assertRaises(ValueError):
                release.inventory(directory, tag)
            extra.unlink()
            signature = next(directory.glob('*.asc'))
            signature.write_bytes(b'')
            with self.assertRaises(ValueError):
                release.inventory(directory, tag)
            signature.unlink()
            with self.assertRaises(ValueError):
                release.inventory(directory, tag)

    def test_mismatched_version_fails(self):
        with patch.object(release.tomllib, 'loads', return_value={'package': {'version': 'invalid'}}):
            with self.assertRaises(ValueError):
                release.version()
