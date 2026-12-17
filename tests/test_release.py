# SPDX-License-Identifier: GPL-3.0-only
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

with patch.object(sys, 'path', [str(Path(__file__).resolve().parents[1] / 'scripts'), *sys.path]):
    import release


class ReleaseTests(unittest.TestCase):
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
