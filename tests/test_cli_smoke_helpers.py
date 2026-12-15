# SPDX-License-Identifier: GPL-3.0-only
"""Bounded CLI harness checks; the built native CLI smoke is separate."""
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location(
    "cli_smoke", Path(__file__).resolve().parents[1] / "scripts/cli_smoke.py"
)
smoke = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(smoke)


class SmokeHarnessTests(unittest.TestCase):
    def invoke(self, script, messages=None):
        with tempfile.TemporaryDirectory(prefix="quicksave-cli-harness-") as directory:
            return smoke.invoke(
                Path(sys.executable), ["-c", script],
                Path(directory).resolve(), os.environ.copy(), messages,
            )

    def test_json_input_and_output_roundtrip(self):
        result = self.invoke(
            "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())",
            [{"method": "shutdown"}],
        )
        self.assertEqual(result, b'{"method": "shutdown"}\n')

    def test_subprocess_output_is_bounded(self):
        with mock.patch.object(smoke, "OUTPUT_LIMIT", 1024):
            with self.assertRaisesRegex(RuntimeError, "output bound"):
                self.invoke("print('x' * 65536)")

    def test_subprocess_stderr_is_bounded(self):
        with mock.patch.object(smoke, "OUTPUT_LIMIT", 1024):
            with self.assertRaisesRegex(RuntimeError, "output bound"):
                self.invoke("import sys; print('x' * 65536, file=sys.stderr)")

    def test_failed_command_withholds_private_stderr(self):
        with self.assertRaisesRegex(RuntimeError, "output withheld") as caught:
            self.invoke("import sys; print('private-token-fixture', file=sys.stderr); sys.exit(1)")
        self.assertNotIn("private-token-fixture", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
