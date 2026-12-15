#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Smoke-test the native workspace CLI with temporary roots and an ephemeral vault."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import uuid

OUTPUT_LIMIT = 256 * 1024


def invoke(binary, args, root, env, messages=None):
    process = subprocess.Popen(
        [str(binary), *args], cwd=root, env=env,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    outputs = [bytearray(), bytearray()]
    errors = []

    def drain(stream, output):
        try:
            while block := stream.read(4096):
                if len(output) + len(block) > OUTPUT_LIMIT:
                    errors.append("CLI output bound exceeded")
                    process.kill()
                    return
                output.extend(block)
        except OSError:
            errors.append("CLI output could not be read")
        finally:
            stream.close()

    workers = [
        threading.Thread(target=drain, args=(process.stdout, outputs[0])),
        threading.Thread(target=drain, args=(process.stderr, outputs[1])),
    ]
    for worker in workers:
        worker.start()
    try:
        for message in messages or []:
            process.stdin.write(json.dumps(message).encode() + b"\n")
        process.stdin.close()
        process.wait(timeout=90)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=10)
        for worker in workers:
            worker.join(timeout=10)
        if any(worker.is_alive() for worker in workers):
            raise RuntimeError("CLI output worker failed to stop")
    if errors:
        raise RuntimeError(errors[0])
    if process.returncode:
        raise RuntimeError(f"CLI command failed ({process.returncode}); output withheld")
    return bytes(outputs[0])


def smoke(binary):
    with tempfile.TemporaryDirectory(prefix="quicksave-cli-native-") as directory:
        root = Path(directory).resolve()
        home = root / "home"
        home.mkdir()
        env = dict(os.environ)
        for name in list(env):
            if name.startswith(("QUICKSAVE_", "NOLAND_", "RCLONE_")):
                del env[name]
        env.update(HOME=str(home), USERPROFILE=str(home), TMPDIR=str(root))
        capabilities = json.loads(invoke(binary, ["capabilities"], root, env))
        assert capabilities["storageImplementation"] == "noland-shared-storage"
        assert capabilities["legacyLocalRepositorySupported"] is False
        output = invoke(
            binary,
            ["workspace", "--data-dir", str(root / "state"), "--home", str(home), "--isolated"],
            root, env,
            [
                {"method": "query", "query": "provider_types"},
                {"method": "execute", "ticket_id": str(uuid.uuid4())},
                {"method": "prepare", "action": "upload", "params": {
                    "softwareId": "fixture", "providerId": "fixture",
                    "_scopeFingerprint": "caller-forged",
                }},
                {"method": "shutdown"},
            ],
        )
        responses = [json.loads(line) for line in output.splitlines()]
        assert len(responses) == 4
        assert "result" in responses[0]
        assert "error" in responses[1]
        assert "error" in responses[2]
        assert responses[3] == {"result": {"shutdown": True}}
        return {"status": "passed", "nativeWorkspace": True, "productionCredentialsUsed": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(smoke(args.binary.resolve())))
