"""Build or develop QuickSave with a verified, target-specific rclone resource."""
# SPDX-License-Identifier: GPL-3.0-only
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from build_windows_desktop import DESKTOP, RELEASES, PIN_ENV, ROOT, stage_release

# Archive SHA-256 pins from https://downloads.rclone.org/v1.76.0/SHA256SUMS.
TARGETS = {target: ("windows", *release) for target, release in RELEASES.items()}
TARGETS.update({
    "x86_64-unknown-linux-gnu": ("linux", "amd64", "b00f00b3266c3764413afe599d3ec316f6f43b3e0ea8a0bc1d186d2133e46df7"),
    "aarch64-unknown-linux-gnu": ("linux", "arm64", "ee169016675e23a69d77240565133ff7dbc9b33d16fa8f7053d4af39f1eaeb78"),
    "x86_64-apple-darwin": ("osx", "amd64", "4f5835733d52b818340f97b1fc0348a70461534d123363a183ca2b660219595a"),
    "aarch64-apple-darwin": ("osx", "arm64", "e72dc90b70f4947a7b72b61bde4a4fbba5777b2874fb448951ffdde67ebd0ab7"),
})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("build", "dev", "build-local"))
    parser.add_argument("--target", choices=TARGETS)
    parser.add_argument("--offline", action="store_true", help="require a cached, checksum-verified rclone archive")
    parser.add_argument("--target-dir", type=Path, help="Cargo output directory for build-local")
    args, forwarded = parser.parse_known_args()
    target = args.target
    if target is None:
        version = subprocess.check_output(["rustc", "-vV"], text=True, timeout=15)
        target = next(line.removeprefix("host: ") for line in version.splitlines() if line.startswith("host: "))
    if target not in TARGETS:
        parser.error(f"No pinned rclone release for {target}")
    if any(arg in ("--config", "-c") or arg.startswith("--config=") for arg in forwarded):
        parser.error("Custom config overrides are not supported by the rclone packaging wrapper")
    if args.mode == "build-local" and any(
        arg in ("--release", "-r", "--profile", "--target")
        or arg.startswith(("--profile=", "--target=")) for arg in forwarded
    ):
        parser.error("build-local stages rclone for the selected target's debug profile only")
    platform, arch, checksum = TARGETS[target]
    desktop = ROOT / "apps/desktop"
    tauri = desktop / "src-tauri"
    pin_var = PIN_ENV if platform == "windows" else "QUICKSAVE_UNIX_RCLONE_SHA256"
    resource = "resources/rclone.exe" if platform == "windows" else "resources/rclone"
    if args.mode == "build-local":
        target_dir = (ROOT / (args.target_dir or Path("target/native-desktop"))).absolute()
        if not (desktop / "dist/index.html").is_file():
            parser.error("Missing frontend dist/index.html; build the desktop frontend first")
        helper = target_dir / target / "debug" / resource
        digest = stage_release(platform, arch, checksum, ROOT / "target", helper, offline=args.offline)
        env = {**os.environ, pin_var: digest, "CARGO_TARGET_DIR": str(target_dir)}
        return subprocess.call([
            "cargo", "build", "--locked", "--manifest-path", str(DESKTOP),
            "--target", target, "--bin", "quicksave-desktop", *forwarded,
        ], cwd=ROOT, env=env)
    if args.target_dir is not None:
        parser.error("--target-dir is only valid with build-local")
    staging = tauri / "gen"
    staging.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rclone-", dir=staging) as scratch:
        helper = Path(scratch) / Path(resource).name
        digest = stage_release(platform, arch, checksum, ROOT / "target", helper, offline=args.offline)
        config = json.dumps({"bundle": {"resources": {
            helper.relative_to(tauri).as_posix(): resource,
            "rclone-LICENSE.txt": "resources/rclone-LICENSE.txt",
        }}})
        env = {**os.environ, pin_var: digest}
        cli = desktop / "node_modules/@tauri-apps/cli/tauri.js"
        return subprocess.call(["node", str(cli), args.mode, "--target", target, "--config", config, *forwarded], cwd=desktop, env=env)


if __name__ == "__main__":
    raise SystemExit(main())
