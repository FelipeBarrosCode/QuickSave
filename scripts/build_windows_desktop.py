#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Stage pinned rclone and build the local Windows debug desktop executable."""
from __future__ import annotations

import argparse
import hashlib
import http.client
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DESKTOP = Path("apps/desktop/src-tauri/Cargo.toml")
DEFAULT_TARGET_DIR = ROOT / "target" / "optimized-desktop"
PIN_ENV = "QUICKSAVE_WINDOWS_RCLONE_SHA256"
HOST = "downloads.rclone.org"
VERSION = "v1.76.0"
# https://downloads.rclone.org/v1.76.0/SHA256SUMS (ZIP digests, not EXE digests).
RELEASES = {
    "x86_64-pc-windows-msvc": ("amd64", "8b4fd2737ade4e70c057ef4a49deb7cffe94b0fb9d7587c189d149823f21a1dc"),
    "i686-pc-windows-msvc": ("386", "b9c8d062ff61e2addfc31c1981219d90f99e0012cba45b649f728082ad810d5c"),
    "aarch64-pc-windows-msvc": ("arm64", "c406c8a69a5a408e50624aa990fbb0a6266b3a4e83782a94de3cb96f50f86f10"),
}
MAX_ZIP_BYTES = 64 * 1024 * 1024
MAX_EXE_BYTES = 128 * 1024 * 1024  # Match the Windows runtime's admission limit.
CHUNK = 1024 * 1024


def entry(path: Path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError(f"Symlinks and reparse points are not supported: {path}")
    return info


def directory(path: Path, *, create: bool = False) -> None:
    if path != path.parent:
        directory(path.parent, create=create)
    info = entry(path)
    if info is None and create:
        path.mkdir(exist_ok=True)
        info = entry(path)
    if info is None or not stat.S_ISDIR(info.st_mode):
        raise ValueError(f"Expected a directory: {path}")


def file_exists(path: Path) -> bool:
    info = entry(path)
    if info is None:
        return False
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"Expected a regular file: {path}")
    return True


def stream_sha256(source, limit: int, label: str, destination=None) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    while chunk := source.read(min(CHUNK, limit + 1 - size)):
        size += len(chunk)
        if size > limit:
            raise ValueError(f"{label} exceeds its {limit}-byte limit")
        digest.update(chunk)
        if destination is not None:
            destination.write(chunk)
    if not size:
        raise ValueError(f"{label} is empty")
    return digest.hexdigest(), size


def download(zip_name: str, destination) -> str:
    # Fixed HTTPS origin, verified TLS, no proxy lookup or redirect following.
    connection = http.client.HTTPSConnection(HOST, timeout=30)
    try:
        connection.request("GET", f"/{VERSION}/{zip_name}")
        with connection.getresponse() as response:
            if response.status != 200:
                raise ValueError(f"{HOST} returned HTTP {response.status} for {zip_name}")
            return stream_sha256(response, MAX_ZIP_BYTES, zip_name, destination)[0]
    finally:
        connection.close()


def stage_exe(verified_zip, member: str, resource: Path) -> str:
    with zipfile.ZipFile(verified_zip) as archive:
        matches = [item for item in archive.infolist() if item.orig_filename == member]
        if len(matches) != 1 or not 0 < matches[0].file_size <= MAX_EXE_BYTES:
            raise ValueError(f"Expected one bounded ZIP member: {member}")
        directory(resource.parent, create=True)
        exists = file_exists(resource)
        # Write only this fixed file, never an archive-controlled path.
        with tempfile.TemporaryDirectory(dir=resource.parent, prefix=".rclone-") as scratch:
            staged = Path(scratch) / resource.name
            with archive.open(matches[0]) as source, staged.open("xb") as output:
                digest, size = stream_sha256(source, MAX_EXE_BYTES, member, output)
            if size != matches[0].file_size:
                raise ValueError(f"ZIP member size did not match: {member}")
            if exists:
                with resource.open("rb") as current:
                    if os.fstat(current.fileno()).st_size == size:
                        if stream_sha256(current, MAX_EXE_BYTES, str(resource)) == (digest, size):
                            return digest  # Keep the already verified resource in place.
            staged.replace(resource)
            return digest


def stage_rclone(target: str, target_dir: Path, debug_dir: Path, explicit_zip: Path | None, offline: bool) -> str:
    arch, expected = RELEASES[target]
    return stage_release("windows", arch, expected, target_dir, debug_dir / "resources" / "rclone.exe", explicit_zip, offline)


def stage_release(platform: str, arch: str, expected: str, target_dir: Path, resource: Path,
                  explicit_zip: Path | None = None, offline: bool = False) -> str:
    stem = f"rclone-{VERSION}-{platform}-{arch}"
    member = "rclone.exe" if platform == "windows" else "rclone"
    cached = target_dir / "rclone-cache" / f"{stem}.zip"
    directory(cached.parent, create=True)
    if explicit_zip is not None:
        directory(explicit_zip.parent)
        if not file_exists(explicit_zip):
            raise ValueError(f"Specified rclone archive does not exist: {explicit_zip}")
        source_path = explicit_zip
    else:
        source_path = cached if file_exists(cached) else None
    if source_path is None and offline:
        raise ValueError(f"No cached archive at {cached}; supply --rclone-zip or allow the official download")

    source_label = str(source_path) if source_path else f"https://{HOST}/{VERSION}/{cached.name}"
    print(f"Verifying rclone archive: {source_label}", flush=True)
    # Extract from the same private snapshot we hash, not from a reopened input path.
    with tempfile.TemporaryDirectory(dir=cached.parent, prefix=".verify-") as scratch:
        snapshot = Path(scratch) / cached.name
        with snapshot.open("x+b") as verified_zip:
            if source_path is None:
                actual = download(cached.name, verified_zip)
            else:
                with source_path.open("rb") as source:
                    actual, _ = stream_sha256(source, MAX_ZIP_BYTES, cached.name, verified_zip)
            if actual != expected:
                raise ValueError(f"ZIP SHA-256 mismatch for {source_label}: expected {expected}, got {actual}")
            verified_zip.seek(0)
            digest = stage_exe(verified_zip, f"{stem}/{member}", resource)
            if platform != "windows":
                resource.chmod(0o755)
        if source_path is None:
            snapshot.replace(cached)
    print(f"Verified ZIP SHA-256: {actual}", flush=True)
    return digest


def native_target() -> str:
    # Untargeted Cargo builds reuse target-dir/debug; overrides can change that layout.
    if os.environ.get("CARGO_BUILD_TARGET") is not None:
        raise ValueError("CARGO_BUILD_TARGET is set; pass --target explicitly")
    cargo_home = ROOT / Path(os.environ.get("CARGO_HOME") or (Path.home() / ".cargo"))
    for folder in {cargo_home, *(base / ".cargo" for base in (ROOT, *ROOT.parents))}:
        for name in ("config", "config.toml"):
            config = folder / name
            if not file_exists(config):
                continue
            directory(config.parent)
            with config.open("rb") as file:
                data = file.read(CHUNK + 1)
            if len(data) > CHUNK:
                raise ValueError(f"Cargo config exceeds the {CHUNK}-byte limit: {config}")
            settings = tomllib.loads(data.decode("utf-8"))
            if "target" in settings.get("build", {}) or "rustc" in settings.get("build", {}) or "include" in settings:
                raise ValueError(f"Custom target, compiler or includes in {config}; pass --target explicitly")

    compiler = os.environ.get("RUSTC") or os.environ.get("CARGO_BUILD_RUSTC") or "rustc"
    with subprocess.Popen([compiler, "-vV"], cwd=ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE) as rustc:
        timer = threading.Timer(15, rustc.kill)
        timer.start()
        try:
            output = rustc.stdout.read(16 * 1024 + 1)
            if len(output) > 16 * 1024:
                raise ValueError("Rust compiler version output exceeds its limit")
            if rustc.wait() != 0:
                raise ValueError("Could not query the installed Rust compiler host (15-second timeout)")
        finally:
            timer.cancel()
            if rustc.poll() is None:
                rustc.kill()
    host = next((line[6:] for line in output.decode("utf-8").splitlines() if line.startswith("host: ")), "")
    if host not in RELEASES:
        raise ValueError(f"Unsupported Rust host {host!r}; pass an explicit Windows MSVC --target")
    return host


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=RELEASES, help="explicit Rust target (default: native host, reuse debug/)")
    parser.add_argument("--target-dir", type=Path, default=DEFAULT_TARGET_DIR, help="Cargo output and rclone cache root")
    parser.add_argument("--rclone-zip", type=Path, help="local official ZIP; still checked against the source pin")
    parser.add_argument("--offline", action="store_true", help="fail instead of downloading a missing rclone ZIP")
    parser.add_argument("--stage-only", action="store_true", help="verify and stage rclone without running Cargo")
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("this helper requires Windows")

    target = args.target or native_target()
    target_dir = Path(os.path.abspath(args.target_dir))
    explicit_zip = Path(os.path.abspath(args.rclone_zip)) if args.rclone_zip else None
    debug_dir = (target_dir / args.target if args.target else target_dir) / "debug"
    if not args.stage_only and not (ROOT / "apps/desktop/dist/index.html").is_file():
        raise ValueError("Missing frontend dist/index.html; run npm run build in apps/desktop first")
    digest = stage_rclone(target, target_dir, debug_dir, explicit_zip, args.offline)
    print(f"Staged {target} resource: {debug_dir / 'resources' / 'rclone.exe'}", flush=True)
    print(f"{PIN_ENV}={digest}", flush=True)
    command = ["cargo", "build", "--frozen", "--manifest-path", str(DESKTOP), "--bin", "quicksave-desktop",
               "--target-dir", str(target_dir)]
    if args.target:
        command.extend(("--target", target))
    print(f"Cargo command (with the pin above): {subprocess.list2cmdline(command)}", flush=True)
    if args.stage_only:
        return 0
    subprocess.run(command, cwd=ROOT, env={**os.environ, PIN_ENV: digest}, check=True)
    print(f"Debug executable: {debug_dir / 'quicksave-desktop.exe'}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, http.client.HTTPException, zipfile.BadZipFile, subprocess.CalledProcessError) as error:
        print(f"Windows desktop build failed: {error}", file=sys.stderr)
        raise SystemExit(1)
