#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Create isolated, repeatable native file/folder/app fixtures; verify restored bytes.

No provider access, vault access, live QuickSave state, or remote deletion.
Remote deletion is performed through QuickSave's preview-bound UI.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import stat
import subprocess
import sys
import tempfile

MAX_FILES = 4096
MAX_BYTES = 512 * 1024 * 1024
BLOCK = 64 * 1024
FORMAT = "quicksave-mock-backup-v1"


def digest_file(path: Path) -> tuple[int, str]:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as file:
        before = os.fstat(file.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_BYTES:
            raise ValueError("Fixture contains a non-regular or oversized file")
        digest = hashlib.sha256()
        count = 0
        while block := file.read(BLOCK):
            count += len(block)
            if count > MAX_BYTES:
                raise ValueError("Fixture file grew beyond its bound")
            digest.update(block)
        after = os.fstat(file.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
            after.st_size, after.st_mtime_ns, after.st_ctime_ns
        ):
            raise ValueError("Fixture changed during verification")
        return count, digest.hexdigest()


def inventory(path: Path) -> dict:
    # Reject symlink ancestors too, including a substituted restore root.
    for parent in [*reversed(path.absolute().parents), path.absolute()]:
        if parent.is_symlink():
            raise ValueError("Fixture verification does not follow symlinks")
    files, directories = {}, []
    total = 0

    def visit(current: Path, relative: str) -> None:
        nonlocal total
        mode = current.lstat().st_mode
        if stat.S_ISDIR(mode):
            directories.append(relative)
            if len(directories) > MAX_FILES:
                raise ValueError("Too many fixture directories")
            for child in sorted(current.iterdir()):
                visit(child, f"{relative}/{child.name}" if relative else child.name)
        elif stat.S_ISREG(mode):
            if len(files) >= MAX_FILES:
                raise ValueError("Too many fixture files")
            length, digest = digest_file(current)
            total += length
            if total > MAX_BYTES:
                raise ValueError("Fixture exceeds verification byte limit")
            files[relative] = {"bytes": length, "sha256": digest}
        else:
            raise ValueError("Fixture contains a symlink or special file")

    visit(path, "")
    return {"files": files, "directories": directories, "bytes": total}


def payload(path: Path, size: int, seed: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as file:
        for offset in range(0, size, BLOCK):
            # Independent blocks avoid a misleading all-zero/compressible benchmark.
            file.write(hashlib.shake_256(f"{seed}:{offset}".encode()).digest(min(BLOCK, size - offset)))


def create(parent: Path, files: int = 256, kib: int = 256, build_app: bool = True) -> Path:
    if not 2 <= files <= 2000 or not 1 <= kib <= 1024 or files * kib > 384 * 1024:
        raise ValueError("Use 2–2000 files, 1–1024 KiB each, at most 384 MiB of generated payloads")
    if build_app and sys.platform != "darwin":
        raise ValueError("The runnable app fixture requires macOS; use --files-only elsewhere")
    root = Path(tempfile.mkdtemp(prefix="quicksave-mock-", dir=parent.resolve(strict=True)))
    sources = root / "sources"
    sources.mkdir()
    single = sources / "Mock file.bin"
    folder = sources / "Mock folder"
    folder.mkdir()
    payload(single, 1024 * 1024, "single-file-v1")
    app = sources / "QuickSave Mock App.app"
    if build_app:
        resources = app / "Contents/Resources"
        resources.mkdir(parents=True)
        binary = app / "Contents/MacOS/QuickSaveMockApp"
        binary.parent.mkdir()
        with (app / "Contents/Info.plist").open("xb") as file:
            plistlib.dump({
                "CFBundleIdentifier": "org.quicksave.fixture.mockapp",
                "CFBundleName": "QuickSave Mock App",
                "CFBundleExecutable": "QuickSaveMockApp",
                "CFBundlePackageType": "APPL",
                "CFBundleVersion": "1",
                "CFBundleShortVersionString": "1.0",
            }, file)
        cache = root / "compiler-cache"
        cache.mkdir()
        subprocess.run([
            "/usr/bin/xcrun", "clang", "-x", "objective-c", "-fobjc-arc",
            "-framework", "Cocoa", "-O2", "-fmodules-cache-path=" + str(cache),
            str(Path(__file__).with_name("QuickSaveMockApp.m")), "-o", str(binary),
        ], check=True, timeout=120, env={
            "PATH": "/usr/bin:/bin", "HOME": str(root), "TMPDIR": str(root),
            "CLANG_MODULE_CACHE_PATH": str(cache),
        })
        (resources / "settings.json").write_text('{"fixture":true,"theme":"dark","version":1}\n')
    else:
        resources = folder / "Saved data"
    for index in range(files):
        base = resources if build_app and index % 2 else folder
        payload(base / f"Group {index % 8}" / "nested" / f"sample-{index:04}.bin",
                kib * 1024, f"sample-{index}")
    (folder / "Empty folder").mkdir()
    (folder / "Unicode café").mkdir()
    (folder / "Unicode café/read me.txt").write_text("QuickSave fixture — spaces and Unicode.\n")
    (folder / "empty.txt").touch()
    selected = {"file": single, "folder": folder}
    if build_app:
        selected["app"] = app
    manifest = {"format": FORMAT, "sources": {
        name: {"path": str(path.relative_to(root)), **inventory(path)}
        for name, path in selected.items()
    }}
    (root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    (root / "restores").mkdir()
    return root


def verify(manifest: Path, source: str, restored: Path) -> None:
    if manifest.stat().st_size > 2 * 1024 * 1024:
        raise ValueError("Oversized fixture manifest")
    with manifest.open() as file:
        data = json.load(file)
    if data.get("format") != FORMAT or source not in data["sources"]:
        raise ValueError("Not a supported fixture manifest/source")
    expected = data["sources"][source]
    actual = inventory(restored)
    if any(actual[key] != expected[key] for key in ("files", "directories", "bytes")):
        missing = set(expected["files"]) - set(actual["files"])
        extra = set(actual["files"]) - set(expected["files"])
        changed = [name for name in set(actual["files"]) & set(expected["files"])
                   if actual["files"][name] != expected["files"][name]]
        raise ValueError(f"Restore differs: {len(missing)} missing, {len(extra)} extra, "
                         f"{len(changed)} changed files; empty directories are also checked")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("create")
    make.add_argument("--parent", type=Path, default=Path(tempfile.gettempdir()))
    make.add_argument("--files", type=int, default=256)
    make.add_argument("--kib", type=int, default=256)
    make.add_argument("--files-only", action="store_true")
    check = commands.add_parser("verify")
    check.add_argument("--manifest", type=Path, required=True)
    check.add_argument("--source", choices=("file", "folder", "app"), required=True)
    check.add_argument("--restored", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "create":
        root = create(args.parent, args.files, args.kib, not args.files_only)
        print(json.dumps({"fixture": str(root), "manifest": str(root / "manifest.json"),
                          "sources": str(root / "sources"), "restores": str(root / "restores")}, indent=2))
    else:
        verify(args.manifest, args.source, args.restored)
        print("PASS: exact restored file hashes, lengths, paths and directories match.")


if __name__ == "__main__":
    main()
