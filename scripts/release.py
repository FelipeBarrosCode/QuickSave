# SPDX-License-Identifier: GPL-3.0-only
"""Prepare verified helper bytes, build, and enforce the release asset contract."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib

from desktop_with_rclone import ROOT, TARGETS, PIN_ENV, stage_release

DESKTOP = ROOT / 'apps/desktop'
TAURI = DESKTOP / 'src-tauri'
OUTPUT = ROOT / 'out'
ROWS = json.loads((ROOT / '.github/desktop-targets.json').read_text())
EXTENSIONS = {'nsis': 'exe', 'dmg': 'dmg', 'deb': 'deb', 'rpm': 'rpm'}


def version():
    versions = {json.loads(p.read_text())['version'] for p in [
        DESKTOP / 'package.json', TAURI / 'tauri.conf.json', DESKTOP / 'package-lock.json']}
    versions.add(tomllib.loads((TAURI / 'Cargo.toml').read_text())['package']['version'])
    if len(versions) != 1 or not re.fullmatch(r'(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}', next(iter(versions))):
        raise ValueError('Expected matching stable desktop versions')
    return versions.pop()


def assets(row, tag):
    return {kind: f'QuickSave-{tag}-{row["name"]}.{EXTENSIONS[kind]}'
            for kind in row['bundles'].split(',') if kind != 'app'}


def digest(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def verify_files(directory, expected):
    if {p.name for p in directory.iterdir()} != expected:
        raise ValueError('Missing or unexpected release assets')
    for name in expected:
        path = directory / name
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError(f'Invalid release asset: {name}')


def inventory(directory, tag):
    expected = {name for row in ROWS for name in assets(row, tag).values()}
    expected.update({name + '.asc' for name in expected if name.endswith(('.deb', '.rpm'))})
    verify_files(directory, expected)
    return ''.join(f'{digest(directory / name)}  {name}\n' for name in sorted(expected))


def clean_local(target):
    # Include path dependencies outside Tauri's standalone workspace. Never
    # carry an application crate (including the helper pin) into a signed build.
    manifest = ['--locked', '--manifest-path', str(TAURI / 'Cargo.toml')]
    metadata = json.loads(subprocess.check_output([
        'cargo', 'metadata', *manifest, '--format-version', '1', '--filter-platform', target,
    ], timeout=120))
    local = [p['name'] for p in metadata['packages'] if p['source'] is None]
    if not {'quicksave-desktop', 'quicksave-noland'}.issubset(local):
        raise ValueError('Missing local desktop crates')
    subprocess.run(['cargo', 'clean', *manifest, '--release', '--target', target,
                    *(f'--package={name}' for name in local)], check=True, timeout=120)


def main(mode):
    tag = 'v' + version()
    if mode == 'plan':
        print('tag=' + tag)
        groups = {'native': [], 'linux': []}
        for row in ROWS:
            platform = TARGETS[row['target']][0]
            groups['linux' if platform == 'linux' else 'native'].append(row)
        for group, rows in groups.items():
            print(group + '=' + json.dumps({'include': rows}, separators=(',', ':')))
        return
    if mode == 'checksums':
        (OUTPUT / 'SHA256SUMS').write_text(inventory(OUTPUT, tag))
        return
    target = os.environ['TARGET']
    row = next(r for r in ROWS if r['target'] == target)
    platform, arch, checksum = TARGETS[target]
    if mode == 'clean-local':
        clean_local(target)
        return
    if mode == 'verify-linux':
        packages = assets(row, tag)
        if platform != 'linux' or set(packages) != {'deb', 'rpm'}:
            raise ValueError('Expected a Linux signing target')
        verify_files(OUTPUT, set(packages.values()))
        return
    windows = platform == 'windows'
    helper = TAURI / 'gen/release' / ('rclone.exe' if windows else 'rclone')
    if mode == 'stage':
        helper.parent.mkdir(parents=True, exist_ok=False)
        stage_release(platform, arch, checksum, ROOT / 'target', helper)
        return
    release = ROOT / 'target' / target / 'release'
    if mode == 'collect':
        OUTPUT.mkdir(exist_ok=False)
        for kind, name in assets(row, tag).items():
            package, = (release / 'bundle' / kind).glob('*.' + EXTENSIONS[kind])
            if package.is_symlink() or not package.is_file() or not package.stat().st_size:
                raise ValueError(f'Invalid package: {package}')
            shutil.copyfile(package, OUTPUT / name)
        return
    bundle = {'resources': {helper.relative_to(TAURI).as_posix(): 'resources/' + helper.name,
                            'rclone-LICENSE.txt': 'resources/rclone-LICENSE.txt'}}
    if mode == 'build':
        # The runtime checks the exact executable bytes, including its signature.
        pin = digest(helper)
        os.environ[PIN_ENV if windows else 'QUICKSAVE_UNIX_RCLONE_SHA256'] = pin
        (helper.parent / 'pin').write_text(pin)
        args = ['--no-sign', '--no-bundle', '--', '--locked']
    elif mode == 'bundle':
        if digest(helper) != (helper.parent / 'pin').read_text():
            raise ValueError('Helper changed after compilation')
        args = ['--bundles', 'app' if platform == 'osx' else row['bundles']]
        if windows:
            bundle['windows'] = {'signCommand': {'cmd': 'pwsh', 'args': [
                '-NoProfile', '-File', str(ROOT / 'scripts/sign-windows.ps1'), '%1']}}
        else:
            args.append('--no-sign')
    else:
        raise ValueError(mode)
    subprocess.run(['node', 'node_modules/@tauri-apps/cli/tauri.js', mode, '--ci', '--target', target,
                    '--config', json.dumps({'bundle': bundle}), *args], cwd=DESKTOP, check=True)


if __name__ == '__main__':
    main(sys.argv[1])
