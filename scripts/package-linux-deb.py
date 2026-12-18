#!/usr/bin/env python3
"""Build the Linux package vaultwarden-access_<V>_amd64.deb (#110, docs/design/linux-setup-helper.md §4.2, L2).

The input is the Linux desktop release archive, companion-linux-development.tar.gz
(scripts/build-desktop-bundle.sh). Its bundle.json must name platform linux,
architecture x86_64 and this checkout's CLI version V. The package holds:

  /usr/lib/vaultwarden-access/<V>/{vaultwarden-accessd,vw-access,vaultwarden-access-exec,vaultwarden-cli}
                          copies of the bundle's commands (the provider finds its
                          helper beside its own executable)
  /usr/lib/vaultwarden-access/<V>/companion/
                          the complete, unmodified companion bundle (its bundle.json
                          hashes every payload, so nothing is stripped or moved)
  /usr/bin/vw-access, /usr/bin/vaultwarden-cli        relative links into <V>
  /usr/lib/systemd/user/vaultwarden-accessd.service   systemd/user's unit, ExecStart in <V>
  /usr/share/polkit-1/actions/dev.vaultwarden.access.setup.policy   both §6.2 actions
  /usr/lib/sysusers.d/vaultwarden-access.conf         `g vwagents -`
  /usr/share/applications/dev.vaultwarden.companionSlice.desktop and its icon
  /usr/share/doc/vaultwarden-access/{copyright,changelog.gz}
  /usr/share/lintian/overrides/vaultwarden-access     packaging/linux/deb/lintian-overrides

The root helper files (vw-setup-helper-agents/-disruptive) are absent until L3: the
policy names them, pkexec finds no program and runs nothing. Every path is root:root
(`dpkg-deb --root-owner-group`), directories 0755, files 0755 when the input had an
execute bit, else 0644. File times are SOURCE_DATE_EPOCH, else the commit time.

  stage  --archive TAR.GZ --root DIR    write the package tree (DEBIAN/ included); no dpkg
  build  --archive TAR.GZ --output DIR  stage and run dpkg-deb; prints the .deb path
"""
import argparse
import email.utils
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib

sys.dont_write_bytecode = True

REPO = Path(__file__).resolve().parents[1]
SOURCES = REPO / 'packaging/linux/deb'
PACKAGE = 'vaultwarden-access'
ARCHITECTURE = 'amd64'
LIB = 'usr/lib/vaultwarden-access'
COMMANDS = ('vaultwarden-accessd', 'vw-access', 'vaultwarden-access-exec', 'vaultwarden-cli')
BIN_LINKS = ('vw-access', 'vaultwarden-cli')
ARCHIVE_TOP = 'companion-linux'
APP_ID = 'dev.vaultwarden.companionSlice'
UNIT = 'usr/lib/systemd/user/vaultwarden-accessd.service'
UNIT_EXEC = 'ExecStart=%h/.local/bin/vaultwarden-accessd --state-root %h/.local/share/vaultwarden-access/provider'
POLICY = 'usr/share/polkit-1/actions/dev.vaultwarden.access.setup.policy'
SYSUSERS = 'usr/lib/sysusers.d/vaultwarden-access.conf'
DOC = f'usr/share/doc/{PACKAGE}'
MAINTAINER = 'sixtoad <sixtoad@users.noreply.github.com>'
# Ubuntu 24.04 names (checked with apt-cache in ubuntu:24.04): pkexec is its own
# package; GTK 3 is libgtk-3-0t64, which Provides libgtk-3-0. libdbus-1-3 is the
# provider's, GTK the companion's; scripts/test-linux-deb.sh runs ldd on every ELF.
DEPENDS = ('libc6 (>= 2.39), libgcc-s1, libdbus-1-3, libgtk-3-0t64 | libgtk-3-0, '
           'systemd (>= 255), polkitd, pkexec')
DESCRIPTION = """Vaultwarden Access provider, protected commands and desktop companion
 The protected execution provider (vaultwarden-accessd, its systemd user unit
 and its delivery helper), the vw-access and vaultwarden-cli commands, and the
 Flutter desktop companion, all of one release under
 /usr/lib/vaultwarden-access/<version>.
 .
 Installing creates the static vwagents group and nothing else: no account,
 no enabled or started unit. Each user configures and enables the provider
 unit; see docs/desktop-installation.md."""


def version():
    return tomllib.loads((REPO / 'Cargo.toml').read_text())['package']['version']


def epoch():
    if os.environ.get('SOURCE_DATE_EPOCH'):
        return int(os.environ['SOURCE_DATE_EPOCH'])
    return int(subprocess.check_output(['git', 'log', '-1', '--format=%ct'], cwd=REPO, text=True).strip())


def extract_bundle(archive, destination):
    """Extract companion-linux/ from the release archive into destination (must not exist)."""
    with tarfile.open(archive, 'r:gz') as source, tempfile.TemporaryDirectory(prefix='deb-bundle-') as temporary:
        for member in source.getmembers():
            parts = PurePosixPath(member.name).parts
            if not parts or parts[0] != ARCHIVE_TOP or '..' in parts:
                raise ValueError(f'unexpected archive member: {member.name}')
        # The data filter refuses absolute or escaping links, devices and special bits.
        source.extractall(temporary, filter='data')
        shutil.move(str(Path(temporary) / ARCHIVE_TOP), destination)


def check_bundle(companion, expected_version):
    manifest = json.loads((companion / 'bundle.json').read_text())
    if manifest.get('platform') != 'linux' or manifest.get('architecture') != 'x86_64':
        raise ValueError(f"bundle is {manifest.get('platform')}/{manifest.get('architecture')}, not linux/x86_64")
    if manifest.get('cli_version') != expected_version:
        raise ValueError(f"bundle CLI version {manifest.get('cli_version')} is not this checkout's {expected_version}")
    for name in COMMANDS:
        path = companion / 'commands' / name
        if path.is_symlink() or not path.is_file() or not os.access(path, os.X_OK):
            raise ValueError(f'bundle command missing or not an executable file: commands/{name}')
    if not (companion / 'companion_slice').is_file():
        raise ValueError('bundle has no companion_slice executable')


def unit_text(release):
    lines = (REPO / 'systemd/user/vaultwarden-accessd.service').read_text().splitlines()
    if lines.count(UNIT_EXEC) != 1 or sum(line.startswith('ExecStart') for line in lines) != 1:
        raise ValueError('systemd/user/vaultwarden-accessd.service no longer has the expected single ExecStart')
    versioned = UNIT_EXEC.replace('%h/.local/bin/', f'/usr/lib/vaultwarden-access/{release}/')
    return '\n'.join(versioned if line == UNIT_EXEC else line for line in lines) + '\n'


def template(name, release):
    return (SOURCES / name).read_text().replace('@VERSION@', release)


def copyright_text(release):
    license_lines = (REPO / 'LICENSE').read_text().rstrip('\n').splitlines()
    body = '\n'.join(' ' + line if line.strip() else ' .' for line in license_lines)
    return template('copyright.in', release).replace('@LICENSE@', body)


def changelog(release, when):
    stamp = email.utils.formatdate(when, usegmt=False).replace('-0000', '+0000')
    text = (f'{PACKAGE} ({release}) noble; urgency=medium\n\n'
            f'  * Release {release}; notes: https://github.com/sixtoad/vaultwarden-cli/releases\n\n'
            f' -- {MAINTAINER}  {stamp}\n')
    return gzip.compress(text.encode(), compresslevel=9, mtime=0)


def write(root, relative, data, mode=0o644):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    path.chmod(mode)


def normalize(root, when):
    """Directories 0755; files 0755 if the input had an execute bit, else 0644."""
    for path in sorted(root.rglob('*'), reverse=True) + [root]:
        if path.is_symlink():
            os.utime(path, (when, when), follow_symlinks=False)
            continue
        if path.is_dir():
            path.chmod(0o755)
        elif path.is_file():
            path.chmod(0o755 if path.stat().st_mode & 0o111 else 0o644)
        else:
            raise ValueError(f'unsupported file type: {path}')
        os.utime(path, (when, when))


def payload(root):
    return [p for p in sorted(root.rglob('*')) if p.relative_to(root).parts[0] != 'DEBIAN']


def control(root, release):
    entries = payload(root)
    size = sum(-(-p.lstat().st_size // 1024) if p.is_file() and not p.is_symlink() else 1 for p in entries)
    return (f'Package: {PACKAGE}\nVersion: {release}\nArchitecture: {ARCHITECTURE}\n'
            f'Maintainer: {MAINTAINER}\nInstalled-Size: {size}\nDepends: {DEPENDS}\n'
            'Section: utils\nPriority: optional\nHomepage: https://github.com/sixtoad/vaultwarden-cli\n'
            f'Description: {DESCRIPTION}\n')


def stage(archive, root):
    release, when = version(), epoch()
    root = Path(root)
    if root.exists() and any(root.iterdir()):
        raise ValueError(f'staging directory is not empty: {root}')
    root.mkdir(parents=True, exist_ok=True)
    versioned = root / LIB / release
    versioned.mkdir(parents=True)
    extract_bundle(archive, versioned / 'companion')
    check_bundle(versioned / 'companion', release)
    for name in COMMANDS:
        shutil.copyfile(versioned / 'companion/commands' / name, versioned / name)
        (versioned / name).chmod(0o755)
    (root / 'usr/bin').mkdir(parents=True)
    for name in BIN_LINKS:
        (root / 'usr/bin' / name).symlink_to(f'../lib/vaultwarden-access/{release}/{name}')
    write(root, UNIT, unit_text(release))
    write(root, POLICY, template('dev.vaultwarden.access.setup.policy.in', release))
    write(root, SYSUSERS, (SOURCES / 'vaultwarden-access.sysusers').read_text())
    write(root, f'usr/share/applications/{APP_ID}.desktop', template('companion.desktop.in', release))
    write(root, f'usr/share/icons/hicolor/256x256/apps/{APP_ID}.png',
          (REPO / 'companion/macos/Runner/Assets.xcassets/AppIcon.appiconset/app_icon_256.png').read_bytes())
    write(root, f'{DOC}/copyright', copyright_text(release))
    write(root, f'{DOC}/changelog.gz', changelog(release, when))
    write(root, f'usr/share/lintian/overrides/{PACKAGE}', (SOURCES / 'lintian-overrides').read_text())
    write(root, 'DEBIAN/postinst', (SOURCES / 'postinst').read_text(), 0o755)
    normalize(root, when)
    sums = ''.join(f'{hashlib.md5(p.read_bytes()).hexdigest()}  {p.relative_to(root).as_posix()}\n'
                   for p in payload(root) if p.is_file() and not p.is_symlink())
    write(root, 'DEBIAN/md5sums', sums)
    write(root, 'DEBIAN/control', control(root, release))
    normalize(root / 'DEBIAN', when)
    return release


def build(archive, output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='deb-root-') as temporary:
        root = Path(temporary) / 'root'
        release = stage(archive, root)
        deb = output / f'{PACKAGE}_{release}_{ARCHITECTURE}.deb'
        subprocess.run(['dpkg-deb', '--root-owner-group', '-Zxz', '--build', str(root), str(deb)], check=True)
    print(deb)
    return deb


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('action', choices=['stage', 'build'])
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--root', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.action == 'stage':
        if args.root is None:
            parser.error('stage needs --root')
        stage(args.archive, args.root)
    else:
        if args.output is None:
            parser.error('build needs --output')
        build(args.archive, args.output)


if __name__ == '__main__':
    main()
