#!/usr/bin/env python3
"""Build the Linux package vaultwarden-access_<V>_amd64.deb (#110, docs/design/linux-setup-helper.md §4.2, L2, L3).

The inputs are the Linux desktop release archive, companion-linux-development.tar.gz
(scripts/build-desktop-bundle.sh), and the setup helper
(scripts/build-linux-setup-helper.sh). The archive's bundle.json must name platform linux,
architecture x86_64 and this checkout's CLI version V. The package holds:

  /usr/lib/vaultwarden-access/<V>/{vaultwarden-accessd,vw-access,vaultwarden-access-exec,vaultwarden-cli}
                          copies of the bundle's commands (the provider finds its
                          helper beside its own executable)
  /usr/lib/vaultwarden-access/<V>/{vw-setup-helper-agents,vw-setup-helper-disruptive}
                          the root setup helper twice, same bytes: pkexec picks the
                          polkit action by the program's path (§6.2)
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

Every path is root:root
(`dpkg-deb --root-owner-group`), directories 0755, files 0755 when the input had an
execute bit, else 0644. File times are SOURCE_DATE_EPOCH, else the commit time;
dpkg-deb gets the same SOURCE_DATE_EPOCH, so its member times are fixed too and
the same archive and checkout give the same .deb.

The archive is checked before anything is staged: every member lies under
companion-linux/ (no absolute name, no `..`, no link whose target leaves it), and
the extracted tree is exactly bundle.json's inventory (every payload's sha256 and
execute bit, every internal link; no unlisted file). The helper must be a regular file,
not a link, an x86-64 Linux ELF program, and carry the release marker its build puts in
(vw-setup-helper-release=<V>;) for this checkout's V.

  stage  --archive TAR.GZ --setup-helper FILE --root DIR    write the package tree (DEBIAN/ included); no dpkg
  build  --archive TAR.GZ --setup-helper FILE --output DIR  stage and run dpkg-deb; prints the .deb path
"""
import argparse
import email.utils
import gzip
import hashlib
import json
import os
import posixpath
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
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
HELPERS = ('vw-setup-helper-agents', 'vw-setup-helper-disruptive')
HELPER_MARKER = re.compile(rb'vw-setup-helper-release=([0-9.]+);')
MAX_HELPER = 16 * 1024 * 1024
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
# provider's; passwd is the setup helper's (usermod, userdel, groupdel and
# gpasswd; its getent is in libc-bin, which is Essential); GTK and libstdc++6 (the C++ Flutter runner) the companion's.
# scripts/test-linux-deb.sh runs ldd on every ELF before installing anything else
# and requires each library's package to be in the recursive Depends closure.
DEPENDS = ('libc6 (>= 2.39), libgcc-s1, libstdc++6, libdbus-1-3, libgtk-3-0t64 | libgtk-3-0, '
           'systemd (>= 255), polkitd, pkexec, passwd')
DESCRIPTION = """Vaultwarden Access provider, protected commands and desktop companion
 The protected execution provider (vaultwarden-accessd, its systemd user unit
 and its delivery helper), the vw-access and vaultwarden-cli commands, and the
 Flutter desktop companion, all of one release under
 /usr/lib/vaultwarden-access/<version>.
 .
 Installing creates the static vwagents group and nothing else: no account,
 no enabled or started unit. Each user configures and enables the provider
 unit; see docs/desktop-installation.md."""


VERSION_PATTERN = re.compile(r'\d+\.\d+\.\d+')


def version():
    release = tomllib.loads((REPO / 'Cargo.toml').read_text())['package']['version']
    if not VERSION_PATTERN.fullmatch(release):
        raise ValueError(f'Cargo.toml version {release!r} is not MAJOR.MINOR.PATCH')
    return release


def epoch():
    if os.environ.get('SOURCE_DATE_EPOCH'):
        return int(os.environ['SOURCE_DATE_EPOCH'])
    return int(subprocess.check_output(['git', 'log', '-1', '--format=%ct'], cwd=REPO, text=True).strip())


def inside_top(name):
    """Whether a member name (or a link's resolved target) lies under companion-linux/."""
    if not name or name.startswith('/'):
        return False
    parts = PurePosixPath(name).parts
    return bool(parts) and parts[0] == ARCHIVE_TOP and '..' not in parts


def check_member(member):
    if not inside_top(member.name):
        raise ValueError(f'unexpected archive member: {member.name}')
    if member.issym():
        target = member.linkname
        resolved = posixpath.normpath(posixpath.join(posixpath.dirname(member.name), target))
        if target.startswith('/') or not inside_top(resolved):
            raise ValueError(f'archive link leaves {ARCHIVE_TOP}/: {member.name} -> {target}')
    elif member.islnk():
        if not inside_top(member.linkname):
            raise ValueError(f'archive hard link leaves {ARCHIVE_TOP}/: {member.name} -> {member.linkname}')
    elif not (member.isfile() or member.isdir()):
        raise ValueError(f'unsupported archive member type: {member.name}')


def extract_bundle(archive, destination):
    """Extract companion-linux/ from the release archive into destination (must not exist)."""
    with tarfile.open(archive, 'r:gz') as source, tempfile.TemporaryDirectory(prefix='deb-bundle-') as temporary:
        for member in source.getmembers():
            check_member(member)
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
    app = companion / 'companion_slice'
    if app.is_symlink() or not app.is_file() or not os.access(app, os.X_OK):
        raise ValueError('bundle has no companion_slice executable file')
    check_inventory(companion, manifest)


def sha256(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def check_inventory(companion, manifest):
    """The extracted tree is exactly bundle.json's payloads and links (scripts/desktop-bundle.py)."""
    payloads = manifest.get('payloads')
    links = manifest.get('links', {})
    if not isinstance(payloads, list) or not payloads or not isinstance(links, dict):
        raise ValueError('bundle.json has no payload inventory')
    listed = {}
    for entry in payloads:
        path = entry.get('path') if isinstance(entry, dict) else None
        if not isinstance(path, str) or not inside_top(f'{ARCHIVE_TOP}/{path}') or path in listed:
            raise ValueError(f'bundle.json payload entry is invalid: {entry!r}')
        listed[path] = entry
    files, found_links = set(), {}
    for item in sorted(companion.rglob('*')):
        relative = item.relative_to(companion).as_posix()
        if item.is_symlink():
            found_links[relative] = os.readlink(item)
        elif item.is_file() and relative != 'bundle.json':
            files.add(relative)
    if files != set(listed):
        extra, missing = sorted(files - set(listed)), sorted(set(listed) - files)
        raise ValueError(f'bundle tree differs from bundle.json: unlisted {extra[:5]}, missing {missing[:5]}')
    if found_links != links:
        raise ValueError('bundle links differ from bundle.json')
    for path, entry in listed.items():
        file = companion / path
        if entry.get('sha256') != sha256(file):
            raise ValueError(f'bundle payload damaged: {path}')
        if bool(entry.get('executable')) != bool(file.stat().st_mode & 0o111):
            raise ValueError(f'bundle payload execute bit differs from bundle.json: {path}')


def helper_bytes(path, release):
    """The setup helper, read once, so what is checked is what is packaged.

    Its execute bit does not count: a workflow artifact loses it, and the package sets it.
    """
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(descriptor).st_mode):
        os.close(descriptor)
        raise ValueError(f'setup helper is not a regular file: {path}')
    with os.fdopen(descriptor, 'rb') as stream:
        data = stream.read(MAX_HELPER + 1)
    if len(data) > MAX_HELPER:
        raise ValueError(f'setup helper is over {MAX_HELPER} bytes')
    # ELF64, little endian, version 1; type EXEC or DYN (PIE); machine EM_X86_64.
    if data[:7] != b'\x7fELF\x02\x01\x01' or data[16:18] not in (b'\x02\x00', b'\x03\x00') or data[18:20] != b'\x3e\x00':
        raise ValueError('setup helper is not an x86-64 ELF program')
    releases = set(HELPER_MARKER.findall(data))
    if releases != {release.encode()}:
        raise ValueError(f'setup helper was built for {sorted(releases)}, not this checkout\'s {release}')
    return data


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


def stage(archive, helper, root):
    release, when = version(), epoch()
    helper = helper_bytes(helper, release)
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
    for name in HELPERS:
        write(root, f'{LIB}/{release}/{name}', helper, 0o755)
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


def build(archive, helper, output):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='deb-root-') as temporary:
        root = Path(temporary) / 'root'
        release = stage(archive, helper, root)
        deb = output / f'{PACKAGE}_{release}_{ARCHITECTURE}.deb'
        environment = dict(os.environ, SOURCE_DATE_EPOCH=str(epoch()))
        subprocess.run(['dpkg-deb', '--root-owner-group', '-Zxz', '--build', str(root), str(deb)],
                       check=True, env=environment)
    print(deb)
    return deb


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('action', choices=['stage', 'build'])
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--setup-helper', type=Path, required=True)
    parser.add_argument('--root', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    if args.action == 'stage':
        if args.root is None:
            parser.error('stage needs --root')
        stage(args.archive, args.setup_helper, args.root)
    else:
        if args.output is None:
            parser.error('build needs --output')
        build(args.archive, args.setup_helper, args.output)


if __name__ == '__main__':
    main()
