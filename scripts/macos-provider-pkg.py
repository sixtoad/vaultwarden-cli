#!/usr/bin/env python3
"""Build the native macOS provider package, vaultwarden-access-<V>.pkg (#105, design P1, P2).

Component com.cantolla.vaultwarden-access.pkg places the installer's files under
/usr/local/libexec/vw-provider-installer (root:wheel, nothing group- or other-writable):

  scripts/macos-provider-install.py, scripts/macos-provider-plan.py
  packaging/macos/native/*            the reviewed installer and its templates, read
                                      from one git revision (what `git archive` gave)
  provider/<V>/Contents/Helpers/      vaultwarden-accessd and vw-access of release V
  provider/<V>/Contents/Resources/bundle.json
                                      their hashes, in the bundle.json shape that
                                      macos-provider-plan.py/-install.py --bundle read
  VERSION                             V

Component com.cantolla.vaultwarden-access.setup-helper.pkg (P2, installed first) places
the setup helper under /Library:

  VaultwardenAccess/libexec/<V>/vw-setup-helper   the helper (--helper), Developer ID of the
                                                  team, identifier dev.vaultwarden.setup-helper
  LaunchDaemons/com.cantolla.vaultwarden-access.setup-helper.plist
                                                  its on-demand LaunchDaemon (design §4.2)

The postinstall verifies both trees, points libexec/current at <V>, registers the
helper's Authorization rights and loads its LaunchDaemon. It creates no account and
starts or stops no provider: the operator still plans and installs with the
root-owned copy (docs/desktop-installation.md). The provider binaries are
taken from a built companion app (`--app`) or its release archive
(`--app-archive`) at build time; the installed package never reads the app.

  build    --app APP | --app-archive TAR.GZ  --helper FILE  --output DIR
           [--revision REV] [--team-id TEAM | --allow-development-signature]
           [--sign "Developer ID Installer: NAME (TEAM)" [--keychain FILE]]
           Unsigned without --sign (local checks only; Gatekeeper refuses an
           unsigned package). The payload tree, its Bom and its Payload archive
           are reproducible for the same inputs (file times are the revision's
           commit time, or SOURCE_DATE_EPOCH); the xar container stamps its own
           creation time, so the .pkg file itself is not byte-identical.
  release  EVIDENCE-DIR
           CI: build from EVIDENCE-DIR/companion-macos-arm64-notarized.tar.gz and
           EVIDENCE-DIR/setup-helper/vw-setup-helper (scripts/build-setup-helper.sh),
           sign with MACOS_INSTALLER_SIGNING_IDENTITY (scripts/ci-macos-signing.sh),
           notarize with the notary key, staple, then require `xcrun stapler
           validate` and `spctl -a -vv -t install` (source=Notarized Developer ID).
           Without the installer identity or notary key it skips with a notice,
           unless MACOS_REQUIRE_DEVELOPER_ID=true, which makes it fail.

Writes vaultwarden-access-<V>.pkg and vaultwarden-access-<V>.payload.json (the
reviewable listing: every path, mode and sha256) into the output directory.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import subprocess
import sys
import tarfile
import tempfile

sys.dont_write_bytecode = True

REPO = Path(__file__).resolve().parents[1]
IDENTIFIER = 'com.cantolla.vaultwarden-access.pkg'
INSTALL_LOCATION = '/usr/local/libexec/vw-provider-installer'
COMPONENT_NAME = 'vaultwarden-access-component.pkg'
# Exactly what docs/desktop-installation.md copied with `git archive` before P1.
INSTALLER_SOURCES = ('scripts/macos-provider-install.py', 'scripts/macos-provider-plan.py', 'packaging/macos/native')
REQUIRED_SOURCES = ('scripts/macos-provider-install.py', 'scripts/macos-provider-plan.py',
                    'packaging/macos/native/com.cantolla.vaultwarden-accessd.plist.in',
                    'packaging/macos/native/native-identities.json.in')
# The package's own scripts, Distribution template and Installer resources, read from the same revision.
PKG_SOURCES = 'packaging/macos/pkg'
PKG_SCRIPTS = ('preinstall', 'postinstall')
REQUIRED_PKG_SOURCES = tuple(f'{PKG_SOURCES}/scripts/{name}' for name in PKG_SCRIPTS) + (f'{PKG_SOURCES}/Distribution.xml.in', f'{PKG_SOURCES}/resources/README.html')
BINARIES = ('vaultwarden-accessd', 'vw-access')
# The setup helper's component (design P2, §3.1/§4.2): installed before the installer
# component, whose postinstall finishes both. It shares the preinstall.
HELPER_IDENTIFIER = 'com.cantolla.vaultwarden-access.setup-helper.pkg'
HELPER_COMPONENT = 'vaultwarden-access-setup-helper.pkg'
HELPER_INSTALL_LOCATION = '/Library'
HELPER_NAME = 'vw-setup-helper'
HELPER_CODE_IDENTIFIER = 'dev.vaultwarden.setup-helper'
HELPER_LABEL = 'com.cantolla.vaultwarden-access.setup-helper'
HELPER_PLIST = f'{PKG_SOURCES}/helper/{HELPER_LABEL}.plist'
HELPER_PROGRAM = f'/Library/VaultwardenAccess/libexec/current/{HELPER_NAME}'
HELPER_MACH_SERVICE = '9884BZY594.dev.vaultwarden.companion.setup'
HELPER_SCRIPTS = ('preinstall',)
REQUIRED_PKG_SOURCES += (HELPER_PLIST,)
HELPERS = 'Contents/Helpers'
BUNDLE_MANIFEST = 'Contents/Resources/bundle.json'
APP_NAME = 'companion_slice.app'
NOTARIZED_ARCHIVE = 'companion-macos-arm64-notarized.tar.gz'
RELEASE_TEAM_ID = '9884BZY594'
MAX_PAYLOAD = 256 * 1024 * 1024
VERSION = re.compile(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?')
TEAM = re.compile(r'[A-Z0-9]{10}')
SHA1 = re.compile(r'[0-9A-F]{40}')
PLACEHOLDER = re.compile(r'@[A-Za-z0-9_]+@')
TOOLS = {
    'git': 'git',
    'lipo': '/usr/bin/lipo',
    'codesign': '/usr/bin/codesign',
    'pkgbuild': '/usr/bin/pkgbuild',
    'productbuild': '/usr/bin/productbuild',
    'pkgutil': '/usr/sbin/pkgutil',
    'xcrun': '/usr/bin/xcrun',
    'spctl': '/usr/sbin/spctl',
}
# Tests only: a directory whose executables replace the tools of the same name.
FAKE_TOOLS_ENV = 'VW_PKG_BUILD_FAKE_TOOLS'
INSTALLER_SECRETS = ('MACOS_DEVELOPER_ID_INSTALLER_P12_BASE64', 'MACOS_DEVELOPER_ID_INSTALLER_P12_PASSWORD')
NOTARY_SECRETS = ('APPLE_NOTARY_API_KEY_P8_BASE64', 'APPLE_NOTARY_API_KEY_ID', 'APPLE_NOTARY_API_ISSUER_ID')


class PkgError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise PkgError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def tools_from_env(env=os.environ):
    tools = dict(TOOLS)
    fake = env.get(FAKE_TOOLS_ENV)
    if fake:
        for name in tools:
            candidate = Path(fake) / name
            if os.access(candidate, os.X_OK):
                tools[name] = str(candidate)
    return tools


class Runner:
    """Runs named tools; every call is (tool, args). A seam for the tests."""

    def __init__(self, tools=None, run=subprocess.run):
        self.tools = tools or tools_from_env()
        self.run = run

    def __call__(self, name, *args, check=True, cwd=None, text=True):
        result = self.run([self.tools[name], *[str(a) for a in args]], capture_output=True, text=text, check=False, cwd=cwd)
        if check and result.returncode != 0:
            err = result.stderr if text else result.stderr.decode(errors='replace')
            raise PkgError(f'{name} {" ".join(str(a) for a in args[:2])} failed (exit {result.returncode}): {err.strip()[:400]}')
        return result


# ---- sources ---------------------------------------------------------------------------
def read_tree(repo, commit, paths, runner):
    """{relative path: (mode, bytes)} of the regular files under `paths` at `commit`."""
    listing = runner('git', '-C', repo, 'ls-tree', '-r', '-z', '--full-tree', commit, '--', *paths).stdout
    files = {}
    for record in filter(None, listing.split('\0')):
        meta, _, path = record.partition('\t')
        mode, kind, blob = meta.split(' ')
        require(kind == 'blob' and mode in ('100644', '100755'), f'{path} at {commit[:12]} is a {kind} with mode {mode}; only regular files are packaged')
        data = runner('git', '-C', repo, 'cat-file', 'blob', blob, text=False).stdout
        files[path] = (0o755 if mode == '100755' else 0o644, data)
    return files


def read_sources(repo, revision, runner):
    """Everything the package is made of at one commit, except the provider binaries:
    (commit, installer files, package sources, Cargo.toml version, commit time)."""
    commit = runner('git', '-C', repo, 'rev-parse', '--verify', f'{revision}^{{commit}}').stdout.strip()
    require(re.fullmatch(r'[0-9a-f]{40}', commit) is not None, f'cannot resolve revision {revision!r}')
    files = read_tree(repo, commit, INSTALLER_SOURCES, runner)
    package = read_tree(repo, commit, (PKG_SOURCES,), runner)
    missing = [path for path in REQUIRED_SOURCES + REQUIRED_PKG_SOURCES if path not in files and path not in package]
    require(not missing, f'revision {commit[:12]} lacks ' + ', '.join(missing))
    cargo = runner('git', '-C', repo, 'show', f'{commit}:Cargo.toml').stdout
    epoch = int(runner('git', '-C', repo, 'show', '-s', '--format=%ct', commit).stdout.strip())
    return commit, files, package, cargo_version(cargo), epoch


def cargo_version(text):
    """The [package] version of Cargo.toml (no tomllib on the system Python 3.9)."""
    section = None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith('['):
            section = stripped
            continue
        match = re.fullmatch(r'version\s*=\s*"([^"]+)"', stripped)
        if section == '[package]' and match:
            return match.group(1)
    raise PkgError('Cargo.toml has no [package] version')


# ---- provider binaries -------------------------------------------------------------------
def read_regular(path, limit=MAX_PAYLOAD):
    path = Path(path)
    require(not path.is_symlink() and path.is_file(), f'{path} is missing or not a regular file')
    descriptor = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    with os.fdopen(descriptor, 'rb') as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, f'{path} is too large')
    return data


def load_app(app):
    """The app's manifest and the two provider binaries, checked against it."""
    app = Path(app)
    try:
        manifest = json.loads(read_regular(app / BUNDLE_MANIFEST, 4 * 1024 * 1024))
    except ValueError:
        raise PkgError(f'{app / BUNDLE_MANIFEST} does not parse') from None
    require(isinstance(manifest, dict), 'bundle manifest is not an object')
    require(manifest.get('platform') == 'macos' and manifest.get('architecture') == 'aarch64', 'the app is not the macOS arm64 bundle')
    require((manifest.get('roles') or {}).get('protected_provider') is True, 'the app does not ship the protected provider')
    version = manifest.get('cli_version')
    require(isinstance(version, str) and VERSION.fullmatch(version) is not None, f'bundle cli_version {version!r} is not MAJOR.MINOR.PATCH[-pre]')
    entries = {entry.get('path'): entry for entry in manifest.get('payloads', []) if isinstance(entry, dict)}
    binaries = {}
    for name in BINARIES:
        entry = entries.get(f'{HELPERS}/{name}')
        require(entry is not None and entry.get('executable') is True and isinstance(entry.get('sha256'), str),
                f'the app manifest lacks {HELPERS}/{name}')
        data = read_regular(app / HELPERS / name)
        require(sha256(data) == entry['sha256'], f'{app / HELPERS / name} does not match the app manifest')
        binaries[name] = data
    return manifest, binaries


def extract_app(archive, destination):
    """Only the manifest and the two helpers of the release archive's app, regular files only."""
    wanted = {f'{APP_NAME}/{BUNDLE_MANIFEST}'} | {f'{APP_NAME}/{HELPERS}/{name}' for name in BINARIES}
    found = set()
    with tarfile.open(archive, 'r:gz') as stream:
        for member in stream:
            name = member.name[2:] if member.name.startswith('./') else member.name
            if name not in wanted:
                continue
            require(member.isreg() and name not in found, f'{archive}: {name} is not a single regular file')
            require(member.size <= MAX_PAYLOAD, f'{archive}: {name} is too large')
            source = stream.extractfile(member)
            target = Path(destination) / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read())
            target.chmod(0o755 if member.mode & 0o111 else 0o644)
            found.add(name)
    require(found == wanted, f'{archive} lacks ' + ', '.join(sorted(wanted - found)))
    return Path(destination) / APP_NAME


def developer_id_requirement(team):
    """The installer's --team-id requirement (macos-provider-install.py designated_requirement)."""
    require(TEAM.fullmatch(team) is not None, 'team identifier must be 10 uppercase letters or digits')
    return ('=anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and '
            f'certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "{team}"')


def verify_binaries(paths, team, runner):
    """arm64-only Mach-O, and a Developer ID signature of `team` (None: any valid signature, development)."""
    for path in paths:
        archs = runner('lipo', '-archs', path, check=False)
        require(archs.returncode == 0 and archs.stdout.split() == ['arm64'], f'{path} is not an arm64-only Mach-O')
        arguments = ['--verify', '--strict'] + (['-R', developer_id_requirement(team)] if team else [])
        result = runner('codesign', *arguments, path, check=False)
        require(result.returncode == 0, f'{path} fails codesign --verify --strict' + (f' for Developer ID team {team}' if team else ''))


def helper_requirement(team):
    """The helper's code requirement: the team's Developer ID (None: any signature) and its identifier."""
    identifier = f'identifier "{HELPER_CODE_IDENTIFIER}"'
    return f'{developer_id_requirement(team)} and {identifier}' if team else f'={identifier}'


def load_helper(path, team, runner):
    """The setup helper's bytes: an arm64-only Mach-O signed as dev.vaultwarden.setup-helper."""
    data = read_regular(path)
    archs = runner('lipo', '-archs', path, check=False)
    require(archs.returncode == 0 and archs.stdout.split() == ['arm64'], f'{path} is not an arm64-only Mach-O')
    result = runner('codesign', '--verify', '--strict', '-R', helper_requirement(team), path, check=False)
    require(result.returncode == 0, f'{path} fails codesign --verify --strict for identifier {HELPER_CODE_IDENTIFIER}'
            + (f' and Developer ID team {team}' if team else ''))
    return data


def check_helper_plist(data):
    """The LaunchDaemon names the helper through libexec/current and serves only its Mach service."""
    try:
        plist = plistlib.loads(data)
    except Exception:
        raise PkgError(f'{HELPER_PLIST} does not parse') from None
    require(isinstance(plist, dict) and plist.get('Label') == HELPER_LABEL and plist.get('Program') == HELPER_PROGRAM
            and plist.get('ProgramArguments') == [HELPER_PROGRAM, '--xpc'] and plist.get('MachServices') == {HELPER_MACH_SERVICE: True}
            and not plist.get('RunAtLoad') and not plist.get('KeepAlive') and 'UserName' not in plist,
            f'{HELPER_PLIST} is not the setup helper LaunchDaemon of design §4.2')


def helper_files(version, helper, plist):
    """{relative path under /Library: (mode, bytes)} of the helper component."""
    return {f'VaultwardenAccess/libexec/{version}/{HELPER_NAME}': (0o755, helper),
            f'LaunchDaemons/{HELPER_LABEL}.plist': (0o644, plist)}


def provider_manifest(app_manifest, binaries, commit):
    """The bundle.json subset that macos-provider-plan.py check_bundle reads, for the two helpers only."""
    return {
        'schema': 1,
        'kind': 'provider-pkg',
        'platform': 'macos',
        'architecture': 'aarch64',
        'cli_version': app_manifest['cli_version'],
        'app_version': app_manifest.get('app_version'),
        'source_revision': app_manifest.get('source_revision'),
        'installer_revision': commit,
        'roles': {'protected_provider': True},
        'payloads': [{'path': f'{HELPERS}/{name}', 'sha256': sha256(binaries[name]), 'executable': True} for name in BINARIES],
    }


# ---- payload ---------------------------------------------------------------------------
def payload_files(version, sources, binaries, manifest):
    """{relative path: (mode, bytes)} of the whole payload."""
    files = dict(sources)
    for name in BINARIES:
        files[f'provider/{version}/{HELPERS}/{name}'] = (0o755, binaries[name])
    files[f'provider/{version}/{BUNDLE_MANIFEST}'] = (0o644, (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode())
    files['VERSION'] = (0o644, f'{version}\n'.encode())
    return files


def stage(root, files, epoch):
    """Write the payload tree with fixed modes and times; returns its sorted listing."""
    root = Path(root)
    root.mkdir(mode=0o755)
    directories = {'.'}
    for relative in files:
        parts = PurePosixPath(relative).parts
        require(parts and '..' not in parts and not PurePosixPath(relative).is_absolute(), f'unsafe payload path {relative}')
        for depth in range(1, len(parts)):
            directories.add('/'.join(parts[:depth]))
    for directory in sorted(directories):
        if directory != '.':
            (root / directory).mkdir(mode=0o755)
    listing = []
    for relative in sorted(files):
        mode, data = files[relative]
        path = root / relative
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(data)
        os.chmod(path, mode)
        os.utime(path, (epoch, epoch))
        listing.append({'path': relative, 'type': 'file', 'mode': '%04o' % mode, 'size': len(data), 'sha256': sha256(data)})
    # Deepest first, so setting a directory's time is not undone by its children.
    for directory in sorted(directories, key=lambda d: (-len(PurePosixPath(d).parts), d)):
        os.chmod(root / directory, 0o755)
        os.utime(root / directory, (epoch, epoch))
        listing.append({'path': directory, 'type': 'directory', 'mode': '0755'})
    return sorted(listing, key=lambda entry: entry['path'])


def render(text, version):
    text = text.replace('@VERSION@', version)
    left = sorted(set(PLACEHOLDER.findall(text)))
    require(not left, 'unresolved placeholder(s): ' + ', '.join(left))
    return text


def write_scripts(directory, package, version, epoch, names=PKG_SCRIPTS):
    directory = Path(directory)
    directory.mkdir(mode=0o755)
    for name in names:
        path = directory / name
        path.write_text(render(package[f'{PKG_SOURCES}/scripts/{name}'][1].decode(), version))
        path.chmod(0o755)
        os.utime(path, (epoch, epoch))
    os.utime(directory, (epoch, epoch))


def expected_payload_paths(listing):
    return {'.'} | {f'./{entry["path"]}' for entry in listing if entry['path'] != '.'}


def check_component(component, listing, runner):
    """The component's payload is exactly the staged tree. AppleDouble `._` siblings are only
    reported: pkgbuild stores extended attributes (com.apple.provenance on a sandboxed build
    host) that way, and Installer folds them back into attributes."""
    found = {line.strip() for line in runner('pkgutil', '--payload-files', component).stdout.splitlines() if line.strip()}
    expected = expected_payload_paths(listing)
    def appledouble_of_expected(path):
        pure = PurePosixPath(path)
        return pure.name.startswith('._') and f'./{pure.parent / pure.name[2:]}' in expected
    appledouble = sorted(p for p in found - expected if appledouble_of_expected(p))
    unexpected = sorted(found - expected - set(appledouble))
    missing = sorted(expected - found)
    require(not unexpected and not missing,
            'component payload differs from the staged tree: ' + '; '.join(
                ([f'unexpected {", ".join(unexpected)}'] if unexpected else []) + ([f'missing {", ".join(missing)}'] if missing else [])))
    return appledouble


def build(app, output, revision='HEAD', team=None, development=False, sign=None, keychain=None, epoch=None,
          require_revision_match=False, runner=None, repo=REPO, out=print, helper=None):
    """Build the product archive; returns (pkg path, evidence dict)."""
    runner = runner or Runner()
    require(bool(team) != bool(development), 'choose the provider signature policy: --team-id TEAM or --allow-development-signature')
    require(not (sign and development), 'a signed package must carry Developer ID binaries: pass --team-id, not --allow-development-signature')
    if sign:
        require(SHA1.fullmatch(sign) is not None or (sign.startswith('Developer ID Installer: ') and sign.endswith(f'({team})')),
                f'--sign must be a "Developer ID Installer: ... ({team})" identity or its SHA-1')
    output = Path(output)
    require(output.is_dir(), f'output directory {output} does not exist')
    commit, sources, package, cargo, commit_epoch = read_sources(repo, revision, runner)
    epoch = commit_epoch if epoch is None else int(epoch)
    app_manifest, binaries = load_app(app)
    version = app_manifest['cli_version']
    require(cargo == version, f'the app ships provider {version}, but Cargo.toml at {commit[:12]} says {cargo}')
    if require_revision_match:
        require(app_manifest.get('source_revision') == commit,
                f'the app was built from {app_manifest.get("source_revision")!r}, not the installer revision {commit}')
    verify_binaries([Path(app) / HELPERS / name for name in BINARIES], team, runner)
    require(helper is not None, 'the setup helper is required: --helper FILE (scripts/build-setup-helper.sh)')
    helper_data = load_helper(helper, team, runner)
    helper_plist = package[HELPER_PLIST][1]
    check_helper_plist(helper_plist)
    manifest = provider_manifest(app_manifest, binaries, commit)
    pkg = output / f'vaultwarden-access-{version}.pkg'
    require(not os.path.lexists(pkg), f'{pkg} exists; never overwritten')
    with tempfile.TemporaryDirectory(prefix='provider-pkg-') as temporary:
        work = Path(temporary)
        listing = stage(work / 'root', payload_files(version, sources, binaries, manifest), epoch)
        write_scripts(work / 'scripts', package, version, epoch)
        (work / 'component.plist').write_bytes(plistlib.dumps([]))
        (work / 'packages').mkdir()
        component = work / 'packages' / COMPONENT_NAME
        runner('pkgbuild', '--root', work / 'root', '--component-plist', work / 'component.plist',
               '--identifier', IDENTIFIER, '--version', version, '--install-location', INSTALL_LOCATION,
               '--scripts', work / 'scripts', '--ownership', 'recommended', component)
        appledouble = check_component(component, listing, runner)
        helper_listing = stage(work / 'helper-root', helper_files(version, helper_data, helper_plist), epoch)
        write_scripts(work / 'helper-scripts', package, version, epoch, HELPER_SCRIPTS)
        helper_component = work / 'packages' / HELPER_COMPONENT
        runner('pkgbuild', '--root', work / 'helper-root', '--component-plist', work / 'component.plist',
               '--identifier', HELPER_IDENTIFIER, '--version', version, '--install-location', HELPER_INSTALL_LOCATION,
               '--scripts', work / 'helper-scripts', '--ownership', 'recommended', helper_component)
        appledouble += check_component(helper_component, helper_listing, runner)
        if appledouble:
            out(f'note: the payload stores the build host\'s extended attributes as {len(appledouble)} AppleDouble entries '
                '(com.apple.provenance on a sandboxed host); Installer folds them back into attributes')
        resources = work / 'resources'
        resources.mkdir()
        for path, (_, data) in sorted(package.items()):
            if path.startswith(f'{PKG_SOURCES}/resources/'):
                target = resources / path[len(f'{PKG_SOURCES}/resources/'):]
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
        distribution = work / 'Distribution.xml'
        distribution.write_text(render(package[f'{PKG_SOURCES}/Distribution.xml.in'][1].decode(), version))
        arguments = ['--distribution', distribution, '--package-path', work / 'packages', '--resources', resources]
        if sign:
            arguments += ['--sign', sign, '--timestamp'] + (['--keychain', keychain] if keychain else [])
        runner('productbuild', *arguments, pkg)
    evidence = {
        'identifier': IDENTIFIER, 'version': version, 'install_location': INSTALL_LOCATION,
        'installer_revision': commit, 'app_source_revision': app_manifest.get('source_revision'),
        'source_date_epoch': epoch, 'signed': bool(sign), 'provider_signature': {'team_id': team} if team else {'development': True},
        'pkg_sha256': sha256(pkg.read_bytes()), 'payload': listing, 'appledouble': appledouble,
        'helper': {'identifier': HELPER_IDENTIFIER, 'install_location': HELPER_INSTALL_LOCATION,
                   'code_identifier': HELPER_CODE_IDENTIFIER, 'payload': helper_listing},
    }
    (output / f'vaultwarden-access-{version}.payload.json').write_text(json.dumps(evidence, indent=2) + '\n')
    out(f'{pkg} ({"signed" if sign else "UNSIGNED: local checks only"}) sha256 {evidence["pkg_sha256"]}')
    return pkg, evidence


# ---- signing and notarization (CI) -------------------------------------------------------
def load_release_signing():
    spec = importlib.util.spec_from_file_location('macos_release_signing', Path(__file__).resolve().parent / 'macos-release-signing.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_signature(pkg, team, runner):
    result = runner('pkgutil', '--check-signature', pkg, check=False)
    output = result.stdout + result.stderr
    require(result.returncode == 0 and re.search(r'Developer ID Installer: .*\(' + re.escape(team) + r'\)', output) is not None,
            f'{pkg} is not signed by a Developer ID Installer identity of team {team}: {output.strip()[:300]}')


def notarize(pkg, notary, team, work, runner, out=print):
    """Submit the signed package, wait, staple, then require stapler validate and Gatekeeper's install assessment."""
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    check_signature(pkg, team, runner)
    out(f'notarizing {pkg.name} with the {notary.describe()} (waits for Apple)')
    result = runner('xcrun', 'notarytool', 'submit', pkg, *notary.arguments(), '--wait', '--timeout', '30m',
                    '--output-format', 'json', check=False)
    try:
        submission = json.loads(result.stdout)
    except ValueError:
        raise PkgError(f'notarytool submit failed: {result.stderr.strip()[:500]}') from None
    identifier, status = submission.get('id'), submission.get('status')
    (work / 'pkg-notarization-submission.json').write_text(json.dumps(submission, indent=2) + '\n')
    if status != 'Accepted':
        if identifier:
            log = runner('xcrun', 'notarytool', 'log', identifier, *notary.arguments(), check=False)
            (work / 'pkg-notarization-log.json').write_text(log.stdout)
            print(log.stdout, file=sys.stderr)
        raise PkgError(f'notarization {identifier or "(no id)"} of {pkg.name} ended with status {status!r}')
    runner('xcrun', 'stapler', 'staple', pkg)
    runner('xcrun', 'stapler', 'validate', pkg)
    assessment = runner('spctl', '-a', '-vv', '-t', 'install', pkg, check=False)
    output = assessment.stdout + assessment.stderr
    require(assessment.returncode == 0 and 'source=Notarized Developer ID' in output
            and re.search(r'origin=Developer ID Installer: .*\(' + re.escape(team) + r'\)', output) is not None,
            f'Gatekeeper rejects the stapled package: {output.strip()[:300]}')
    check_signature(pkg, team, runner)
    out(f'notarized and stapled: {identifier}')
    return identifier


def release(evidence, env=os.environ, runner=None, out=print, signing_module=None):
    """CI entry: returns the pkg path, or None when skipped (no installer identity, not required)."""
    runner = runner or Runner()
    signing_module = signing_module or load_release_signing()
    evidence = Path(evidence).resolve()
    required = env.get('MACOS_REQUIRE_DEVELOPER_ID', '').strip().lower() == 'true'
    identity = env.get('MACOS_INSTALLER_SIGNING_IDENTITY', '').strip()
    try:
        notary = signing_module.notary_from_env(env)
    except signing_module.SigningError as error:
        raise PkgError(str(error)) from None
    team = env.get('MACOS_TEAM_ID', '').strip() or RELEASE_TEAM_ID
    missing = ([] if identity else list(INSTALLER_SECRETS)) + ([] if notary else list(NOTARY_SECRETS))
    if missing:
        message = ('the provider .pkg needs a Developer ID Installer identity and the notary key; missing secret(s): '
                   + ', '.join(missing) + ' (docs/desktop-installation.md#release-workflow-secrets-owner-one-time)')
        require(not required, 'MACOS_REQUIRE_DEVELOPER_ID is true: ' + message)
        out(f'::notice::provider .pkg skipped: {message}')
        return None
    archive = evidence / NOTARIZED_ARCHIVE
    require(archive.is_file(), f'{archive} is missing: the provider .pkg is built only from the notarized companion archive')
    helper = evidence / 'setup-helper' / HELPER_NAME
    require(helper.is_file(), f'{helper} is missing: build it first with scripts/build-setup-helper.sh')
    with tempfile.TemporaryDirectory(prefix='provider-pkg-app-') as temporary:
        app = extract_app(archive, temporary)
        pkg, _ = build(app, evidence, team=team, sign=identity, keychain=env.get('MACOS_SIGNING_KEYCHAIN', '').strip() or None,
                       epoch=env.get('SOURCE_DATE_EPOCH') or None, require_revision_match=True, runner=runner, out=out,
                       helper=helper)
    try:
        notarize(pkg, notary, team, evidence / 'notarization', runner, out)
    except PkgError:
        pkg.unlink(missing_ok=True)
        raise
    return pkg


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest='command', required=True)
    build_parser = sub.add_parser('build', help='build the package (unsigned unless --sign)')
    source = build_parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--app', type=Path, help='built companion_slice.app (macOS arm64 bundle)')
    source.add_argument('--app-archive', type=Path, help=f'release archive holding {APP_NAME}, e.g. {NOTARIZED_ARCHIVE}')
    build_parser.add_argument('--helper', required=True, type=Path, help='vw-setup-helper built by scripts/build-setup-helper.sh')
    build_parser.add_argument('--output', required=True, type=Path)
    build_parser.add_argument('--revision', default='HEAD', help='git revision of the installer sources (default HEAD)')
    build_parser.add_argument('--repo', type=Path, default=REPO, help='git checkout to read --revision from (default: this one)')
    policy = build_parser.add_mutually_exclusive_group(required=True)
    policy.add_argument('--team-id', help='require Developer ID binaries of this team')
    policy.add_argument('--allow-development-signature', action='store_true', help='accept ad hoc provider binaries (unsigned local package only)')
    build_parser.add_argument('--sign', help='"Developer ID Installer: NAME (TEAM)" identity or its SHA-1')
    build_parser.add_argument('--keychain', help='keychain holding the --sign identity')
    release_parser = sub.add_parser('release', help='CI: build, sign, notarize and assess from the desktop evidence directory')
    release_parser.add_argument('evidence', type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == 'build':
            epoch = os.environ.get('SOURCE_DATE_EPOCH') or None
            if args.app_archive:
                with tempfile.TemporaryDirectory(prefix='provider-pkg-app-') as temporary:
                    app = extract_app(args.app_archive, temporary)
                    build(app, args.output, args.revision, args.team_id, args.allow_development_signature, args.sign, args.keychain, epoch,
                          repo=args.repo, helper=args.helper)
            else:
                build(args.app, args.output, args.revision, args.team_id, args.allow_development_signature, args.sign, args.keychain, epoch,
                      repo=args.repo, helper=args.helper)
        else:
            release(args.evidence)
    except PkgError as error:
        print(f'macos-provider-pkg: {error}', file=sys.stderr)
        if os.environ.get('GITHUB_ACTIONS') == 'true':
            print(f'::error::{error}')
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
