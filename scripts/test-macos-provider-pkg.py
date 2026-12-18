#!/usr/bin/env python3
"""Provider .pkg tests (#105, design P1; the setup helper component, P2).

The build runs against a private git repository and a synthetic companion app
with fake `lipo`/`codesign` (VW_PKG_BUILD_FAKE_TOOLS); the real `pkgbuild`,
`productbuild` and `pkgutil` build an UNSIGNED package where they exist (macOS).
The package scripts run with a temporary directory as the target volume and fake
`uname`/`stat`/`ls`/`chmod`/`launchctl` (VW_PKG_FAKE_TOOLS) and a fake setup
helper. Signing, notarization and Gatekeeper are fakes. No test uses sudo, installs a package, signs, or contacts
Apple.
"""
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
REPO = HERE.parent


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


pkg = load('provider_pkg', 'macos-provider-pkg.py')
signing = load('release_signing', 'macos-release-signing.py')
VERSION = '0.6.1'
TEAM = '9884BZY594'
LOCATION = 'usr/local/libexec/vw-provider-installer'
SOURCE_FILES = ['scripts/macos-provider-install.py', 'scripts/macos-provider-plan.py',
                'packaging/macos/native/com.cantolla.vaultwarden-accessd.plist.in', 'packaging/macos/native/native-identities.json.in',
                'packaging/macos/pkg/scripts/preinstall', 'packaging/macos/pkg/scripts/postinstall',
                'packaging/macos/pkg/Distribution.xml.in', 'packaging/macos/pkg/resources/README.html',
                'packaging/macos/pkg/helper/com.cantolla.vaultwarden-access.setup-helper.plist']
HELPER_PLIST = REPO / SOURCE_FILES[-1]
LIBEXEC = 'Library/VaultwardenAccess/libexec'
LABEL = 'com.cantolla.vaultwarden-access.setup-helper'

HAVE_PKGBUILD = sys.platform == 'darwin' and all(os.access(p, os.X_OK) for p in ('/usr/bin/pkgbuild', '/usr/bin/productbuild', '/usr/sbin/pkgutil'))
GIT = shutil.which('git')
POSIX = os.name != 'nt'


def git(repo, *args, env=None):
    base = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': str(repo), 'GIT_CONFIG_NOSYSTEM': '1',
            'GIT_AUTHOR_NAME': 't', 'GIT_AUTHOR_EMAIL': 't@example.invalid', 'GIT_COMMITTER_NAME': 't',
            'GIT_COMMITTER_EMAIL': 't@example.invalid', 'GIT_AUTHOR_DATE': '2026-12-01T00:00:00Z',
            'GIT_COMMITTER_DATE': '2026-12-01T00:00:00Z'}
    return subprocess.run([GIT, '-C', str(repo), '-c', 'commit.gpgsign=false', *args], env=dict(base, **(env or {})),
                          capture_output=True, text=True, check=True).stdout.strip()


def make_repo(root, version=VERSION, extra=None):
    """A private repository holding this checkout's packaged sources and a Cargo.toml of `version`."""
    repo = Path(root) / 'repo'
    for relative in SOURCE_FILES:
        target = repo / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO / relative, target)
    (repo / 'Cargo.toml').write_text(f'[workspace]\nmembers = []\n\n[package]\nname = "vaultwarden-cli"\nversion = "{version}"\n\n[dependencies]\nversion = "9"\n')
    for relative, data in (extra or {}).items():
        (repo / relative).parent.mkdir(parents=True, exist_ok=True)
        (repo / relative).write_bytes(data)
    git(repo, 'init', '-q')
    git(repo, 'add', '-A')
    git(repo, 'commit', '-qm', 'fixture')
    return repo, git(repo, 'rev-parse', 'HEAD')


def make_app(root, version=VERSION, revision='0' * 40, binaries=None, manifest_changes=None):
    app = Path(root) / 'app' / 'companion_slice.app'
    binaries = binaries or {'vaultwarden-accessd': b'\xcf\xfa\xed\xfe daemon', 'vw-access': b'\xcf\xfa\xed\xfe cli',
                            'vaultwarden-cli': b'\xcf\xfa\xed\xfe vault', 'companion-command': b'\xcf\xfa\xed\xfe launcher'}
    (app / 'Contents/Helpers').mkdir(parents=True)
    (app / 'Contents/Resources').mkdir(parents=True)
    payloads = []
    for name, data in binaries.items():
        path = app / 'Contents/Helpers' / name
        path.write_bytes(data)
        path.chmod(0o755)
        payloads.append({'path': f'Contents/Helpers/{name}', 'sha256': hashlib.sha256(data).hexdigest(), 'executable': True})
    manifest = {'schema': 1, 'command_abi': 1, 'platform': 'macos', 'architecture': 'aarch64', 'app_version': '0.2.0+3',
                'core_version': '0.2.0', 'cli_version': version, 'source_revision': revision,
                'roles': {'protected_requesting': True, 'desktop_approval': True, 'protected_provider': True, 'vault_cli': True},
                'payloads': payloads, 'links': {}}
    manifest.update(manifest_changes or {})
    (app / 'Contents/Resources/bundle.json').write_text(json.dumps(manifest, indent=2))
    return app


def make_helper(root, data=b'\xcf\xfa\xed\xfe setup helper'):
    path = Path(root) / 'helper' / 'vw-setup-helper'
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(0o755)
    return path


def write_tool(directory, name, body):
    path = Path(directory) / name
    path.write_text('#!/bin/sh\n' + body)
    path.chmod(0o755)
    return path


def fake_build_tools(directory, archs='arm64', codesign_exit=0):
    directory = Path(directory)
    directory.mkdir(exist_ok=True)
    write_tool(directory, 'lipo', f'echo "$*" >> "{directory}/calls.log"\necho {archs}\n')
    write_tool(directory, 'codesign', f'echo "codesign $*" >> "{directory}/calls.log"\nexit {codesign_exit}\n')
    return directory


@contextlib.contextmanager
def env(**values):
    with mock.patch.dict(os.environ, values):
        yield


def quiet():
    return lambda *args, **kwargs: None


@unittest.skipUnless(POSIX and GIT, 'POSIX file modes and git')
class BuildRefusals(unittest.TestCase):
    """Everything refused before pkgbuild runs; needs git but no Apple tool."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.repo, self.commit = make_repo(self.root)
        self.out = self.root / 'out'
        self.out.mkdir()

    def tearDown(self):
        self.temporary.cleanup()

    def build(self, app, tools=None, **kwargs):
        tools = fake_build_tools(self.root / 'fake', **(tools or {}))
        options = dict(development=True, helper=make_helper(self.root))
        options.update(kwargs)
        with env(**{pkg.FAKE_TOOLS_ENV: str(tools)}):
            return pkg.build(app, self.out, repo=self.repo, runner=pkg.Runner(), out=quiet(), **options)

    def test_signature_policy_is_explicit_and_a_signed_package_needs_developer_id_binaries(self):
        app = make_app(self.root)
        with self.assertRaisesRegex(pkg.PkgError, 'choose the provider signature policy'):
            self.build(app, development=False)
        with self.assertRaisesRegex(pkg.PkgError, 'choose the provider signature policy'):
            self.build(app, team=TEAM)
        with self.assertRaisesRegex(pkg.PkgError, 'must carry Developer ID binaries'):
            self.build(app, sign=f'Developer ID Installer: X ({TEAM})')
        with self.assertRaisesRegex(pkg.PkgError, 'Developer ID Installer'):
            self.build(app, development=False, team=TEAM, sign=f'Developer ID Application: X ({TEAM})')
        with self.assertRaisesRegex(pkg.PkgError, 'Developer ID Installer'):
            self.build(app, development=False, team=TEAM, sign='Developer ID Installer: X (OTHERTEAM1)')
        self.assertEqual(list(self.out.iterdir()), [])

    def test_app_must_ship_the_cargo_version_and_undamaged_arm64_helpers(self):
        with self.assertRaisesRegex(pkg.PkgError, r'ships provider 0\.7\.0, but Cargo\.toml .* says 0\.6\.1'):
            self.build(make_app(self.root / 'a', version='0.7.0'))
        app = make_app(self.root / 'b')
        (app / 'Contents/Helpers/vw-access').write_bytes(b'tampered')
        with self.assertRaisesRegex(pkg.PkgError, 'does not match the app manifest'):
            self.build(app)
        with self.assertRaisesRegex(pkg.PkgError, 'not the macOS arm64 bundle'):
            self.build(make_app(self.root / 'c', manifest_changes={'architecture': 'x86_64'}))
        with self.assertRaisesRegex(pkg.PkgError, 'does not ship the protected provider'):
            self.build(make_app(self.root / 'd', manifest_changes={'roles': {'protected_provider': False}}))
        with self.assertRaisesRegex(pkg.PkgError, 'not MAJOR.MINOR.PATCH'):
            self.build(make_app(self.root / 'e', manifest_changes={'cli_version': '1.0'}))
        app = make_app(self.root / 'f')
        helper = app / 'Contents/Helpers/vaultwarden-accessd'
        helper.unlink()
        helper.symlink_to('/bin/sh')
        with self.assertRaisesRegex(pkg.PkgError, 'not a regular file'):
            self.build(app)
        with self.assertRaisesRegex(pkg.PkgError, 'not an arm64-only Mach-O'):
            self.build(make_app(self.root / 'g'), tools={'archs': 'x86_64 arm64'})
        self.assertEqual(list(self.out.iterdir()), [])

    def test_developer_id_team_is_required_of_the_provider_binaries(self):
        tools = fake_build_tools(self.root / 'fake', codesign_exit=1)
        with env(**{pkg.FAKE_TOOLS_ENV: str(tools)}):
            with self.assertRaisesRegex(pkg.PkgError, f'for Developer ID team {TEAM}'):
                pkg.build(make_app(self.root), self.out, team=TEAM, repo=self.repo, runner=pkg.Runner(), out=quiet(),
                          helper=make_helper(self.root))
        calls = (tools / 'calls.log').read_text()
        self.assertIn('certificate leaf[subject.OU] = "9884BZY594"', calls)
        self.assertIn('certificate leaf[field.1.2.840.113635.100.6.1.13] exists', calls)

    def test_the_setup_helper_is_required_and_signed_as_itself(self):
        with self.assertRaisesRegex(pkg.PkgError, 'the setup helper is required'):
            self.build(make_app(self.root / 'a'), helper=None)
        helper = make_helper(self.root / 'b')
        helper.unlink()
        helper.symlink_to('/bin/sh')
        with self.assertRaisesRegex(pkg.PkgError, 'not a regular file'):
            self.build(make_app(self.root / 'c'), helper=helper)
        self.assertEqual(pkg.helper_requirement(None), '=identifier "dev.vaultwarden.setup-helper"')
        self.assertEqual(pkg.helper_requirement(TEAM), pkg.developer_id_requirement(TEAM) + ' and identifier "dev.vaultwarden.setup-helper"')
        tools = fake_build_tools(self.root / 'fake')
        write_tool(tools, 'codesign', f'echo "codesign $*" >> "{tools}/calls.log"\n'
                   'case "$*" in *setup-helper*) exit 1;; esac\nexit 0\n')
        with env(**{pkg.FAKE_TOOLS_ENV: str(tools)}):
            with self.assertRaisesRegex(pkg.PkgError, 'for identifier dev.vaultwarden.setup-helper and Developer ID team 9884BZY594'):
                pkg.build(make_app(self.root / 'd'), self.out, team=TEAM, repo=self.repo, runner=pkg.Runner(), out=quiet(),
                          helper=make_helper(self.root / 'e'))
        self.assertEqual(list(self.out.iterdir()), [])

    def test_the_helper_plist_must_be_the_design_launch_daemon(self):
        good = HELPER_PLIST.read_bytes()
        pkg.check_helper_plist(good)
        for change in [{'RunAtLoad': True}, {'KeepAlive': True}, {'UserName': 'nobody'}, {'Program': '/tmp/x'},
                       {'ProgramArguments': ['/Library/VaultwardenAccess/libexec/current/vw-setup-helper']},
                       {'MachServices': {'other': True}}, {'Label': 'other'}]:
            plist = plistlib.loads(good)
            plist.update(change)
            with self.assertRaisesRegex(pkg.PkgError, 'not the setup helper LaunchDaemon'):
                pkg.check_helper_plist(plistlib.dumps(plist))
        with self.assertRaisesRegex(pkg.PkgError, 'does not parse'):
            pkg.check_helper_plist(b'<plist')
        repo, _ = make_repo(self.root / 'bad', extra={SOURCE_FILES[-1]: good.replace(b'--xpc', b'--cli')})
        tools = fake_build_tools(self.root / 'fake')
        with env(**{pkg.FAKE_TOOLS_ENV: str(tools)}), self.assertRaisesRegex(pkg.PkgError, 'not the setup helper LaunchDaemon'):
            pkg.build(make_app(self.root / 'f'), self.out, repo=repo, development=True, runner=pkg.Runner(), out=quiet(),
                      helper=make_helper(self.root))

    def test_release_build_requires_the_app_of_the_installer_revision(self):
        with self.assertRaisesRegex(pkg.PkgError, 'not the installer revision'):
            self.build(make_app(self.root, revision='1' * 40), development=False, team=TEAM, require_revision_match=True)

    def test_sources_are_regular_files_of_one_revision(self):
        repo, _ = make_repo(self.root / 'linked')
        (repo / 'packaging/macos/native/extra.in').symlink_to('/etc/passwd')
        git(repo, 'add', '-A')
        git(repo, 'commit', '-qm', 'symlink')
        with self.assertRaisesRegex(pkg.PkgError, 'only regular files are packaged'):
            pkg.read_sources(repo, 'HEAD', pkg.Runner())
        repo, _ = make_repo(self.root / 'partial')
        git(repo, 'rm', '-q', 'packaging/macos/pkg/scripts/postinstall')
        git(repo, 'commit', '-qm', 'drop')
        with self.assertRaisesRegex(pkg.PkgError, 'lacks packaging/macos/pkg/scripts/postinstall'):
            pkg.read_sources(repo, 'HEAD', pkg.Runner())
        with self.assertRaises(pkg.PkgError):
            pkg.read_sources(repo, 'no-such-revision', pkg.Runner())

    def test_cargo_version_is_the_package_section_only(self):
        self.assertEqual(pkg.cargo_version('[workspace]\nversion = "1.0.0"\n[package]\nname = "x"\nversion = "0.6.1"\n[dependencies]\nversion = "2"\n'), '0.6.1')
        with self.assertRaises(pkg.PkgError):
            pkg.cargo_version('[dependencies]\nversion = "2"\n')

    def test_existing_package_is_never_overwritten(self):
        (self.out / f'vaultwarden-access-{VERSION}.pkg').write_bytes(b'old')
        with self.assertRaisesRegex(pkg.PkgError, 'never overwritten'):
            self.build(make_app(self.root))
        self.assertEqual((self.out / f'vaultwarden-access-{VERSION}.pkg').read_bytes(), b'old')


@unittest.skipUnless(POSIX, 'POSIX file modes and paths')
class ArchiveAndPayload(unittest.TestCase):
    def test_release_archive_yields_only_regular_manifest_and_helpers(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            app = make_app(root)
            archive = root / 'companion.tar.gz'
            with tarfile.open(archive, 'w:gz') as stream:
                stream.add(app, arcname='companion_slice.app')
            extracted = pkg.extract_app(archive, root / 'x')
            self.assertEqual(sorted(str(p.relative_to(extracted)) for p in extracted.rglob('*') if p.is_file()),
                             ['Contents/Helpers/vaultwarden-accessd', 'Contents/Helpers/vw-access', 'Contents/Resources/bundle.json'])
            manifest, binaries = pkg.load_app(extracted)
            self.assertEqual(binaries['vw-access'], (app / 'Contents/Helpers/vw-access').read_bytes())
            # A link where a helper should be is refused, never followed.
            bad = root / 'bad.tar.gz'
            with tarfile.open(bad, 'w:gz') as stream:
                for item in ['Contents/Resources/bundle.json', 'Contents/Helpers/vw-access']:
                    stream.add(app / item, arcname=f'companion_slice.app/{item}')
                link = tarfile.TarInfo('companion_slice.app/Contents/Helpers/vaultwarden-accessd')
                link.type, link.linkname = tarfile.SYMTYPE, '/bin/sh'
                stream.addfile(link)
            with self.assertRaisesRegex(pkg.PkgError, 'not a single regular file'):
                pkg.extract_app(bad, root / 'y')
            empty = root / 'empty.tar.gz'
            with tarfile.open(empty, 'w:gz'):
                pass
            with self.assertRaisesRegex(pkg.PkgError, 'lacks companion_slice.app/Contents/Helpers/vaultwarden-accessd'):
                pkg.extract_app(empty, root / 'z')

    def test_provider_manifest_is_what_the_installer_bundle_check_reads(self):
        plan = load('plan_module', 'macos-provider-plan.py')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            app_manifest, binaries = pkg.load_app(make_app(root))
            files = pkg.payload_files(VERSION, {}, binaries, pkg.provider_manifest(app_manifest, binaries, 'c' * 40))
            listing = pkg.stage(root / 'stage', files, 1764547200)
            bundle = root / 'stage' / 'provider' / VERSION
            hashes = plan.check_bundle(bundle, VERSION)
            self.assertEqual(hashes, {name: hashlib.sha256(binaries[name]).hexdigest() for name in pkg.BINARIES})
            self.assertEqual(sorted(p.name for p in (bundle / 'Contents/Helpers').iterdir()), ['vaultwarden-accessd', 'vw-access'])
            with self.assertRaises(plan.PlanError):
                plan.check_bundle(bundle, '0.6.2')
            for entry in listing:
                path = root / 'stage' / entry['path']
                self.assertEqual(int(entry['mode'], 8), path.stat().st_mode & 0o7777, entry)
                self.assertEqual(int(path.stat().st_mtime), 1764547200, entry)
                self.assertFalse(path.stat().st_mode & 0o022, entry)
            self.assertEqual((root / 'stage/VERSION').read_text(), f'{VERSION}\n')

    def test_unsafe_payload_paths_are_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            for name in ['../escape', '/abs']:
                with self.assertRaisesRegex(pkg.PkgError, 'unsafe payload path'):
                    pkg.stage(Path(temporary) / name.strip('/.'), {name: (0o644, b'')}, 0)

    def test_component_payload_must_be_the_staged_tree_appledouble_noted(self):
        listing = [{'path': '.'}, {'path': 'VERSION'}, {'path': 'scripts'}, {'path': 'scripts/a.py'}]
        def runner(output):
            return lambda name, *args, **kwargs: subprocess.CompletedProcess(args, 0, output, '')
        exact = '.\n./VERSION\n./scripts\n./scripts/a.py\n'
        self.assertEqual(pkg.check_component('c.pkg', listing, runner(exact)), [])
        self.assertEqual(pkg.check_component('c.pkg', listing, runner(exact + './._scripts\n./scripts/._a.py\n')),
                         ['./._scripts', './scripts/._a.py'])
        with self.assertRaisesRegex(pkg.PkgError, r'unexpected \./scripts/b\.py'):
            pkg.check_component('c.pkg', listing, runner(exact + './scripts/b.py\n'))
        with self.assertRaisesRegex(pkg.PkgError, r'unexpected \./scripts/\._b\.py'):
            pkg.check_component('c.pkg', listing, runner(exact + './scripts/._b.py\n'))
        with self.assertRaisesRegex(pkg.PkgError, r'missing \./VERSION'):
            pkg.check_component('c.pkg', listing, runner('.\n./scripts\n./scripts/a.py\n'))

    def test_render_leaves_no_placeholder(self):
        self.assertEqual(pkg.render('v=@VERSION@', '1.2.3'), 'v=1.2.3')
        with self.assertRaisesRegex(pkg.PkgError, '@TEAM@'):
            pkg.render('@VERSION@ @TEAM@', '1.2.3')


@unittest.skipUnless(HAVE_PKGBUILD and GIT, 'needs macOS pkgbuild, productbuild and pkgutil')
class RealUnsignedBuild(unittest.TestCase):
    """Real pkgbuild/productbuild/pkgutil; an unsigned package that is never installed."""

    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temporary.name).resolve()
        cls.repo, cls.commit = make_repo(cls.root)
        cls.app = make_app(cls.root, revision=cls.commit)
        cls.tools = fake_build_tools(cls.root / 'fake')
        cls.outputs = []
        for index in range(2):
            output = cls.root / f'out{index}'
            output.mkdir()
            with env(**{pkg.FAKE_TOOLS_ENV: str(cls.tools)}):
                pkg.build(cls.app, output, repo=cls.repo, development=True, runner=pkg.Runner(), out=quiet(),
                          helper=make_helper(cls.root))
            cls.outputs.append(output)
        cls.expanded = []
        for output in cls.outputs:
            target = output / 'expanded'
            subprocess.run(['/usr/sbin/pkgutil', '--expand', str(output / f'vaultwarden-access-{VERSION}.pkg'), str(target)],
                           check=True, capture_output=True)
            cls.expanded.append(target)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def component(self, index=0):
        return self.expanded[index] / pkg.COMPONENT_NAME

    def test_product_is_one_arm64_component_at_the_installer_location(self):
        info = (self.component() / 'PackageInfo').read_text()
        self.assertIn(f'identifier="{pkg.IDENTIFIER}"', info)
        self.assertIn(f'version="{VERSION}"', info)
        self.assertIn(f'install-location="/{LOCATION}"', info)
        self.assertIn('relocatable="false"', info)
        self.assertIn('auth="root"', info)
        distribution = (self.expanded[0] / 'Distribution').read_text()
        self.assertIn('hostArchitectures="arm64"', distribution)
        self.assertIn('enable_currentUserHome="false"', distribution)
        self.assertIn('enable_anywhere="false"', distribution)
        self.assertIn(f'version="{VERSION}"', distribution)
        self.assertNotIn('@VERSION@', distribution)
        self.assertTrue((self.expanded[0] / 'Resources/README.html').is_file())
        for name in pkg.PKG_SCRIPTS:
            script = (self.component() / 'Scripts' / name).read_text()
            self.assertIn(f"'{VERSION}'", script)
            self.assertNotIn('@VERSION@', script)

    def test_payload_is_root_wheel_without_group_or_other_write(self):
        bom = subprocess.run(['/usr/bin/lsbom', '-p', 'MUGf', str(self.component() / 'Bom')], capture_output=True, text=True, check=True).stdout
        entries = {}
        for line in bom.splitlines():
            mode, user, group, path = line.split(None, 3)
            if Path(path).name.startswith('._'):
                continue
            entries[path] = (mode, user, group)
            self.assertEqual((user, group), ('root', 'wheel'), line)
            self.assertNotIn('w', mode[5] + mode[8], line)
            self.assertIn(mode[0], 'd-', line)
        self.assertEqual(sorted(entries), sorted({'.', './VERSION', './scripts', './scripts/macos-provider-install.py', './scripts/macos-provider-plan.py',
                                                  './packaging', './packaging/macos', './packaging/macos/native',
                                                  './packaging/macos/native/com.cantolla.vaultwarden-accessd.plist.in',
                                                  './packaging/macos/native/native-identities.json.in',
                                                  './provider', f'./provider/{VERSION}', f'./provider/{VERSION}/Contents',
                                                  f'./provider/{VERSION}/Contents/Helpers', f'./provider/{VERSION}/Contents/Resources',
                                                  f'./provider/{VERSION}/Contents/Helpers/vaultwarden-accessd',
                                                  f'./provider/{VERSION}/Contents/Helpers/vw-access',
                                                  f'./provider/{VERSION}/Contents/Resources/bundle.json'}))
        self.assertEqual(entries[f'./provider/{VERSION}/Contents/Helpers/vw-access'][0], '-rwxr-xr-x')
        self.assertNotIn('./Library', bom)

    def test_helper_component_installs_first_into_library_with_only_the_preinstall(self):
        helper = self.expanded[0] / pkg.HELPER_COMPONENT
        info = (helper / 'PackageInfo').read_text()
        self.assertIn(f'identifier="{pkg.HELPER_IDENTIFIER}"', info)
        self.assertIn('install-location="/Library"', info)
        self.assertEqual(sorted(p.name for p in (helper / 'Scripts').iterdir()), ['preinstall'])
        self.assertEqual((helper / 'Scripts/preinstall').read_text(), (self.component() / 'Scripts/preinstall').read_text())
        distribution = (self.expanded[0] / 'Distribution').read_text()
        self.assertLess(distribution.index(f'<line choice="{pkg.HELPER_IDENTIFIER}"/>'), distribution.index(f'<line choice="{pkg.IDENTIFIER}"/>'))
        bom = subprocess.run(['/usr/bin/lsbom', '-p', 'MUGf', str(helper / 'Bom')], capture_output=True, text=True, check=True).stdout
        entries = {}
        for line in bom.splitlines():
            mode, user, group, path = line.split(None, 3)
            if not Path(path).name.startswith('._'):
                entries[path] = mode
                self.assertEqual((user, group), ('root', 'wheel'), line)
        self.assertEqual(entries, {'.': 'drwxr-xr-x', './LaunchDaemons': 'drwxr-xr-x', './VaultwardenAccess': 'drwxr-xr-x',
                                   './VaultwardenAccess/libexec': 'drwxr-xr-x', f'./VaultwardenAccess/libexec/{VERSION}': 'drwxr-xr-x',
                                   f'./VaultwardenAccess/libexec/{VERSION}/vw-setup-helper': '-rwxr-xr-x',
                                   f'./LaunchDaemons/{LABEL}.plist': '-rw-r--r--'})
        with tempfile.TemporaryDirectory() as temporary:
            subprocess.run(['/usr/bin/ditto', '-x', str(helper / 'Payload'), temporary], check=True)
            self.assertEqual((Path(temporary) / f'LaunchDaemons/{LABEL}.plist').read_bytes(), HELPER_PLIST.read_bytes())
            self.assertEqual((Path(temporary) / f'VaultwardenAccess/libexec/{VERSION}/vw-setup-helper').read_bytes(),
                             make_helper(self.root).read_bytes())
        evidence = json.loads((self.outputs[0] / f'vaultwarden-access-{VERSION}.payload.json').read_text())
        self.assertEqual(evidence['helper']['install_location'], '/Library')
        self.assertEqual(sorted(e['path'] for e in evidence['helper']['payload'] if e['type'] == 'file'),
                         [f'LaunchDaemons/{LABEL}.plist', f'VaultwardenAccess/libexec/{VERSION}/vw-setup-helper'])

    def test_payload_and_bom_are_reproducible(self):
        for component in [pkg.COMPONENT_NAME, pkg.HELPER_COMPONENT]:
            for name in ['Payload', 'Bom']:
                first, second = (hashlib.sha256((self.expanded[i] / component / name).read_bytes()).hexdigest() for i in range(2))
                self.assertEqual(first, second, f'{component} {name}')
        evidence = [json.loads((o / f'vaultwarden-access-{VERSION}.payload.json').read_text()) for o in self.outputs]
        self.assertEqual(evidence[0]['payload'], evidence[1]['payload'])
        self.assertEqual(evidence[0]['installer_revision'], self.commit)
        self.assertFalse(evidence[0]['signed'])

    def test_installed_copy_runs_the_documented_plan_and_bundle_checks(self):
        """The payload as Installer lays it out (ditto folds AppleDouble back), then the
        documented manual flow: plan with --bundle provider/<V>, and the installer's own
        plan and bundle verification, all from that copy."""
        with tempfile.TemporaryDirectory() as temporary:
            copy = Path(temporary) / LOCATION
            copy.mkdir(parents=True)
            subprocess.run(['/usr/bin/ditto', '-x', str(self.component() / 'Payload'), str(copy)], check=True)
            self.assertEqual([p for p in copy.rglob('._*')], [])
            for relative in SOURCE_FILES[:4]:
                self.assertEqual((copy / relative).read_bytes(), (REPO / relative).read_bytes(), relative)
            bundle = copy / 'provider' / VERSION
            plan_dir = Path(temporary) / 'plan'
            result = subprocess.run([sys.executable, '-I', str(copy / 'scripts/macos-provider-plan.py'), '--output', str(plan_dir),
                                     '--version', VERSION, '--provider-account', '_vwaccess', '--provider-group', '_vwaccess',
                                     '--provider-uid', '491', '--provider-uuid', '0123456789abcdef0123456789abcdef',
                                     '--operator-uid', '501', '--operator-uuid', 'fedcba9876543210fedcba9876543210',
                                     '--human-gid', '600', '--agent-gid', '601', '--bundle', str(bundle)],
                                    capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            installer = load_from(copy / 'scripts/macos-provider-install.py', 'installed_installer')
            self.assertEqual(Path(installer.plan.TEMPLATES).resolve(), (copy / 'packaging/macos/native').resolve())
            reviewed = installer.load_plan(installer.Installer('/', dry_run=True, out=quiet()), plan_dir)
            payloads = installer.load_bundle(reviewed, bundle)
            self.assertEqual(payloads['vw-access'], (self.app / 'Contents/Helpers/vw-access').read_bytes())


def load_from(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---- package scripts -------------------------------------------------------------------
FAKE_STAT = r'''#!/bin/sh
# stat -f FORMAT PATH: the real result, with uid/gid replaced by OWNERS ("path uid gid" lines; default 0 0).
path=$3
real=$(/usr/bin/stat -f "$2" "$path") || exit $?
uid=0; gid=0
if [ -f "$OWNERS" ]; then
  line=$(/usr/bin/awk -v p="$path" '$1 == p {print $2" "$3}' "$OWNERS")
  [ -n "$line" ] && { uid=${line% *}; gid=${line#* }; }
fi
printf '%s\n' "$real" | /usr/bin/awk -F: -v u="$uid" -v g="$gid" 'BEGIN{OFS=":"} {$1=u; $2=g; print}'
'''
FAKE_LS = r'''#!/bin/sh
# ls -led PATH: real output, plus an ACL entry for paths listed in ACLS.
echo "$*" >> "$CALLS"
out=$(/bin/ls -led "$2") || exit $?
if [ -f "$ACLS" ] && /usr/bin/grep -qxF "$2" "$ACLS"; then
  first=$(printf '%s\n' "$out" | /usr/bin/head -n 1)
  set -- $first
  printf '%s+ %s\n 0: group:everyone allow write\n' "$1" "$(printf '%s\n' "$first" | cut -d' ' -f2-)"
else
  printf '%s\n' "$out"
fi
'''


def render_script(name, version=VERSION):
    return pkg.render((REPO / 'packaging/macos/pkg/scripts' / name).read_text(), version)


@unittest.skipUnless(sys.platform == 'darwin', 'BSD stat/ls output of macOS')
class PackageScripts(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.temporary.name))
        self.target = self.root / 'volume'
        self.target.mkdir()
        self.copy = self.target / LOCATION
        self.tools = self.root / 'tools'
        self.tools.mkdir()
        write_tool(self.tools, 'uname', 'echo "${FAKE_MACHINE:-arm64}"\n')
        (self.tools / 'stat').write_text(FAKE_STAT)
        (self.tools / 'ls').write_text(FAKE_LS)
        write_tool(self.tools, 'chmod', f'echo "chmod $*" >> "{self.root}/calls.log"\nexec /bin/chmod "$@"\n')
        write_tool(self.tools, 'launchctl', f'echo "launchctl $*" >> "{self.root}/calls.log"\n'
                   'case "$1" in print) exit "${FAKE_LOADED:-113}";; bootstrap) exit "${FAKE_BOOTSTRAP:-0}";; esac\nexit 0\n')
        self.helper_dir = self.target / LIBEXEC / VERSION
        for name in ['stat', 'ls']:
            (self.tools / name).chmod(0o755)
        self.owners = self.root / 'owners'
        self.acls = self.root / 'acls'
        self.scripts = self.root / 'scripts'
        self.scripts.mkdir()
        for name in pkg.PKG_SCRIPTS:
            (self.scripts / name).write_text(render_script(name))
            (self.scripts / name).chmod(0o755)

    def tearDown(self):
        self.temporary.cleanup()

    def run_script(self, name, target=None, **extra):
        environment = {'PATH': '/usr/bin:/bin', 'VW_PKG_FAKE_TOOLS': str(self.tools), 'OWNERS': str(self.owners),
                       'ACLS': str(self.acls), 'CALLS': str(self.root / 'calls.log')}
        environment.update(extra)
        target = str(self.target) if target is None else target
        return subprocess.run(['/bin/sh', str(self.scripts / name), '/path/to/x.pkg', f'/{LOCATION}', target],
                              env=environment, capture_output=True, text=True, timeout=60)

    def place(self, version=VERSION, helper_version=VERSION):
        """Both components' payloads as Installer places them; the helper is a fake that logs its arguments."""
        with tempfile.TemporaryDirectory() as temporary:
            app_manifest, binaries = pkg.load_app(make_app(temporary, version=version))
            sources = {relative: (0o644, (REPO / relative).read_bytes()) for relative in SOURCE_FILES[:4]}
            files = pkg.payload_files(version, sources, binaries, pkg.provider_manifest(app_manifest, binaries, 'c' * 40))
        self.copy.parent.mkdir(parents=True, exist_ok=True)
        pkg.stage(self.copy, files, 0)
        helper = f'#!/bin/sh\necho "helper $*" >> "{self.root}/calls.log"\nexit "${{FAKE_HELPER:-0}}"\n'.encode()
        library = self.target / 'Library'
        library.mkdir(exist_ok=True)
        for relative, (mode, data) in pkg.helper_files(helper_version, helper, HELPER_PLIST.read_bytes()).items():
            path = library / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(mode)

    def calls(self):
        log = self.root / 'calls.log'
        return log.read_text() if log.exists() else ''

    def test_scripts_are_posix_sh_and_never_touch_accounts_or_the_provider(self):
        for name in pkg.PKG_SCRIPTS:
            subprocess.run(['/bin/sh', '-n', str(self.scripts / name)], check=True)
            # What runs: no comment, no printed here-document, no quoted message text.
            code = '\n'.join(line for line in (self.scripts / name).read_text().splitlines() if not line.lstrip().startswith('#'))
            code = re.sub(r'cat <<EOF.*?^EOF$', '', code, flags=re.S | re.M)
            code = re.sub(r"'[^']*'|\"[^\"]*\"", '', code)
            for word in ['dscl', 'dseditgroup', 'dsmemberutil', 'sysadminctl', 'python', 'rm ', 'chown',
                         '/usr/sbin/installer', 'curl', 'sudo', 'kill', 'bootout', 'unload']:
                self.assertNotIn(word, code, f'{name}: {word}')
        # Only the postinstall loads anything, and only the helper's label and plist.
        self.assertNotIn('LAUNCHCTL', (self.scripts / 'preinstall').read_text())
        launchctl = re.findall(r'"\$LAUNCHCTL" ([a-z].*?)(?: [0-9]?>| \|\||$)', (self.scripts / 'postinstall').read_text(), flags=re.M)
        self.assertEqual(launchctl, ['print "system/$LABEL"', 'kickstart -k "system/$LABEL"', 'bootstrap system "$plist"'])

    # preinstall --------------------------------------------------------------------------
    def test_preinstall_accepts_a_fresh_arm64_host_and_changes_nothing(self):
        result = self.run_script('preinstall')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(list(self.target.iterdir()), [])

    def test_preinstall_refuses_another_architecture(self):
        result = self.run_script('preinstall', FAKE_MACHINE='x86_64')
        self.assertEqual(result.returncode, 1)
        self.assertIn('Apple Silicon (arm64) Macs only; this host reports x86_64', result.stderr)

    def test_preinstall_refuses_a_downgrade_and_accepts_reinstall_and_upgrade(self):
        cases = [('0.6.2', 1), ('1.0.0', 1), ('0.6.1', 0), ('0.6.0', 0), ('0.6.1-rc.1', 0), ('0.5.10', 0), ('0.10.0', 1)]
        for installed, code in cases:
            with self.subTest(installed=installed):
                self.copy.mkdir(parents=True, exist_ok=True)
                (self.copy / 'VERSION').write_text(installed + '\n')
                result = self.run_script('preinstall')
                self.assertEqual(result.returncode, code, result.stderr)
                if code:
                    self.assertIn(f'installed installer {installed} is newer than this package ({VERSION}); a downgrade is refused', result.stderr)
        (self.scripts / 'preinstall').write_text(render_script('preinstall', '0.6.1-rc.1'))
        (self.copy / 'VERSION').write_text('0.6.1\n')
        self.assertEqual(self.run_script('preinstall').returncode, 1)
        (self.copy / 'VERSION').write_text('0.6.1-rc.2\n')
        self.assertEqual(self.run_script('preinstall').returncode, 1)
        (self.copy / 'VERSION').write_text('0.6.1-rc.0\n')
        self.assertEqual(self.run_script('preinstall').returncode, 0)

    def test_preinstall_refuses_a_newer_setup_helper_or_an_unexpected_current(self):
        libexec = self.target / LIBEXEC
        libexec.mkdir(parents=True)
        for installed, code in [('0.6.2', 1), ('0.10.0', 1), ('0.6.1', 0), ('0.6.0', 0), ('0.6.1-rc.1', 0)]:
            with self.subTest(installed=installed):
                if os.path.lexists(libexec / 'current'):
                    (libexec / 'current').unlink()
                (libexec / 'current').symlink_to(installed)
                result = self.run_script('preinstall')
                self.assertEqual(result.returncode, code, result.stderr)
                if code:
                    self.assertIn(f'installed setup helper {installed} is newer than this package ({VERSION}); a downgrade is refused',
                                  result.stderr)
        (libexec / 'current').unlink()
        (libexec / 'current').symlink_to('../../../etc')
        self.assertIn("points to '../../../etc', not a version", self.run_script('preinstall').stderr)
        (libexec / 'current').unlink()
        (libexec / 'current').mkdir()
        self.assertIn('current is not a symbolic link', self.run_script('preinstall').stderr)
        shutil.rmtree(libexec)
        libexec.symlink_to(self.root)
        self.assertIn(f'{libexec} is not a directory', self.run_script('preinstall').stderr)

    def test_preinstall_refuses_a_malformed_version_and_linked_locations(self):
        self.copy.mkdir(parents=True)
        (self.copy / 'VERSION').write_text('latest\n')
        result = self.run_script('preinstall')
        self.assertEqual(result.returncode, 1)
        self.assertIn('does not hold a version', result.stderr)
        (self.copy / 'VERSION').unlink()
        (self.copy / 'VERSION').symlink_to('/etc/hosts')
        self.assertIn('VERSION is a symbolic link', self.run_script('preinstall').stderr)
        shutil.rmtree(self.copy)
        self.copy.symlink_to(self.root)
        result = self.run_script('preinstall')
        self.assertEqual(result.returncode, 1)
        self.assertIn('is a symbolic link', result.stderr)
        self.copy.unlink()
        self.copy.write_text('')
        self.assertIn('not a directory', self.run_script('preinstall').stderr)

    @unittest.skipUnless(platform.machine() == 'arm64' and not os.path.lexists(f'/{LOCATION}'), 'arm64 host without an installed copy')
    def test_fake_tools_are_ignored_for_the_real_volume(self):
        # Read-only on "/": no copy exists, so the only check left is the real uname.
        result = self.run_script('preinstall', target='/', FAKE_MACHINE='x86_64')
        self.assertEqual(result.returncode, 0, result.stderr)

    # postinstall -------------------------------------------------------------------------
    def test_postinstall_verifies_the_trees_and_only_links_and_registers_the_helper(self):
        self.place()
        before = sorted(str(p) for p in self.target.rglob('*'))
        result = self.run_script('postinstall')
        self.assertEqual(result.returncode, 0, result.stderr)
        current = self.target / LIBEXEC / 'current'
        self.assertEqual(sorted(str(p) for p in self.target.rglob('*')), sorted(before + [str(current)]))
        self.assertEqual(os.readlink(current), VERSION)
        self.assertIn(f'Vaultwarden Access provider installer {VERSION} is in /{LOCATION}', result.stdout)
        self.assertIn(f'Setup helper {VERSION} is in /{LIBEXEC}/{VERSION}: registered ({LABEL}, on demand)', result.stdout)
        self.assertIn('No account was created. An installed provider was switched to', result.stdout)
        self.assertIn(f'sudo /{LIBEXEC}/current/vw-setup-helper provider.setup', result.stdout)
        self.assertIn('open the companion, Settings > "Guided provider setup"', result.stdout)
        self.assertIn('the manual, advanced fallback', result.stdout)
        self.assertNotIn('--expect-plan-sha256', result.stdout)
        calls = [line for line in self.calls().splitlines() if line.startswith(('helper', 'launchctl'))]
        self.assertEqual(calls, ['helper --pkg-postinstall', f'launchctl print system/{LABEL}',
                                 f'launchctl bootstrap system {self.target}/Library/LaunchDaemons/{LABEL}.plist'])
        for path in [self.helper_dir / 'vw-setup-helper', self.target / 'Library/LaunchDaemons', self.target / 'Library']:
            self.assertIn(f'-led {path}\n', self.calls())
        self.assertIn(f'chmod -R -N {self.helper_dir}', self.calls())
        self.assertNotIn('--bundle', result.stdout)  # the manual plan is in the docs, not here
        self.assertIn(f'chmod -R -N {self.copy}', (self.root / 'calls.log').read_text())
        checked = (self.root / 'calls.log').read_text()
        for path in [self.copy / 'scripts/macos-provider-install.py', self.target / 'usr/local', self.target]:
            self.assertIn(f'-led {path}\n', checked)

    def assertProblem(self, text):
        result = self.run_script('postinstall')
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(text, result.stderr)
        self.assertIn('the installer refuses to run from this copy', result.stderr)

    def test_postinstall_refuses_a_non_root_ancestor_or_entry(self):
        self.place()
        self.owners.write_text(f'{self.target / "usr/local"} 501 20\n')
        self.assertProblem(f'{self.target / "usr/local"} is owned by uid 501, not root')
        self.owners.write_text(f'{self.copy / "scripts/macos-provider-plan.py"} 0 20\n')
        self.assertProblem('has group id 20, not wheel')

    def test_postinstall_refuses_writable_linked_or_acl_entries(self):
        self.place()
        target = self.copy / 'packaging/macos/native/native-identities.json.in'
        target.chmod(0o664)
        self.assertProblem(f'{target} is writable by group or others (mode 664)')
        target.chmod(0o644)
        (self.target / 'usr').chmod(0o757)
        self.assertProblem(f'{self.target / "usr"} is writable by group or others (mode 757)')
        (self.target / 'usr').chmod(0o755)
        (self.copy / 'extra').symlink_to('/etc')
        self.assertProblem(f'{self.copy / "extra"} is a symbolic link')
        (self.copy / 'extra').unlink()
        self.acls.write_text(f'{self.copy / "scripts"}\n')
        self.assertProblem(f'{self.copy / "scripts"} carries an access control list')

    def test_postinstall_kickstarts_a_loaded_helper_and_only_warns_when_launchd_refuses(self):
        self.place()
        result = self.run_script('postinstall', FAKE_LOADED='0')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f'launchctl kickstart -k system/{LABEL}', self.calls())
        self.assertNotIn('bootstrap', self.calls())
        result = self.run_script('postinstall', FAKE_BOOTSTRAP='5')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('launchctl bootstrap failed (is it turned off in Login Items?)', result.stderr)
        self.assertIn('falls back to copyable commands', result.stderr)

    def test_postinstall_fails_when_the_rights_are_not_registered_and_loads_nothing(self):
        self.place()
        result = self.run_script('postinstall', FAKE_HELPER='1')
        self.assertEqual(result.returncode, 1)
        self.assertIn('could not register its Authorization rights', result.stderr)
        self.assertNotIn('launchctl', self.calls())

    def test_postinstall_loads_the_helper_but_fails_when_the_provider_upgrade_did_not_complete(self):
        self.place()
        result = self.run_script('postinstall', FAKE_HELPER='3')
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('the provider upgrade did not complete', result.stderr)
        self.assertNotIn('could not register its Authorization rights', result.stderr)
        calls = [line for line in self.calls().splitlines() if line.startswith(('helper', 'launchctl'))]
        self.assertEqual(calls, ['helper --pkg-postinstall', f'launchctl print system/{LABEL}',
                                 f'launchctl bootstrap system {self.target}/Library/LaunchDaemons/{LABEL}.plist'])
        result = self.run_script('postinstall', FAKE_HELPER='2')
        self.assertEqual(result.returncode, 1)
        self.assertIn('could not register its Authorization rights', result.stderr)

    def test_postinstall_never_runs_the_helper_or_launchctl_for_another_volume_without_a_fake_launchctl(self):
        self.place()
        (self.tools / 'launchctl').unlink()
        result = self.run_script('postinstall')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('not the boot volume', result.stdout)
        self.assertEqual(os.readlink(self.target / LIBEXEC / 'current'), VERSION)
        self.assertNotIn('helper --', self.calls())
        self.assertNotIn('launchctl', self.calls())

    def test_postinstall_refuses_an_untrusted_helper_or_plist(self):
        self.place()
        (self.helper_dir / 'vw-setup-helper').chmod(0o775)
        self.assertProblem(f'{self.helper_dir / "vw-setup-helper"} is writable by group or others (mode 775)')
        (self.helper_dir / 'vw-setup-helper').chmod(0o755)
        plist = self.target / f'Library/LaunchDaemons/{LABEL}.plist'
        self.owners.write_text(f'{plist} 501 20\n')
        self.assertProblem(f'{plist} is owned by uid 501, not root')
        self.owners.write_text(f'{self.target / "Library/VaultwardenAccess"} 501 20\n')
        self.assertProblem(f'{self.target / "Library/VaultwardenAccess"} is owned by uid 501, not root')
        self.owners.unlink()
        plist.unlink()
        self.assertProblem(f'{plist} is missing')
        self.assertNotIn('helper --pkg-postinstall', self.calls())

    def test_postinstall_refuses_missing_files_or_another_version(self):
        self.place()
        (self.copy / f'provider/{VERSION}/Contents/Helpers/vw-access').unlink()
        self.assertProblem(f'provider/{VERSION}/Contents/Helpers/vw-access is missing')
        shutil.rmtree(self.copy)
        self.place('0.6.0')
        self.assertProblem(f"VERSION says '0.6.0', expected {VERSION}")


# ---- signing, notarization and the release entry (fakes only) ---------------------------
class FakeRunner:
    def __init__(self, responses=None):
        self.calls = []
        self.responses = responses or {}

    def __call__(self, name, *args, check=True, cwd=None, text=True):
        argv = [name, *[str(a) for a in args]]
        self.calls.append(argv)
        for prefix, (code, stdout) in self.responses.items():
            if ' '.join(argv).startswith(prefix):
                if check and code:
                    raise pkg.PkgError(f'{prefix} failed')
                return subprocess.CompletedProcess(argv, code, stdout, '')
        return subprocess.CompletedProcess(argv, 0, '', '')


SIGNED = f'Status: signed by a developer certificate issued by Apple for distribution\n   1. Developer ID Installer: Sixto Cantolla ({TEAM})\n'
ASSESSED = f'x.pkg: accepted\nsource=Notarized Developer ID\norigin=Developer ID Installer: Sixto Cantolla ({TEAM})\n'


def responses(status='Accepted', assessment=(0, ASSESSED), signature=(0, SIGNED)):
    return {'pkgutil --check-signature': signature, 'xcrun notarytool submit': (0, json.dumps({'id': 'abc-1', 'status': status})),
            'xcrun notarytool log': (0, '{"issues": []}'), 'spctl': assessment}


@unittest.skipUnless(POSIX, 'macOS release tooling; POSIX paths')
class Notarization(unittest.TestCase):
    def notary(self):
        return signing.Notary(key_path=Path('/k.p8'), key_id='KEYID', issuer='ISSUER')

    def responses(self, **changes):
        return responses(**changes)

    def test_accepted_package_is_stapled_validated_and_assessed_for_install(self):
        with tempfile.TemporaryDirectory() as temporary:
            runner = FakeRunner(self.responses())
            self.assertEqual(pkg.notarize(Path('/out/x.pkg'), self.notary(), TEAM, temporary, runner, quiet()), 'abc-1')
            names = [' '.join(call[:3]) for call in runner.calls]
            self.assertEqual(names, ['pkgutil --check-signature /out/x.pkg', 'xcrun notarytool submit', 'xcrun stapler staple',
                                     'xcrun stapler validate', 'spctl -a -vv', 'pkgutil --check-signature /out/x.pkg'])
            self.assertIn(['spctl', '-a', '-vv', '-t', 'install', '/out/x.pkg'], runner.calls)
            submit = runner.calls[1]
            self.assertEqual(submit[submit.index('--key-id') + 1], 'KEYID')
            self.assertIn('--wait', submit)

    def test_rejected_submission_keeps_the_log_and_staples_nothing(self):
        with tempfile.TemporaryDirectory() as temporary:
            runner = FakeRunner(self.responses(status='Invalid'))
            with self.assertRaisesRegex(pkg.PkgError, "status 'Invalid'"):
                pkg.notarize(Path('/out/x.pkg'), self.notary(), TEAM, temporary, runner, quiet())
            self.assertTrue((Path(temporary) / 'pkg-notarization-log.json').is_file())
            self.assertFalse(any(call[:2] == ['xcrun', 'stapler'] for call in runner.calls))

    def test_gatekeeper_and_the_signature_must_name_a_notarized_installer_identity_of_the_team(self):
        bad = [dict(assessment=(0, 'x.pkg: accepted\nsource=Developer ID\n')), dict(assessment=(3, 'x.pkg: rejected\n')),
               dict(assessment=(0, 'x.pkg: accepted\nsource=Notarized Developer ID\norigin=Developer ID Installer: Other (ABCDEFGHIJ)\n')),
               dict(signature=(0, 'Status: signed\n   1. Developer ID Application: Sixto Cantolla (9884BZY594)\n')),
               dict(signature=(1, 'Status: no signature\n'))]
        for changes in bad:
            with self.subTest(changes=changes), tempfile.TemporaryDirectory() as temporary:
                with self.assertRaises(pkg.PkgError):
                    pkg.notarize(Path('/out/x.pkg'), self.notary(), TEAM, temporary, FakeRunner(self.responses(**changes)), quiet())


@unittest.skipUnless(POSIX, 'macOS release tooling; POSIX paths')
class ReleaseEntry(unittest.TestCase):
    NOTARY = {'MACOS_NOTARY_KEY_ID': 'KEYID', 'MACOS_NOTARY_ISSUER_ID': 'ISSUER'}

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.evidence = Path(self.temporary.name).resolve()
        key = self.evidence / 'AuthKey.p8'
        key.write_text('fake key')
        self.notary_env = dict(self.NOTARY, MACOS_NOTARY_KEY_PATH=str(key))

    def tearDown(self):
        self.temporary.cleanup()

    def release(self, env, runner=None):
        lines = []
        result = pkg.release(self.evidence, env=env, runner=runner or FakeRunner(), out=lines.append, signing_module=signing)
        return result, '\n'.join(lines)

    def test_without_installer_identity_it_skips_with_a_notice_naming_the_secrets(self):
        result, text = self.release(self.notary_env)
        self.assertIsNone(result)
        self.assertIn('::notice::provider .pkg skipped', text)
        self.assertIn('MACOS_DEVELOPER_ID_INSTALLER_P12_BASE64, MACOS_DEVELOPER_ID_INSTALLER_P12_PASSWORD', text)
        result, text = self.release({'MACOS_INSTALLER_SIGNING_IDENTITY': f'Developer ID Installer: X ({TEAM})'})
        self.assertIsNone(result)
        self.assertIn('APPLE_NOTARY_API_KEY_P8_BASE64', text)

    def test_required_developer_id_fails_naming_the_missing_secrets(self):
        with self.assertRaisesRegex(pkg.PkgError, 'MACOS_REQUIRE_DEVELOPER_ID is true: .*MACOS_DEVELOPER_ID_INSTALLER_P12_BASE64'):
            self.release(dict(self.notary_env, MACOS_REQUIRE_DEVELOPER_ID='true'))
        with self.assertRaisesRegex(pkg.PkgError, 'APPLE_NOTARY_API_KEY_ID'):
            self.release({'MACOS_REQUIRE_DEVELOPER_ID': 'true', 'MACOS_INSTALLER_SIGNING_IDENTITY': f'Developer ID Installer: X ({TEAM})'})

    def test_builds_only_from_the_notarized_archive_then_notarizes(self):
        environment = dict(self.notary_env, MACOS_REQUIRE_DEVELOPER_ID='true', MACOS_SIGNING_KEYCHAIN='/tmp/k.keychain-db',
                           MACOS_INSTALLER_SIGNING_IDENTITY=f'Developer ID Installer: Sixto Cantolla ({TEAM})')
        with self.assertRaisesRegex(pkg.PkgError, 'companion-macos-arm64-notarized.tar.gz is missing'):
            self.release(environment)
        app = make_app(self.evidence / 'src')
        with tarfile.open(self.evidence / pkg.NOTARIZED_ARCHIVE, 'w:gz') as stream:
            stream.add(app, arcname='companion_slice.app')
        with self.assertRaisesRegex(pkg.PkgError, 'setup-helper/vw-setup-helper is missing: build it first'):
            self.release(environment)
        (self.evidence / 'setup-helper').mkdir()
        (self.evidence / 'setup-helper' / 'vw-setup-helper').write_bytes(b'helper')
        built = {}

        def fake_build(app, output, **kwargs):
            built.update(kwargs, app=app, output=output)
            path = Path(output) / f'vaultwarden-access-{VERSION}.pkg'
            path.write_bytes(b'pkg')
            return path, {}
        with mock.patch.object(pkg, 'build', fake_build):
            result, text = self.release(environment, FakeRunner(responses()))
        self.assertEqual(result, self.evidence / f'vaultwarden-access-{VERSION}.pkg')
        self.assertEqual((built['team'], built['sign'], built['keychain'], built['require_revision_match'], built['helper']),
                         (TEAM, environment['MACOS_INSTALLER_SIGNING_IDENTITY'], '/tmp/k.keychain-db', True,
                          self.evidence / 'setup-helper' / 'vw-setup-helper'))
        self.assertIn('notarized and stapled: abc-1', text)
        with mock.patch.object(pkg, 'build', fake_build):
            result.unlink()
            with self.assertRaises(pkg.PkgError):
                self.release(environment, FakeRunner(responses(status='Invalid')))
        self.assertFalse(result.exists(), 'a package that failed notarization is not left for the release job')


class Workflow(unittest.TestCase):
    """The release publishes the notarized package next to the companion archive."""

    def test_release_job_builds_the_package_with_signing_material_and_publishes_it(self):
        release = (REPO / '.github/workflows/release.yml').read_text()
        publish = (REPO / '.github/workflows/publish-release.yml').read_text()
        for name in pkg.INSTALLER_SECRETS:
            self.assertIn(f'      {name}:\n        required: false', release)
            self.assertIn(f'{name}: ${{{{ secrets.{name} }}}}', release)
            self.assertIn(f'{name}: ${{{{ secrets.{name} }}}}', publish)
        package = release.index('bash scripts/build-desktop-bundle.sh "$RUNNER_TEMP/desktop-release" package')
        step = release.index('python3 scripts/macos-provider-pkg.py release "$RUNNER_TEMP/desktop-release"')
        cleanup = release.index('bash scripts/ci-macos-signing.sh cleanup')
        helper = release.index('bash scripts/build-setup-helper.sh "$RUNNER_TEMP/desktop-release/setup-helper"')
        self.assertLess(package, helper)
        self.assertLess(helper, step)
        self.assertLess(step, cleanup)
        self.assertIn("if: runner.os == 'macOS'", release[release.rindex('- name:', 0, helper):helper])
        block = release[release.rindex('- name:', 0, step):step]
        self.assertIn("if: runner.os == 'macOS'", block)
        self.assertIn('MACOS_REQUIRE_DEVELOPER_ID: ${{ vars.MACOS_REQUIRE_DEVELOPER_ID }}', block)
        self.assertIn('-name "*.pkg"', release)

    def test_signing_setup_names_the_installer_secrets(self):
        script = (REPO / 'scripts/ci-macos-signing.sh').read_text()
        for name in pkg.INSTALLER_SECRETS:
            self.assertIn(name, script)
        self.assertIn('MACOS_INSTALLER_SIGNING_IDENTITY', script)
        self.assertIn('"Developer ID Installer: ', script)


if __name__ == '__main__':
    unittest.main()
