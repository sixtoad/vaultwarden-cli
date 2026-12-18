#!/usr/bin/env python3
"""Layout tests of the Linux .deb (#110, L2) without dpkg.

package-linux-deb.py stages its tree from a synthetic companion-linux release
archive (fake executables) into a temporary directory; the tests check the §4.2
paths, modes, links, the unit, the polkit policy, the sysusers file and the control
file. scripts/test-linux-deb.sh is the install test of a built package in an Ubuntu
24.04 container (CI).
"""
import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
import tarfile
import tempfile
import unittest
import xml.etree.ElementTree as ET

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('linux_deb', HERE / 'package-linux-deb.py')
deb = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(deb)
V = deb.version()
LIB = f'usr/lib/vaultwarden-access/{V}'
COMMANDS = ['vaultwarden-accessd', 'vw-access', 'vaultwarden-access-exec', 'vaultwarden-cli']


def archive(directory, manifest=None, commands=(*COMMANDS, 'companion-command'), extra=None):
    """A companion-linux release archive with fake executables."""
    path = Path(directory) / 'companion-linux-development.tar.gz'
    manifest = manifest or {'platform': 'linux', 'architecture': 'x86_64', 'cli_version': V}
    files = {'companion-linux/bundle.json': (json.dumps(manifest).encode(), 0o644),
             'companion-linux/companion_slice': (b'\x7fELF app', 0o755),
             'companion-linux/lib/libapp.so': (b'\x7fELF lib', 0o644),
             'companion-linux/data/icudtl.dat': (b'icu', 0o664)}
    files.update({f'companion-linux/commands/{name}': (f'\x7fELF {name}'.encode(), 0o755) for name in commands})
    files.update(extra or {})
    with tarfile.open(path, 'w:gz') as output:
        for name, (data, mode) in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), mode
            output.addfile(info, io.BytesIO(data))
    return path


@unittest.skipIf(os.name == 'nt', 'POSIX file modes and links')
class LayoutTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.root = self.directory / 'root'
        os.environ['SOURCE_DATE_EPOCH'] = '1797601398'
        self.addCleanup(os.environ.pop, 'SOURCE_DATE_EPOCH', None)

    def staged(self, **kwargs):
        deb.stage(archive(self.directory, **kwargs), self.root)
        return self.root

    def mode(self, relative):
        return stat.S_IMODE((self.root / relative).lstat().st_mode)

    def test_versioned_commands_beside_the_complete_companion_bundle(self):
        root = self.staged()
        for name in COMMANDS:
            self.assertEqual((root / LIB / name).read_bytes(), f'\x7fELF {name}'.encode())
            self.assertEqual(self.mode(f'{LIB}/{name}'), 0o755)
        companion = root / LIB / 'companion'
        self.assertEqual(sorted(p.relative_to(companion).as_posix() for p in companion.rglob('*') if p.is_file()),
                         sorted(['bundle.json', 'companion_slice', 'lib/libapp.so', 'data/icudtl.dat',
                                 *(f'commands/{n}' for n in (*COMMANDS, 'companion-command'))]))
        self.assertEqual(self.mode(f'{LIB}/companion/companion_slice'), 0o755)
        self.assertEqual(self.mode(f'{LIB}/companion/lib/libapp.so'), 0o644)
        # Group write is dropped; nothing else in the tree is writable but by root.
        self.assertEqual(self.mode(f'{LIB}/companion/data/icudtl.dat'), 0o644)
        for name in ('vw-setup-helper-agents', 'vw-setup-helper-disruptive'):
            self.assertFalse((root / LIB / name).exists(), 'the root helper arrives in L3')

    def test_every_path_mode_and_time(self):
        root = self.staged()
        for path in [root, *root.rglob('*')]:
            info = path.lstat()
            self.assertEqual(info.st_mtime, 1797601398, path)
            if stat.S_ISLNK(info.st_mode):
                continue
            self.assertIn(stat.S_IMODE(info.st_mode), (0o755,) if stat.S_ISDIR(info.st_mode) else (0o644, 0o755), path)
        for relative in (deb.UNIT, deb.POLICY, deb.SYSUSERS, f'usr/share/applications/{deb.APP_ID}.desktop',
                         f'{deb.DOC}/copyright', f'{deb.DOC}/changelog.gz', 'usr/share/lintian/overrides/vaultwarden-access', 'DEBIAN/control', 'DEBIAN/md5sums'):
            self.assertEqual(self.mode(relative), 0o644, relative)
        self.assertEqual(self.mode('DEBIAN/postinst'), 0o755)
        self.assertEqual(sorted(p.name for p in (root / 'DEBIAN').iterdir()), ['control', 'md5sums', 'postinst'])

    def test_bin_links_are_relative_into_the_release(self):
        root = self.staged()
        for name in ('vw-access', 'vaultwarden-cli'):
            link = root / 'usr/bin' / name
            self.assertEqual(os.readlink(link), f'../lib/vaultwarden-access/{V}/{name}')
            self.assertEqual(link.resolve(), (root / LIB / name).resolve())
        self.assertEqual(sorted(p.name for p in (root / 'usr/bin').iterdir()), ['vaultwarden-cli', 'vw-access'])

    def test_unit_is_the_repository_unit_with_a_versioned_exec_start(self):
        root = self.staged()
        source = (deb.REPO / 'systemd/user/vaultwarden-accessd.service').read_text().splitlines()
        unit = (root / deb.UNIT).read_text().splitlines()
        self.assertEqual(len(unit), len(source))
        changed = [(a, b) for a, b in zip(source, unit) if a != b]
        self.assertEqual(changed, [(deb.UNIT_EXEC, f'ExecStart=/usr/lib/vaultwarden-access/{V}/vaultwarden-accessd '
                                                   '--state-root %h/.local/share/vaultwarden-access/provider')])

    def test_policy_declares_both_actions_on_the_versioned_helper_paths(self):
        root = self.staged()
        actions = {a.get('id'): a for a in ET.parse(root / deb.POLICY).getroot().iter('action')}
        expected = {'dev.vaultwarden.access.setup.agents': ('vw-setup-helper-agents', 'auth_admin_keep'),
                    'dev.vaultwarden.access.setup.disruptive': ('vw-setup-helper-disruptive', 'auth_admin')}
        self.assertEqual(sorted(actions), sorted(expected))
        for action, (program, active) in expected.items():
            element = actions[action]
            defaults = {child.tag: child.text for child in element.find('defaults')}
            self.assertEqual(defaults, {'allow_any': 'no', 'allow_inactive': 'no', 'allow_active': active})
            annotations = {a.get('key'): a.text for a in element.iter('annotate')}
            self.assertEqual(annotations, {'org.freedesktop.policykit.exec.path': f'/usr/lib/vaultwarden-access/{V}/{program}'})

    def test_sysusers_postinst_and_desktop_entry(self):
        root = self.staged()
        lines = [line for line in (root / deb.SYSUSERS).read_text().splitlines() if line and not line.startswith('#')]
        self.assertEqual(lines, ['g vwagents -'])
        postinst = [line.strip() for line in (root / 'DEBIAN/postinst').read_text().splitlines()
                    if line.strip() and not line.lstrip().startswith('#')]
        self.assertEqual(postinst, ['set -e', 'if [ "$1" = configure ]; then',
                                    'systemd-sysusers vaultwarden-access.conf', 'fi', 'exit 0'])
        desktop = (root / f'usr/share/applications/{deb.APP_ID}.desktop').read_text()
        self.assertIn(f'Exec=/usr/lib/vaultwarden-access/{V}/companion/companion_slice\n', desktop)
        self.assertTrue((root / f'usr/share/icons/hicolor/256x256/apps/{deb.APP_ID}.png').is_file())

    def test_control_md5sums_and_documentation(self):
        root = self.staged()
        fields = dict(line.split(': ', 1) for line in (root / 'DEBIAN/control').read_text().splitlines()
                      if not line.startswith(' '))
        self.assertEqual(fields['Package'], 'vaultwarden-access')
        self.assertEqual(fields['Version'], V)
        self.assertEqual(fields['Architecture'], 'amd64')
        depends = [d.strip() for d in fields['Depends'].split(',')]
        for wanted in ('systemd (>= 255)', 'polkitd', 'pkexec', 'libgtk-3-0t64 | libgtk-3-0', 'libc6 (>= 2.39)'):
            self.assertIn(wanted, depends)
        self.assertGreater(int(fields['Installed-Size']), 0)
        sums = dict(reversed(line.split('  ', 1)) for line in (root / 'DEBIAN/md5sums').read_text().splitlines())
        files = sorted(p.relative_to(root).as_posix() for p in root.rglob('*')
                       if p.is_file() and not p.is_symlink() and p.relative_to(root).parts[0] != 'DEBIAN')
        self.assertEqual(sorted(sums), files)
        self.assertIn(' Permission is hereby granted', (root / deb.DOC / 'copyright').read_text())
        log = gzip.decompress((root / deb.DOC / 'changelog.gz').read_bytes()).decode()
        self.assertTrue(log.startswith(f'vaultwarden-access ({V}) noble; urgency=medium\n'))
        self.assertRegex(log, r'\n -- .+ <.+>  \w{3}, \d{2} \w{3} \d{4} \d{2}:\d{2}:\d{2} \+0000\n$')

    def test_refuses_a_bundle_for_another_platform_version_or_without_commands(self):
        for manifest, message in [({'platform': 'macos', 'architecture': 'x86_64', 'cli_version': V}, 'not linux/x86_64'),
                                  ({'platform': 'linux', 'architecture': 'aarch64', 'cli_version': V}, 'not linux/x86_64'),
                                  ({'platform': 'linux', 'architecture': 'x86_64', 'cli_version': '0.0.1'}, 'is not this checkout')]:
            with self.subTest(manifest=manifest), tempfile.TemporaryDirectory() as other:
                with self.assertRaisesRegex(ValueError, message):
                    deb.stage(archive(other, manifest=manifest), Path(other) / 'root')
        with tempfile.TemporaryDirectory() as other, self.assertRaisesRegex(ValueError, 'commands/vaultwarden-access-exec'):
            deb.stage(archive(other, commands=('vaultwarden-accessd', 'vw-access', 'vaultwarden-cli')), Path(other) / 'root')

    def test_refuses_members_outside_the_bundle_and_a_non_empty_root(self):
        with self.assertRaisesRegex(ValueError, 'unexpected archive member'):
            deb.stage(archive(self.directory, extra={'elsewhere/file': (b'x', 0o644)}), self.root)
        self.root.mkdir(exist_ok=True)
        (self.root / 'stale').write_text('x')
        with self.assertRaisesRegex(ValueError, 'not empty'):
            deb.stage(archive(self.directory), self.root)

    def test_refuses_a_changed_repository_unit(self):
        original = deb.UNIT_EXEC
        self.addCleanup(setattr, deb, 'UNIT_EXEC', original)
        deb.UNIT_EXEC = 'ExecStart=/elsewhere'
        with self.assertRaisesRegex(ValueError, 'single ExecStart'):
            self.staged()


class Workflow(unittest.TestCase):
    """The release builds, tests and attests the .deb; only that job may mint the OIDC token."""

    def test_release_attests_and_publishes_the_package(self):
        release = (deb.REPO / '.github/workflows/release.yml').read_text()
        publish = (deb.REPO / '.github/workflows/publish-release.yml').read_text()
        job = release[release.index('  LinuxPackage:\n'):release.index('  SBOM:\n')]
        self.assertEqual(release.count('id-token: write'), 1)
        self.assertEqual(release.count('attestations: write'), 1)
        self.assertIn('    needs: [Desktop]\n', job)
        self.assertIn('      id-token: write\n      attestations: write\n', job)
        build = job.index('bash scripts/ci-linux-deb.sh')
        attest = job.index('uses: actions/attest-build-provenance@')
        self.assertLess(job.index('python3 scripts/test-linux-deb-layout.py'), build)
        self.assertLess(build, attest)
        self.assertIn('subject-path: ${{ runner.temp }}/deb/vaultwarden-access_*_amd64.deb', job)
        self.assertNotIn('secrets.', job)
        self.assertIn('needs: [Build, Desktop, LinuxPackage, SBOM]', release)
        self.assertIn('-name "*.deb"', release)
        self.assertIn('      id-token: write\n      attestations: write\n    uses: ./.github/workflows/release.yml', publish)

    def test_ci_install_tests_the_package_and_gates_merging(self):
        ci = (deb.REPO / '.github/workflows/ci.yml').read_text()
        job = ci[ci.index('  linux-deb:\n'):ci.index('  mobile-rust-core:\n')]
        self.assertIn('needs: [desktop-companion]', job)
        self.assertIn('name: companion-slice-Linux-x86_64-development', job)
        self.assertIn('bash scripts/ci-linux-deb.sh', job)
        self.assertRegex(ci, r'merge-ready:(.|\n)*needs: \[[^\]]*\blinux-deb\b')


if __name__ == '__main__':
    unittest.main()
