#!/usr/bin/env python3
"""Layout tests of the Linux .deb (#110, L2) without dpkg.

package-linux-deb.py stages its tree from a synthetic companion-linux release
archive (fake executables, a bundle.json inventory) into a temporary directory; the
tests check the §4.2 paths, modes, links, the unit, the polkit policy, the sysusers
file, postinst and the control file, and the refusals: a setup helper of another
release or platform, members or links outside
companion-linux/, a tree that differs from bundle.json, a version that is not
MAJOR.MINOR.PATCH. scripts/test-linux-deb.sh is the install test of a built package in an Ubuntu
24.04 container (CI).
"""
import contextlib
import gzip
import hashlib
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
from unittest import mock
import xml.etree.ElementTree as ET

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('linux_deb', HERE / 'package-linux-deb.py')
deb = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(deb)
V = deb.version()
LIB = f'usr/lib/vaultwarden-access/{V}'
# The start of an x86-64 ELF (PIE) and the marker the build puts in.
ELF = b'\x7fELF\x02\x01\x01' + bytes(9) + b'\x03\x00\x3e\x00'
HELPER = ELF + f'vw-setup-helper-release={V};'.encode()
COMMANDS = ['vaultwarden-accessd', 'vw-access', 'vaultwarden-access-exec', 'vaultwarden-cli']


def helper(directory, data=HELPER):
    path = Path(directory) / 'vw-setup-helper'
    path.write_bytes(data)
    return path


def archive(directory, manifest=None, commands=(*COMMANDS, 'companion-command'), extra=None, unlisted=(), edit=None):
    """A companion-linux release archive with fake executables.

    bundle.json lists every regular file under companion-linux/ (sha256, execute
    bit) and every symlink, as scripts/desktop-bundle.py does; `manifest` updates
    it, `unlisted` names files left out of it, `edit` changes the inventory.
    Values of `extra` are (data, mode), ('symlink', target) or ('hardlink', target).
    """
    path = Path(directory) / 'companion-linux-development.tar.gz'
    files = {'companion-linux/companion_slice': (b'\x7fELF app', 0o755),
             'companion-linux/lib/libapp.so': (b'\x7fELF lib', 0o644),
             'companion-linux/data/icudtl.dat': (b'icu', 0o664)}
    files.update({f'companion-linux/commands/{name}': (f'\x7fELF {name}'.encode(), 0o755) for name in commands})
    files.update(extra or {})
    payloads, links = [], {}
    for name, (data, mode) in files.items():
        relative = name.removeprefix('companion-linux/')
        if not name.startswith('companion-linux/') or relative in unlisted or data == 'hardlink':
            continue
        if data == 'symlink':
            links[relative] = mode
        else:
            payloads.append({'path': relative, 'sha256': hashlib.sha256(data).hexdigest(),
                             'executable': bool(mode & 0o111)})
    content = {'platform': 'linux', 'architecture': 'x86_64', 'cli_version': V, 'payloads': payloads, 'links': links}
    content.update(manifest or {})
    if edit:
        edit(content)
    files['companion-linux/bundle.json'] = (json.dumps(content).encode(), 0o644)
    with tarfile.open(path, 'w:gz') as output:
        for name, (data, mode) in files.items():
            info = tarfile.TarInfo(name)
            if data in ('symlink', 'hardlink'):
                info.type = tarfile.SYMTYPE if data == 'symlink' else tarfile.LNKTYPE
                info.linkname = mode
                output.addfile(info)
                continue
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
        deb.stage(archive(self.directory, **kwargs), helper(self.directory), self.root)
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
            self.assertEqual((root / LIB / name).read_bytes(), HELPER)
            self.assertEqual(self.mode(f'{LIB}/{name}'), 0o755)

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
                                    'systemd-sysusers ${DPKG_ROOT:+--root="$DPKG_ROOT"} vaultwarden-access.conf',
                                    'fi', 'exit 0'])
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
        for wanted in ('systemd (>= 255)', 'polkitd', 'pkexec', 'libgtk-3-0t64 | libgtk-3-0', 'libc6 (>= 2.39)',
                       'libstdc++6', 'libgcc-s1', 'libdbus-1-3', 'passwd'):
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
                    deb.stage(archive(other, manifest=manifest), helper(other), Path(other) / 'root')
        with tempfile.TemporaryDirectory() as other, self.assertRaisesRegex(ValueError, 'commands/vaultwarden-access-exec'):
            deb.stage(archive(other, commands=('vaultwarden-accessd', 'vw-access', 'vaultwarden-cli')), helper(other), Path(other) / 'root')

    def test_refuses_members_outside_the_bundle_and_a_non_empty_root(self):
        for name in ('elsewhere/file', 'companion-linux/../escape', '/companion-linux/absolute', '/etc/passwd',
                     'companion-linux/lib/../../escape'):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as other:
                with self.assertRaisesRegex(ValueError, 'unexpected archive member'):
                    deb.stage(archive(other, extra={name: (b'x', 0o644)}), helper(other), Path(other) / 'root')
        self.root.mkdir(exist_ok=True)
        (self.root / 'stale').write_text('x')
        with self.assertRaisesRegex(ValueError, 'not empty'):
            deb.stage(archive(self.directory), helper(self.directory), self.root)

    def test_refuses_links_that_leave_the_bundle(self):
        cases = {'absolute symlink': ('symlink', '/etc/passwd'),
                 'escaping symlink': ('symlink', '../../outside'),
                 'escaping symlink to the top': ('symlink', '../..'),
                 'escaping hard link': ('hardlink', 'outside/file'),
                 'hard link with ..': ('hardlink', 'companion-linux/../outside')}
        for label, link in cases.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as other:
                with self.assertRaisesRegex(ValueError, 'leaves companion-linux/'):
                    deb.stage(archive(other, extra={'companion-linux/lib/link': link}), helper(other), Path(other) / 'root')

    def test_accepts_an_internal_symlink_listed_in_bundle_json(self):
        root = self.staged(extra={'companion-linux/lib/libapp-link.so': ('symlink', 'libapp.so')})
        self.assertEqual(os.readlink(root / LIB / 'companion/lib/libapp-link.so'), 'libapp.so')

    def test_refuses_a_tree_that_differs_from_bundle_json(self):
        def damage(manifest):
            next(p for p in manifest['payloads'] if p['path'] == 'lib/libapp.so')['sha256'] = '0' * 64

        def flip(manifest):
            next(p for p in manifest['payloads'] if p['path'] == 'lib/libapp.so')['executable'] = True

        def drop_links(manifest):
            manifest['links'] = {}

        def no_inventory(manifest):
            del manifest['payloads']

        def escaping_entry(manifest):
            manifest['payloads'].append({'path': '../outside', 'sha256': '0' * 64, 'executable': False})

        cases = [({'unlisted': ('data/icudtl.dat',)}, 'unlisted'),
                 ({'edit': damage}, 'payload damaged: lib/libapp.so'),
                 ({'edit': flip}, 'execute bit differs'),
                 ({'edit': drop_links, 'extra': {'companion-linux/lib/l.so': ('symlink', 'libapp.so')}}, 'links differ'),
                 ({'edit': no_inventory}, 'no payload inventory'),
                 ({'edit': escaping_entry}, 'payload entry is invalid')]
        for kwargs, message in cases:
            with self.subTest(message), tempfile.TemporaryDirectory() as other:
                with self.assertRaisesRegex(ValueError, message):
                    deb.stage(archive(other, **kwargs), helper(other), Path(other) / 'root')

    def test_companion_slice_must_be_an_executable_regular_file(self):
        cases = {'symlink': {'companion-linux/companion_slice': ('symlink', 'lib/libapp.so')},
                 'not executable': {'companion-linux/companion_slice': (b'\x7fELF app', 0o644)}}
        for label, extra in cases.items():
            with self.subTest(label), tempfile.TemporaryDirectory() as other:
                with self.assertRaisesRegex(ValueError, 'no companion_slice executable file'):
                    deb.stage(archive(other, extra=extra), helper(other), Path(other) / 'root')

    def test_refuses_a_setup_helper_that_is_not_this_releases_linux_program(self):
        marker = HELPER[len(ELF):]
        cases = {'not an x86-64 ELF': [marker, b'#!/bin/sh\n' + marker, ELF[:4] + b'\x01' + ELF[5:] + marker,
                                       ELF[:16] + b'\x01\x00' + ELF[18:] + marker, ELF[:18] + b'\xb7\x00' + marker],
                 'was built for': [ELF, ELF + b'vw-setup-helper-release=0.0.1;', HELPER + b'vw-setup-helper-release=0.0.1;'],
                 'is over': [HELPER + bytes(deb.MAX_HELPER)]}
        for message, contents in cases.items():
            for data in contents:
                with self.subTest(message, start=data[:24]), self.assertRaisesRegex(ValueError, message):
                    deb.stage(archive(self.directory), helper(self.directory, data), self.root)
        real = helper(self.directory)
        link = self.directory / 'link'
        link.symlink_to(real)
        with self.assertRaises(OSError):
            deb.stage(archive(self.directory), link, self.root)
        with self.assertRaisesRegex(ValueError, 'not a regular file'):
            deb.stage(archive(self.directory), self.directory, self.root)
        self.assertFalse(self.root.exists())

    def test_version_must_be_major_minor_patch(self):
        for bad in ('0.7', '0.7.4-rc1', 'v0.7.4', '0.7.4\n'):
            with self.subTest(bad), mock.patch.object(deb.tomllib, 'loads', return_value={'package': {'version': bad}}):
                with self.assertRaisesRegex(ValueError, 'not MAJOR.MINOR.PATCH'):
                    deb.version()

    def test_build_passes_source_date_epoch_to_dpkg_deb(self):
        calls = []
        with mock.patch.object(deb.subprocess, 'run', side_effect=lambda *a, **k: calls.append((a, k))), \
                contextlib.redirect_stdout(io.StringIO()):
            deb.build(archive(self.directory), helper(self.directory), self.directory / 'out')
        (command,), options = calls[0]
        self.assertEqual(command[:3], ['dpkg-deb', '--root-owner-group', '-Zxz'])
        self.assertEqual(options['env']['SOURCE_DATE_EPOCH'], '1797601398')
        self.assertTrue(options['check'])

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
        self.assertIn('    needs: [Desktop, LinuxSetupHelper]\n', job)
        # Building runs dependency build scripts, so it is not in the job with the token.
        self.assertNotIn('cargo', job)
        helper_job = release[release.index('  LinuxSetupHelper:\n'):release.index('  LinuxPackage:\n')]
        self.assertIn('    permissions:\n      contents: read\n', helper_job)
        self.assertEqual(helper_job.count(': write'), 0)
        # The helper crosses from job to job as an artifact; its hash does as an output.
        self.assertIn('      sha256: ${{ steps.hash.outputs.sha256 }}\n', helper_job)
        self.assertIn('HELPER_SHA256: ${{ needs.LinuxSetupHelper.outputs.sha256 }}', job)
        self.assertLess(job.index('sha256sum --strict -c -'), job.index('bash scripts/ci-linux-deb.sh'))
        self.assertIn('bash scripts/build-linux-setup-helper.sh', helper_job)
        self.assertNotIn('secrets.', helper_job)
        self.assertIn('    timeout-minutes: 30\n', job)
        tag = job.index('RELEASE_TAG: ${{ inputs.release_tag }}')
        self.assertIn('[[ "v$version" == "$RELEASE_TAG" ]]', job)
        self.assertIn('      id-token: write\n      attestations: write\n', job)
        build = job.index('bash scripts/ci-linux-deb.sh')
        attest = job.index('uses: actions/attest-build-provenance@')
        self.assertLess(job.index('python3 scripts/test-linux-deb-layout.py'), build)
        self.assertLess(build, tag)
        self.assertLess(tag, attest)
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
        self.assertIn('bash scripts/ci-linux-deb.sh "${archives[0]}" "$RUNNER_TEMP/helper/vw-setup-helper"', job)
        self.assertIn('bash scripts/build-linux-setup-helper.sh "$RUNNER_TEMP/helper"', job)
        self.assertIn('cargo clippy -p vw-linux-setup-helper --all-targets --locked -- -D warnings', ci)
        self.assertIn('[[ ${#archives[@]} == 1 ]]', job)
        self.assertNotIn('-print -quit', job)
        # pkexec refuses children of PID 1, and the deep tree is for throwaway machines.
        install = (deb.REPO / 'scripts/ci-linux-deb.sh').read_text()
        self.assertIn('docker run --rm --init -e VW_DISPOSABLE_CI=', install)
        self.assertIn('[[ ${GITHUB_ACTIONS:-} == true ]] && disposable=1', install)
        self.assertIn('uses: actions/upload-artifact@v7', job)
        self.assertRegex(ci, r'merge-ready:(.|\n)*needs: \[[^\]]*\blinux-deb\b')


if __name__ == '__main__':
    unittest.main()
