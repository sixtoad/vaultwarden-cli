#!/usr/bin/env python3
"""Parity of the setup helper's Swift installer port with macos-provider-install.py.

Design P3 (docs/design/macos-setup-helper.md §3.8): the helper rewrites the Python
installer in Swift. Each scenario runs twice, under two temporary roots with the same
fake dscl/dseditgroup/dsmemberutil/launchctl/chown/stat/codesign/lipo (the fakes of
scripts/test-macos-provider-install.py, imported, not copied):

  side A: every step through the Python installer (the reference);
  side B: the steps through the Swift helper core (the test-only InstallerParityDriver),
          or through Python where a scenario mixes them (a receipt written by one and
          continued by the other).

The two sides must end in the same state: the same mutating dscl/dseditgroup/launchctl
calls in the same order, the same users, groups and launchd state, and the same tree
under the root (path, type, mode, owner as the fake chown recorded it, sha256 of every
file; the receipt, the identities file and the daemon plist byte for byte). A refusal
must happen on both sides at the same step, with the Swift message contained in the
Python one, and change the same nothing.

  test-macos-installer-parity.py [--driver PATH] [-k TEXT] [-j N]
      (default: builds the driver with swift build; runs min(4, CPUs) scenarios at once)

No root, no real account, no launchd: everything is under the temporary roots.
"""
import argparse
import concurrent.futures
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

sys.dont_write_bytecode = True
if sys.platform != 'darwin':
    print(f'test-macos-installer-parity: skipped on {sys.platform}: macOS-only installer and fixtures')
    sys.exit(0)
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('installer_tests', HERE / 'test-macos-provider-install.py')
tests = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tests)
installer, plan = tests.installer, tests.plan

TEAM = '9884BZY594'
PROVIDER_UUID = '0123456789abcdef0123456789abcdef'
PKG_PROVIDER = 'usr/local/libexec/vw-provider-installer/provider'
INSTALL_ROOT = tests.ROOT
READS = {('dscl', '-list'), ('dscl', '-read'), ('launchctl', 'print'), ('launchctl', 'print-disabled'),
         ('dsmemberutil', 'checkmembership'), ('dsmemberutil', 'flushcache')}


class Side:
    """One temporary root with its fake tools, bundles and the plans Python needs."""

    def __init__(self, base, driver):
        self.host = tests.Host(base)
        self.driver = driver
        self.bundles = {}

    def bundle(self, version):
        if version not in self.bundles:
            # A Developer ID signature of the release team, as the fake codesign reads it.
            self.bundles[version] = self.host.bundle(version, payload_extra=f' TEAM={TEAM}'.encode())
        return self.bundles[version]

    def plan(self, version, ids):
        bundle = self.bundle(version)
        output = self.host.base / f'plan-{version}-{ids["provider_uid"]}'
        if not output.exists():
            argv = ['--output', str(output), '--bundle', str(bundle), f'--version={version}',
                    '--provider-account=_vwaccess', '--provider-group=_vwaccess', '--human-group=_vwhuman',
                    '--agent-group=_vwagent', f'--provider-uuid={PROVIDER_UUID}', '--operator-uid=501',
                    f'--operator-uuid={tests.OPERATOR_UUID}'] + [f'--{k.replace("_", "-")}={v}' for k, v in ids.items()]
            with contextlib.redirect_stdout(io.StringIO()):
                assert plan.main(argv) == 0, argv
        return output

    # --- Python steps ---------------------------------------------------------------
    def python(self, command, version, ids, flags=()):
        argv = [command, *flags]
        if command in ('install', 'upgrade'):
            plan_dir = self.plan(version, ids)
            argv += ['--plan', str(plan_dir), '--bundle', str(self.bundle(version)),
                     '--expect-plan-sha256', hashlib.sha256((plan_dir / 'plan.json').read_bytes()).hexdigest(),
                     '--team-id', TEAM]
        if command == 'install':
            argv.append('--no-start')
        if command in ('upgrade', 'stop'):
            argv.append('--acknowledge-active-work')
        lines, err = [], io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(installer, 'host_platform', return_value=('darwin', 'arm64')))
            stack.enter_context(patch.object(installer, 'effective_uid', return_value=0))
            stack.enter_context(patch.object(installer, 'code_paths', return_value=[]))
            stack.enter_context(patch.multiple(installer, START_WAIT_SECONDS=0.0, START_POLL_SECONDS=0.0))
            stack.enter_context(patch.object(installer.subprocess, 'run', tests.run_fake_in_process))
            stack.enter_context(patch.dict(os.environ, {installer.FAKE_TOOLS_ENV: str(self.host.tools)}))
            stack.enter_context(contextlib.redirect_stderr(err))
            code = installer.main(argv + ['--root', str(self.host.root)], out=lines.append)
        return code, err.getvalue().strip()

    # --- Swift steps ----------------------------------------------------------------
    def swift(self, verb, version, flags=()):
        # The pkg places the provider bundle of its version at provider/<V> (§3.6).
        target = self.host.root / PKG_PROVIDER / version
        if not target.exists():
            shutil.copytree(self.bundle(version), target, symlinks=True)
        result = subprocess.run([str(self.driver), str(self.host.root), str(self.host.tools), version, PROVIDER_UUID, verb, '501',
                                 *flags], capture_output=True, text=True, timeout=300)
        refusal = next((line for line in result.stderr.splitlines() if line.startswith('refused ')), '')
        return result.returncode, refusal

    # --- observed state -------------------------------------------------------------
    def mutating_calls(self):
        root = str(self.host.root)
        calls = []
        for call in self.host.calls():
            if call[0] not in ('dscl', 'dseditgroup', 'dsmemberutil', 'launchctl'):
                continue
            if (call[0], call[2] if call[0] == 'dscl' else call[1]) in READS:
                continue
            calls.append([re.sub(r'\.tmp-\d+', '.tmp-PID', a.replace(root, '<root>')) for a in call])
        return calls

    def tree(self):
        owners = self.host.state()['owners']
        entries = []
        for path in sorted(self.host.root.rglob('*')):
            relative = str(path.relative_to(self.host.root))
            if relative == 'usr' or relative.startswith('usr/'):
                continue   # the pkg's own payload, present on the Swift side only
            info = os.lstat(path)
            birth = info.st_birthtime if hasattr(info, 'st_birthtime') else info.st_ctime_ns
            owner = owners.get(f'{info.st_ino}:{birth}', [info.st_uid, info.st_gid])
            kind = 'link' if path.is_symlink() else 'dir' if path.is_dir() else 'file'
            content = hashlib.sha256(path.read_bytes()).hexdigest() if kind == 'file' else None
            entries.append([relative, kind, oct(info.st_mode & 0o7777), owner, content])
        return entries

    def accounts(self):
        state = self.host.state()
        return {'users': state['users'], 'groups': state['groups'], 'launchd': state['launchd']}


SWIFT_VERBS = {'install': 'provider.setup', 'upgrade': 'postinstall', 'start': 'service.start', 'stop': 'service.stop',
               'uninstall': 'uninstall', 'rollback': 'rollback'}
ACK = '--acknowledge-active-work'
CONFIRM = ['--confirm-state-compatible', ACK]
DEFAULT_IDS = {'provider_uid': '400', 'provider_gid': '400', 'human_gid': '401', 'agent_gid': '402'}


def credentials(side, uid=400):
    """The provider's credential files, owned by the plan's provider (the fake chown's record)."""
    side.host.provision_credentials()

    def own(state):
        for key, owner in state['owners'].items():
            if owner == [491, 491]:   # Host.provider_owned's fixed provider
                state['owners'][key] = [uid, uid]
    side.host.update(own)


def foreign_account(side):
    side.host.update(lambda s: s['users'].__setitem__('_vwaccess', {'UniqueID': '450', 'PrimaryGroupID': '450',
                                                                    'GeneratedUID': '11111111-2222-3333-4444-555555555555'}))


def ids_taken(side):
    def change(state):
        state['users']['_other'] = {'UniqueID': '400', 'PrimaryGroupID': '20', 'GeneratedUID': '99999999-2222-3333-4444-555555555555'}
        state['groups']['_othergroup'] = {'PrimaryGroupID': '401'}
    side.host.update(change)


def operator_left_group(side):
    def change(state):
        members = state['groups']['_vwhuman'].get('GroupMembership', '').split()
        state['groups']['_vwhuman']['GroupMembership'] = ' '.join(m for m in members if m != 'sixto')
    side.host.update(change)


def stopped_by_hand(side):
    side.host.update(lambda s: s['launchd'].update(loaded=False, running=False))


def edit_receipt(change):
    """A step that rewrites the receipt the same way on both sides (in place: the fake chown's owner record stays)."""
    def step(side):
        path = side.host.path(f'{INSTALL_ROOT}/installer-receipt.json')
        receipt = json.loads(path.read_text())
        change(receipt)
        path.write_bytes(installer.encode(receipt))
    return step


def upgrade_interrupted_after_the_plist(receipt):
    """An upgrade 0.5.4 -> 0.5.5 that wrote the new plist but crashed before the receipt said 0.5.5 was active."""
    receipt.update(active_version='0.5.4', previous_version=None, switching={'from': '0.5.4', 'to': '0.5.5', 'by': 'upgrade'})
    receipt.pop('last_switch', None)


def rollback_interrupted(receipt):
    """A rollback 0.5.5 -> 0.5.4 recorded, then cut before its switch."""
    receipt['switching'] = {'from': '0.5.5', 'to': '0.5.4', 'by': 'rollback'}
    receipt.pop('last_switch', None)


def identities_changed(side):
    path = side.host.path(f'{INSTALL_ROOT}/native-identities.json')
    path.chmod(0o644)
    with open(path, 'ab') as stream:
        stream.write(b' ')


def foreign_daemon_plist(side):
    path = side.host.path('/Library/LaunchDaemons/com.cantolla.vaultwarden-accessd.plist')
    path.write_bytes(path.read_bytes() + b'<!-- edited -->\n')


def remove_by_hand(destination):
    def step(side):
        side.host.path(destination).unlink()
    return step


DAEMON_PLIST = '/Library/LaunchDaemons/com.cantolla.vaultwarden-accessd.plist'


def keep_daemon_plist(side):
    shutil.copy2(side.host.path(DAEMON_PLIST), side.host.base / 'daemon-plist.saved')


def restore_daemon_plist(side):
    shutil.copy2(side.host.base / 'daemon-plist.saved', side.host.path(DAEMON_PLIST))


# A scenario: steps of (command, version, engine), engine 'B' = the side's engine
# (Swift unless the scenario says otherwise), 'py' = Python on both sides, or a
# callable that changes both hosts the same way. `ids` are the plan's IDs, which
# the Swift side chooses itself; `expect` the last step's outcome on both sides.
SCENARIOS = [
    {'name': 'fresh setup creates accounts, layout and a disabled service',
     'steps': [('install', '0.5.4', 'B')]},
    {'name': 'setup re-run is idempotent',
     'steps': [('install', '0.5.4', 'B'), ('install', '0.5.4', 'B')]},
    {'name': 'start waits for credentials, then starts; stop keeps admission closed',
     'steps': [('install', '0.5.4', 'B'), credentials, ('start', '0.5.4', 'B'), ('stop', '0.5.4', 'B')]},
    {'name': 'start refuses without credentials',
     'steps': [('install', '0.5.4', 'B'), ('start', '0.5.4', 'B')], 'expect': 'refused'},
    {'name': 'setup re-run repairs a removed operator membership',
     'steps': [('install', '0.5.4', 'B'), operator_left_group, ('install', '0.5.4', 'B')]},
    {'name': 'setup re-run with credentials leaves a running service running',
     'steps': [('install', '0.5.4', 'B'), credentials, ('start', '0.5.4', 'B'), ('install', '0.5.4', 'B')]},
    {'name': 'upgrade of a running provider stops, switches and restarts it',
     'steps': [('install', '0.5.4', 'B'), credentials, ('start', '0.5.4', 'B'), ('upgrade', '0.5.5', 'B')]},
    {'name': 'upgrade without credentials switches and leaves the service disabled',
     'steps': [('install', '0.5.4', 'B'), ('upgrade', '0.5.5', 'B')]},
    {'name': 'upgrade of a provider stopped outside the installer',
     'steps': [('install', '0.5.4', 'B'), credentials, ('start', '0.5.4', 'B'), stopped_by_hand, ('upgrade', '0.5.5', 'B')]},
    {'name': 'Swift upgrades an installation the Python installer made',
     'steps': [('install', '0.5.4', 'py'), credentials, ('start', '0.5.4', 'py'), ('upgrade', '0.5.5', 'B')]},
    {'name': 'Python upgrades an installation the Swift helper made',
     'steps': [('install', '0.5.4', 'B'), credentials, ('start', '0.5.4', 'B'), ('upgrade', '0.5.5', 'py')]},
    {'name': 'Swift starts and stops an installation the Python installer made',
     'steps': [('install', '0.5.4', 'py'), credentials, ('start', '0.5.4', 'B'), ('stop', '0.5.4', 'B')]},
    {'name': 'a foreign account with the provider name is refused before any write',
     'steps': [foreign_account, ('install', '0.5.4', 'B')], 'expect': 'refused'},
    {'name': 'IDs in use are skipped: the provider takes the lowest number free as UID and GID, the groups the lowest free GIDs',
     'steps': [ids_taken, ('install', '0.5.4', 'B')],
     'ids': {'provider_uid': '402', 'provider_gid': '402', 'human_gid': '400', 'agent_gid': '403'}},
    # P6: uninstall and rollback (CLI only). Uninstall here is the provider part only; the
    # setup helper's own plist and the pkg receipts are Swift-only (swift_uninstall_package).
    {'name': 'uninstall of a running provider keeps state, secrets and accounts',
     'steps': [('install', '0.5.4', 'B'), credentials, ('start', '0.5.4', 'B'), ('uninstall', '0.5.4', 'B', [ACK])]},
    {'name': 'uninstall --purge removes the state and keeps the accounts',
     'steps': [('install', '0.5.4', 'B'), credentials, ('start', '0.5.4', 'B'), ('uninstall', '0.5.4', 'B', ['--purge', ACK])]},
    {'name': 'uninstall --purge --remove-accounts removes accounts, writes tombstones and the receipt goes',
     'steps': [('install', '0.5.4', 'B'), credentials, ('start', '0.5.4', 'B'),
               ('uninstall', '0.5.4', 'B', ['--purge', '--remove-accounts', ACK])]},
    {'name': 'uninstall after an upgrade removes both versions',
     'steps': [('install', '0.5.4', 'B'), ('upgrade', '0.5.5', 'B'), ('uninstall', '0.5.5', 'B', ['--purge', '--remove-accounts', ACK])]},
    {'name': 'Swift removes everything from an installation the Python installer made and upgraded',
     'steps': [('install', '0.5.4', 'py'), credentials, ('start', '0.5.4', 'py'), ('upgrade', '0.5.5', 'py'),
               ('uninstall', '0.5.5', 'B', ['--purge', '--remove-accounts', ACK])]},
    {'name': 'Python removes everything from an installation the Swift helper made',
     'steps': [('install', '0.5.4', 'B'), credentials, ('start', '0.5.4', 'B'),
               ('uninstall', '0.5.4', 'py', ['--purge', '--remove-accounts', ACK])]},
    {'name': 'Swift purges after a plain uninstall the Python installer did',
     'steps': [('install', '0.5.4', 'py'), credentials, ('uninstall', '0.5.4', 'py', [ACK]),
               ('uninstall', '0.5.4', 'B', ['--purge', '--remove-accounts', ACK])]},
    {'name': 'a second full removal finds nothing installed (tombstones kept)',
     'steps': [('install', '0.5.4', 'B'), ('uninstall', '0.5.4', 'B', ['--purge', '--remove-accounts', ACK]),
               ('uninstall', '0.5.4', 'B', ['--purge', '--remove-accounts', ACK])]},
    {'name': 'uninstall without --acknowledge-active-work is refused before any change',
     'steps': [('install', '0.5.4', 'B'), credentials, ('start', '0.5.4', 'B'), ('uninstall', '0.5.4', 'B', ['--purge'])],
     'expect': 'refused'},
    {'name': '--remove-accounts without --purge is refused',
     'steps': [('install', '0.5.4', 'B'), ('uninstall', '0.5.4', 'B', ['--remove-accounts', ACK])], 'expect': 'refused'},
    {'name': 'uninstall with no installation is refused',
     'steps': [('uninstall', '0.5.4', 'B', [ACK])], 'expect': 'refused'},
    {'name': 'a changed identities file is retained, so are the accounts: incomplete (exit 3)',
     'steps': [('install', '0.5.4', 'B'), identities_changed, ('uninstall', '0.5.4', 'B', ['--purge', '--remove-accounts', ACK])],
     'expect': 'incomplete'},
    {'name': 'a daemon plist this installer did not write is retained: incomplete (exit 3)',
     'steps': [('install', '0.5.4', 'B'), foreign_daemon_plist, ('uninstall', '0.5.4', 'B', [ACK])], 'expect': 'incomplete'},
    {'name': 'a re-run after an incomplete removal completes once the retained identities file was deleted by hand',
     'steps': [('install', '0.5.4', 'B'), identities_changed,
               ('uninstall', '0.5.4', 'B', ['--purge', '--remove-accounts', ACK], installer.EXIT_INCOMPLETE),
               remove_by_hand(f'{INSTALL_ROOT}/native-identities.json'),
               ('uninstall', '0.5.4', 'B', ['--purge', '--remove-accounts', ACK])]},
    {'name': 'a retained daemon plist is not cleared by restoring it; deleted by hand, the re-run completes',
     'steps': [('install', '0.5.4', 'B'), keep_daemon_plist, foreign_daemon_plist,
               ('uninstall', '0.5.4', 'B', [ACK], installer.EXIT_INCOMPLETE), restore_daemon_plist,
               ('uninstall', '0.5.4', 'B', [ACK], installer.EXIT_INCOMPLETE),
               remove_by_hand('/Library/LaunchDaemons/com.cantolla.vaultwarden-accessd.plist'),
               ('uninstall', '0.5.4', 'B', [ACK])]},
    {'name': 'rollback after an upgrade switches back and restarts the provider',
     'steps': [('install', '0.5.4', 'B'), credentials, ('start', '0.5.4', 'B'), ('upgrade', '0.5.5', 'B'),
               ('rollback', '0.5.5', 'B', CONFIRM)]},
    {'name': 'rollback re-run is a no-op; --to-version switches again',
     'steps': [('install', '0.5.4', 'B'), credentials, ('start', '0.5.4', 'B'), ('upgrade', '0.5.5', 'B'),
               ('rollback', '0.5.5', 'B', CONFIRM), ('rollback', '0.5.5', 'B', CONFIRM),
               ('rollback', '0.5.5', 'B', ['--to-version', '0.5.5'] + CONFIRM)]},
    {'name': 'Swift rolls back an upgrade the Python installer made',
     'steps': [('install', '0.5.4', 'py'), credentials, ('start', '0.5.4', 'py'), ('upgrade', '0.5.5', 'py'),
               ('rollback', '0.5.5', 'B', CONFIRM)]},
    {'name': 'Python rolls back an upgrade the Swift helper made, Swift sees the rollback as done',
     'steps': [('install', '0.5.4', 'B'), credentials, ('start', '0.5.4', 'B'), ('upgrade', '0.5.5', 'B'),
               ('rollback', '0.5.5', 'py', CONFIRM), ('rollback', '0.5.5', 'B', CONFIRM)]},
    {'name': 'rollback without credentials switches and leaves the service disabled',
     'steps': [('install', '0.5.4', 'B'), ('upgrade', '0.5.5', 'B'), ('rollback', '0.5.5', 'B', CONFIRM)]},
    {'name': 'rollback undoes an upgrade interrupted after its plist write',
     'steps': [('install', '0.5.4', 'B'), credentials, ('start', '0.5.4', 'B'), ('upgrade', '0.5.5', 'B'),
               edit_receipt(upgrade_interrupted_after_the_plist), ('rollback', '0.5.5', 'B', CONFIRM)]},
    {'name': 'an interrupted rollback is resumed, never flipped back',
     'steps': [('install', '0.5.4', 'B'), credentials, ('start', '0.5.4', 'B'), ('upgrade', '0.5.5', 'B'),
               edit_receipt(rollback_interrupted), ('rollback', '0.5.5', 'B', CONFIRM)]},
    {'name': 'rollback without --confirm-state-compatible is refused before any change',
     'steps': [('install', '0.5.4', 'B'), ('upgrade', '0.5.5', 'B'), ('rollback', '0.5.5', 'B', [ACK])], 'expect': 'refused'},
    {'name': 'rollback without --acknowledge-active-work is refused before any change',
     'steps': [('install', '0.5.4', 'B'), ('upgrade', '0.5.5', 'B'), ('rollback', '0.5.5', 'B', ['--confirm-state-compatible'])],
     'expect': 'refused'},
    {'name': 'rollback with no previous version is refused',
     'steps': [('install', '0.5.4', 'B'), ('rollback', '0.5.4', 'B', CONFIRM)], 'expect': 'refused'},
    {'name': 'rollback to a version never installed is refused',
     'steps': [('install', '0.5.4', 'B'), ('upgrade', '0.5.5', 'B'), ('rollback', '0.5.5', 'B', ['--to-version', '0.5.3'] + CONFIRM)],
     'expect': 'refused'},
    {'name': 'rollback to the active version is refused',
     'steps': [('install', '0.5.4', 'B'), ('upgrade', '0.5.5', 'B'), ('rollback', '0.5.5', 'B', ['--to-version', '0.5.5'] + CONFIRM)],
     'expect': 'refused'},
    {'name': 'rollback with no installation is refused',
     'steps': [('rollback', '0.5.4', 'B', CONFIRM)], 'expect': 'refused'},
]


def driver(side, verb, version='0.5.4', uid='501', flags=(), tools=None):
    """Runs one Swift verb on a side; returns (exit code, stdout JSON or None, refusal line)."""
    target = side.host.root / PKG_PROVIDER / version
    if not target.exists():
        shutil.copytree(side.bundle(version), target, symlinks=True)
    result = subprocess.run([str(side.driver), str(side.host.root), str(tools or side.host.tools), version, PROVIDER_UUID, verb, uid,
                             *flags], capture_output=True, text=True, timeout=300)
    body = json.loads(result.stdout) if result.returncode in (0, 3) and result.stdout.strip() else None
    refusal = next((line for line in result.stderr.splitlines() if line.startswith('refused ')), '')
    return result.returncode, body, refusal


def check(condition, message, problems):
    if not condition:
        problems.append(message)


# Verbs and paths the Python installer does not have (operator.add, the postinstall's
# decisions, the lock): checked on the Swift side alone, against the design (§3.1, §3.5, §7).
def swift_operator_add(side, problems):
    code, body, _ = driver(side, 'provider.setup')
    check(code == 0 and body['relogin_required'] is True and body['operator'] == 'sixto', f'setup: {body}', problems)
    code, body, _ = driver(side, 'operator.add')
    check(body == {'group': '_vwhuman', 'membership': 'present', 'operator': 'sixto', 'relogin_required': False},
          f'operator.add while a member: {body}', problems)
    operator_left_group(side)
    before = len(side.mutating_calls())
    code, body, _ = driver(side, 'operator.add')
    check(body and body['membership'] == 'added' and body['relogin_required'] is True, f'operator.add re-adds: {body}', problems)
    check(side.mutating_calls()[before:] == [['dseditgroup', '-o', 'edit', '-a', 'sixto', '-t', 'user', '_vwhuman']],
          f'operator.add calls: {side.mutating_calls()[before:]}', problems)
    check('sixto' in side.accounts()['groups']['_vwhuman']['GroupMembership'].split(), 'operator not re-added', problems)
    side.host.update(lambda s: s['users'].__setitem__('other', {'UniqueID': '502', 'PrimaryGroupID': '20',
                                                                'GeneratedUID': '22222222-2222-3333-4444-555555555555'}))
    before = len(side.mutating_calls())
    for verb in ('operator.add', 'provider.setup'):
        code, _, refusal = driver(side, verb, uid='502')
        check(code == 2 and refusal.startswith('refused operator_mismatch:'), f'{verb} by another user: {refusal}', problems)
    check(len(side.mutating_calls()) == before, 'a mismatched operator changed something', problems)


def swift_operator_add_needs_installation(side, problems):
    code, _, refusal = driver(side, 'operator.add')
    check(code == 2 and refusal.startswith('refused not_installed:'), f'operator.add before setup: {refusal}', problems)
    code, _, refusal = driver(side, 'service.start')
    check(refusal.startswith('refused not_installed:'), f'start before setup: {refusal}', problems)


def swift_postinstall(side, problems):
    code, body, _ = driver(side, 'postinstall')
    check(body == {'upgrade': 'none'}, f'postinstall without a receipt: {body}', problems)
    check(side.mutating_calls() == [] and not (side.host.root / INSTALL_ROOT.lstrip('/')).exists(),
          'postinstall without a receipt created something (D2: no account before the wizard)', problems)
    driver(side, 'provider.setup')
    credentials(side)
    driver(side, 'service.start')
    before = len(side.mutating_calls())
    code, body, _ = driver(side, 'postinstall')
    check(body == {'upgrade': 'current', 'version': '0.5.4'}, f'postinstall at the same version: {body}', problems)
    check(len(side.mutating_calls()) == before, 'the same version stopped or started the service', problems)
    code, body, _ = driver(side, 'postinstall', '0.5.5')
    check(body == {'from': '0.5.4', 'to': '0.5.5', 'upgrade': 'switched'}, f'postinstall upgrade: {body}', problems)
    check(side.accounts()['launchd']['running'] is True, 'the upgraded provider is not running', problems)
    before = len(side.mutating_calls())
    code, _, refusal = driver(side, 'postinstall', '0.5.3')
    check(code == 2 and 'a downgrade is never done by the package' in refusal, f'downgrade: {refusal}', problems)
    check(len(side.mutating_calls()) == before, 'a refused downgrade changed something', problems)


def swift_status(side, problems):
    driver(side, 'provider.setup')
    code, body, _ = driver(side, 'status')
    check(body['receipt'] == 'present' and body['receipt_status'] == 'installed' and body['active_version'] == '0.5.4',
          f'status receipt: {body}', problems)
    check(body['problems'] == [], f'status problems after setup: {body["problems"]}', problems)
    check(body['credentials'] == 'incomplete' and body['service'] == {'disabled': True, 'loaded': False},
          f'status credentials/service: {body["credentials"]} {body["service"]}', problems)
    none = {'tls': False, 'backend': False, 'secret': False, 'companions': False}
    check(body['credential_files'] == none, f'status credential_files before credentials: {body["credential_files"]}', problems)
    names = {(a['kind'], a['name']) for a in body['accounts']}
    check(names == {('user', '_vwaccess'), ('group', '_vwaccess'), ('group', '_vwhuman'), ('group', '_vwagent')},
          f'status accounts: {names}', problems)
    secret = side.host.path(f'{INSTALL_ROOT}/state/secrets')
    credentials(side)
    body = driver(side, 'status')[1]
    check(body['credentials'] == 'present', f'status with credentials: {body["credential_problems"]}', problems)
    every = {'tls': True, 'backend': True, 'secret': True, 'companions': True}
    check(body['credential_files'] == every, f'status credential_files with credentials: {body["credential_files"]}', problems)
    text = json.dumps(body)
    check('synthetic' not in text and secret.exists(), 'status printed credential content', problems)


def swift_busy(side, problems):
    import fcntl
    (side.host.root / 'Library').mkdir(exist_ok=True)
    lock = os.open(side.host.root / 'Library', os.O_RDONLY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        code, _, refusal = driver(side, 'provider.setup')
        check(code == 2 and refusal.startswith('refused busy:'), f'setup while the installer lock is held: {refusal}', problems)
        check(side.mutating_calls() == [], 'a busy run changed something', problems)
    finally:
        os.close(lock)


HELPER_LABEL = 'com.cantolla.vaultwarden-access.setup-helper'
HELPER_PLIST = f'Library/LaunchDaemons/{HELPER_LABEL}.plist'
PKG_IDS = ['com.cantolla.vaultwarden-access.pkg', 'com.cantolla.vaultwarden-access.setup-helper.pkg']
# The setup helper's launchd job and the pkg receipts, beside the shared fakes: launchctl
# calls naming the helper's label and every pkgutil call are answered from package.json;
# everything else goes to the shared fake tool unchanged.
PACKAGE_FAKE = r'''
import json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
name, args = sys.argv[1], sys.argv[2:]
STATE = HERE / 'package.json'
state = json.loads(STATE.read_text())
label = 'system/com.cantolla.vaultwarden-access.setup-helper'
with open(HERE / 'package-calls.log', 'a') as log:
    log.write(json.dumps([name] + args) + '\n')
def save():
    STATE.write_text(json.dumps(state))
if name == 'launchctl':
    if args[0] == 'print':
        if not state['helper_loaded']:
            sys.stderr.write('Could not find service\n'); sys.exit(113)
        print(label + ' = {\n\tstate = not running\n}')
    elif args[0] == 'bootout':
        if not state['helper_loaded']:
            sys.stderr.write('No such process\n'); sys.exit(3)
        if state.get('bootout_fails'):
            sys.stderr.write('Boot-out failed: 5: Input/output error\n'); sys.exit(5)
        if not state.get('bootout_keeps_loaded'):
            state['helper_loaded'] = False; save()
    else:
        sys.exit(2)
elif name == 'pkgutil':
    assert args[:2] == ['--volume', state['volume']], args
    op, identifier = args[2], args[3]
    if identifier in state.get('fail', {}).get(op, []):
        sys.stderr.write(f'pkgutil {op} failed: Error Domain=NSCocoaErrorDomain\n'); sys.exit(2 if op == '--pkg-info' else 1)
    if identifier not in state['receipts']:
        sys.stderr.write(f"No receipt for '{identifier}' found at '{args[1]}'.\n"); sys.exit(1)
    if op == '--pkg-info':
        print(f'package-id: {identifier}')
    elif op == '--forget':
        state['receipts'].remove(identifier); save()
        print(f"Forgot package '{identifier}' on '{args[1]}'.")
    else:
        sys.exit(2)
'''


def package_tools(side, loaded=True, receipts=PKG_IDS, **faults):
    """A tool directory with the shared fakes plus the helper's launchd job and pkgutil (package.json).
    `faults`: bootout_fails, bootout_keeps_loaded, fail={'--pkg-info'|'--forget': [ids]}."""
    overlay = side.host.base / 'package-tools'
    overlay.mkdir()
    (overlay / 'package.py').write_text(PACKAGE_FAKE)
    (overlay / 'package.json').write_text(json.dumps({'helper_loaded': loaded, 'receipts': list(receipts),
                                                      'volume': str(side.host.root), **faults}))
    for name in tests.TOOL_NAMES + ('pkgutil',):
        shared = side.host.tools / name
        if name == 'pkgutil':
            body = f'exec "{sys.executable}" -I -S "{overlay / "package.py"}" pkgutil "$@"\n'
        elif name == 'launchctl':
            body = (f'case " $* " in *" system/{HELPER_LABEL} "*) exec "{sys.executable}" -I -S "{overlay / "package.py"}" launchctl "$@" ;; '
                    f'esac\nexec "{shared}" "$@"\n')
        else:
            body = f'exec "{shared}" "$@"\n'
        (overlay / name).write_text('#!/bin/sh\n' + body)
        (overlay / name).chmod(0o755)
    return overlay


def package_state(overlay):
    calls = overlay / 'package-calls.log'
    return (json.loads((overlay / 'package.json').read_text()),
            [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else [])


def helper_plist(side, data=None):
    path = side.host.root / HELPER_PLIST
    path.write_bytes(data if data is not None else (HERE.parent / 'packaging/macos/pkg/helper' / f'{HELPER_LABEL}.plist').read_bytes())
    return path


def swift_uninstall_package(side, problems):
    """§3.5: after a complete provider removal the CLI boots the helper out, removes its plist, forgets both receipts."""
    driver(side, 'provider.setup')
    credentials(side)
    driver(side, 'service.start')
    plist = helper_plist(side)
    overlay = package_tools(side)
    code, body, refusal = driver(side, 'uninstall-package', flags=['--purge', '--remove-accounts', ACK], tools=overlay)
    check(code == 0, f'uninstall-package exit {code} {refusal}', problems)
    check(body and body['provider'] == 'uninstalled' and body['retained'] == [], f'provider part: {body}', problems)
    helper = (body or {}).get('setup_helper', {})
    check(helper.get('launchd') == 'booted_out' and helper.get('plist') == 'removed' and helper.get('pkg_receipts_forgotten') == PKG_IDS,
          f'helper part: {helper}', problems)
    check(helper.get('left_in_place') == ['/Library/VaultwardenAccess/libexec', '/usr/local/libexec/vw-provider-installer'],
          f'left in place: {helper}', problems)
    state, calls = package_state(overlay)
    check(not plist.exists() and state['helper_loaded'] is False and state['receipts'] == [], f'package state {state}', problems)
    expected = [['launchctl', 'print', f'system/{HELPER_LABEL}'], ['launchctl', 'bootout', f'system/{HELPER_LABEL}'],
                ['launchctl', 'print', f'system/{HELPER_LABEL}']]
    volume = str(side.host.root)
    for identifier in PKG_IDS:
        expected += [['pkgutil', '--volume', volume, '--pkg-info', identifier], ['pkgutil', '--volume', volume, '--forget', identifier]]
    check(calls == expected, f'package calls {calls}', problems)
    check(side.accounts()['launchd']['loaded'] is False and '_vwaccess' not in side.accounts()['users'], 'the provider part did not run', problems)
    code, body, _ = driver(side, 'uninstall-package', flags=['--purge', '--remove-accounts', ACK], tools=overlay)
    check(code == 0 and body['provider'] == 'nothing_installed' and body['setup_helper']['pkg_receipts_forgotten'] == []
          and body['setup_helper']['plist'] == 'absent' and body['setup_helper']['launchd'] == 'not_loaded',
          f'second run: {body}', problems)


def swift_uninstall_package_never_set_up(side, problems):
    """A pkg installed but never set up (no receipt): the provider part has nothing to do, the helper still goes."""
    helper_plist(side)
    overlay = package_tools(side)
    code, body, refusal = driver(side, 'uninstall-package', flags=[ACK], tools=overlay)
    check(code == 0 and body and body['provider'] == 'not_installed' and body['setup_helper']['plist'] == 'removed'
          and body['setup_helper']['pkg_receipts_forgotten'] == PKG_IDS, f'never set up: {code} {body} {refusal}', problems)
    check(side.mutating_calls() == [], f'provider calls without a receipt: {side.mutating_calls()}', problems)
    code, _, refusal = driver(side, 'uninstall', flags=[ACK])
    check(code == 2 and refusal.startswith('refused not_installed:'), f'the provider part alone still refuses: {refusal}', problems)


def swift_uninstall_package_keeps_the_helper_when_incomplete(side, problems):
    """A retained provider resource (exit 3) keeps the helper, its plist and the receipts, so the removal can be re-run."""
    driver(side, 'provider.setup')
    identities_changed(side)
    plist = helper_plist(side)
    overlay = package_tools(side)
    code, body, _ = driver(side, 'uninstall-package', flags=['--purge', '--remove-accounts', ACK], tools=overlay)
    check(code == 3 and body and body['provider'] == 'incomplete' and 'setup_helper' not in body, f'incomplete: {code} {body}', problems)
    state, calls = package_state(overlay)
    check(plist.exists() and state['helper_loaded'] and state['receipts'] == PKG_IDS and calls == [], f'helper touched: {state} {calls}',
          problems)


def swift_uninstall_package_retains_a_foreign_helper_plist(side, problems):
    """A helper plist with other bytes is retained (exit 3) and the receipts are kept."""
    plist = helper_plist(side, b'<plist>not ours</plist>\n')
    overlay = package_tools(side)
    code, body, _ = driver(side, 'uninstall-package', flags=[ACK], tools=overlay)
    helper = (body or {}).get('setup_helper', {})
    check(code == 3 and body.get('provider') == 'not_installed' and helper.get('plist') == 'retained' and helper.get('launchd') == 'kept'
          and helper.get('pkg_receipts_forgotten') == []
          and helper.get('retained') == [f'/{HELPER_PLIST} (not written by this package)'], f'foreign plist: {code} {body}', problems)
    state, calls = package_state(overlay)
    check(plist.exists() and state['helper_loaded'] and state['receipts'] == PKG_IDS and calls == [],
          f'foreign plist removed, helper booted out or receipts forgotten: {state} {calls}', problems)


def swift_uninstall_package_bootout_fails(side, problems):
    """A bootout that fails, or leaves the job loaded, is retained (exit 3) after the provider part, whose summary is printed."""
    for faults, provider in (({'bootout_fails': True}, 'uninstalled'), ({'bootout_keeps_loaded': True}, 'nothing_installed')):
        if provider == 'uninstalled':
            driver(side, 'provider.setup')
        plist = helper_plist(side)
        overlay = package_tools(side, **faults)
        code, body, refusal = driver(side, 'uninstall-package', flags=['--purge', '--remove-accounts', ACK], tools=overlay)
        helper = (body or {}).get('setup_helper', {})
        check(code == 3 and body and body['provider'] == provider and helper.get('launchd') == 'kept'
              and helper.get('plist') == 'kept' and helper.get('pkg_receipts_forgotten') == []
              and len(helper.get('retained', [])) == 1 and helper['retained'][0].startswith(f'system/{HELPER_LABEL} is still loaded after bootout'),
              f'{faults}: {code} {body} {refusal}', problems)
        state, calls = package_state(overlay)
        check(plist.exists() and state['helper_loaded'] and state['receipts'] == PKG_IDS and not any(c[0] == 'pkgutil' for c in calls),
              f'{faults}: helper state {state} {calls}', problems)
        shutil.rmtree(overlay)
        plist.unlink()


def swift_uninstall_package_pkgutil_fails(side, problems):
    """A failing --forget, or a --pkg-info that fails other than "No receipt", is retained (exit 3); an absent receipt is not."""
    overlay = package_tools(side, loaded=False, receipts=PKG_IDS[1:], fail={'--forget': [PKG_IDS[1]]})
    code, body, _ = driver(side, 'uninstall-package', flags=[ACK], tools=overlay)
    helper = (body or {}).get('setup_helper', {})
    check(code == 3 and helper.get('pkg_receipts_forgotten') == [] and helper.get('plist') == 'absent'
          and helper.get('retained', [''])[0].startswith(f'package receipt {PKG_IDS[1]} (pkgutil --forget failed, exit 1'),
          f'--forget failing: {code} {body}', problems)
    shutil.rmtree(overlay)
    overlay = package_tools(side, loaded=False, receipts=PKG_IDS[1:], fail={'--pkg-info': [PKG_IDS[1]]})
    code, body, _ = driver(side, 'uninstall-package', flags=[ACK], tools=overlay)
    helper = (body or {}).get('setup_helper', {})
    state, calls = package_state(overlay)
    check(code == 3 and helper.get('pkg_receipts_forgotten') == [] and len(helper.get('retained', [])) == 1
          and helper['retained'][0].startswith(f'package receipt {PKG_IDS[1]} (pkgutil --pkg-info failed, exit 2')
          and state['receipts'] == PKG_IDS[1:] and not any('--forget' in c for c in calls),
          f'--pkg-info failing vs absent: {code} {body} {calls}', problems)


def swift_uninstall_and_rollback_check_the_install_root(side, problems):
    """Swift-only hardening: a symlinked or non-root-owned install root refuses before any change."""
    driver(side, 'provider.setup')
    driver(side, 'postinstall', version='0.5.5')
    install_root = side.host.path(INSTALL_ROOT)
    state = side.host.state()
    info = os.lstat(install_root)
    birth = info.st_birthtime if hasattr(info, 'st_birthtime') else info.st_ctime_ns
    original = state['owners'].get(f'{info.st_ino}:{birth}')
    state['owners'][f'{info.st_ino}:{birth}'] = [501, 20]
    side.host.write_state(state)
    before = (side.mutating_calls(), side.tree())
    for verb, flags in (('uninstall', ['--purge', '--remove-accounts', ACK]), ('rollback', ['--to-version', '0.5.4', *CONFIRM])):
        code, _, refusal = driver(side, verb, flags=flags)
        check(code == 2 and 'not owned by root' in refusal, f'{verb} with a user-owned install root: {code} {refusal}', problems)
    check((side.mutating_calls(), side.tree()) == before, 'a refused run changed something', problems)
    state = side.host.state()
    state['owners'][f'{info.st_ino}:{birth}'] = original
    side.host.write_state(state)
    moved = side.host.root / 'elsewhere'
    install_root.rename(moved)
    install_root.symlink_to(moved)
    contents = sorted(p.name for p in moved.iterdir())
    code, _, refusal = driver(side, 'uninstall', flags=['--purge', '--remove-accounts', ACK])
    check(code == 2 and 'refusing symbolic link' in refusal, f'uninstall with a symlinked install root: {code} {refusal}', problems)
    check(sorted(p.name for p in moved.iterdir()) == contents, 'the link target changed', problems)


SWIFT_CHECKS = [
    ('uninstall-package removes the provider, then the helper plist and both pkg receipts', swift_uninstall_package),
    ('uninstall-package without a receipt removes only the helper', swift_uninstall_package_never_set_up),
    ('uninstall-package keeps the helper when the provider removal is incomplete', swift_uninstall_package_keeps_the_helper_when_incomplete),
    ('uninstall-package retains a helper plist it did not write and does not boot the helper out', swift_uninstall_package_retains_a_foreign_helper_plist),
    ('uninstall-package retains a helper that a failed bootout left loaded', swift_uninstall_package_bootout_fails),
    ('uninstall-package retains a receipt pkgutil fails to read or forget, not an absent one', swift_uninstall_package_pkgutil_fails),
    ('uninstall and rollback refuse a symlinked or user-owned install root before any change', swift_uninstall_and_rollback_check_the_install_root),
    ('operator.add re-adds a missing membership and refuses anyone but the operator', swift_operator_add),
    ('verbs that need an installation refuse not_installed before setup', swift_operator_add_needs_installation),
    ('postinstall: nothing without a receipt, nothing at the same version, a switch on upgrade, no downgrade', swift_postinstall),
    ('status reports accounts, credentials and launchd without content', swift_status),
    ('a held installer lock refuses busy', swift_busy),
]


def run_step(side, step, engine, ids):
    if callable(step):
        step(side)
        return None
    command, version, which = step[:3]
    flags = step[3] if len(step) > 3 else ()
    if which == 'py' or engine == 'py':
        return side.python(command, version, ids, flags)
    return side.swift(SWIFT_VERBS[command], version, flags)


def run_scenario(scenario, driver, base):
    ids = dict(DEFAULT_IDS, **scenario.get('ids', {}))
    sides = {'A': Side(base / 'python', driver), 'B': Side(base / 'swift', driver)}
    problems = []
    for index, step in enumerate(scenario['steps']):
        results = {name: run_step(side, step, 'py' if name == 'A' else 'B', ids) for name, side in sides.items()}
        if results['A'] is None:
            continue
        (code_a, message_a), (code_b, message_b) = results['A'], results['B']
        last = index == len(scenario['steps']) - 1
        if code_a != code_b:
            problems.append(f'step {index + 1} {step[0]}: python exit {code_a} ({message_a}) vs swift exit {code_b} ({message_b})')
            break
        wanted = step[4] if len(step) > 4 else 0
        if not last and (code_a != wanted or code_b != wanted):
            problems.append(f'step {index + 1} {step[0]} must succeed: python exit {code_a} ({message_a}), '
                            f'swift exit {code_b} ({message_b})')
            break
        if (code_a == 0) != (code_b == 0):
            problems.append(f'step {index + 1} {step[0]}: python exit {code_a} ({message_a}) vs swift exit {code_b} ({message_b})')
            break
        if code_a != 0:
            swift_message = message_b.split(': ', 1)[1] if message_b.startswith('refused ') else message_b
            if swift_message and swift_message not in message_a:
                problems.append(f'step {index + 1}: refusal messages differ:\n    python: {message_a}\n    swift:  {swift_message}')
    expect = scenario.get('expect', 'ok')
    if expect == 'refused' and not problems and code_a != installer.EXIT_REFUSED:
        problems.append(f'expected a refusal on both sides; both exited {code_a}')
    if expect == 'incomplete' and not problems and code_a != installer.EXIT_INCOMPLETE:
        problems.append(f'expected an incomplete removal (exit 3) on both sides; both exited {code_a}')
    if expect == 'ok' and not problems and code_a != 0:
        problems.append(f'both sides refused: {message_a}')
    a, b = sides['A'], sides['B']
    for label, left, right in [('mutating calls', a.mutating_calls(), b.mutating_calls()),
                               ('accounts and launchd', a.accounts(), b.accounts()),
                               ('tree', a.tree(), b.tree())]:
        if left != right:
            problems.append(f'{label} differ:\n{diff(left, right)}')
    return problems


def diff(left, right):
    if isinstance(left, list) and isinstance(right, list):
        lines = []
        for i in range(max(len(left), len(right))):
            l = left[i] if i < len(left) else '<none>'
            r = right[i] if i < len(right) else '<none>'
            if l != r:
                lines.append(f'    [{i}] python: {json.dumps(l)}\n    [{i}] swift:  {json.dumps(r)}')
        return '\n'.join(lines[:12])
    return f'    python: {json.dumps(left, sort_keys=True)}\n    swift:  {json.dumps(right, sort_keys=True)}'


def build_driver():
    package = HERE.parent / 'macos-setup-helper'
    subprocess.run(['swift', 'build', '--package-path', str(package), '--product', 'InstallerParityDriver',
                    '-Xswiftc', '-warnings-as-errors'], check=True, stdout=subprocess.DEVNULL)
    binary = subprocess.run(['swift', 'build', '--package-path', str(package), '--show-bin-path'],
                            check=True, capture_output=True, text=True).stdout.strip()
    return Path(binary) / 'InstallerParityDriver'


def run_one(kind, index, driver):
    """One scenario or Swift check under its own temporary root; runs in a worker process."""
    problems = []
    with tempfile.TemporaryDirectory() as base:
        base = Path(os.path.realpath(base))
        if kind == 'scenario':
            scenario = SCENARIOS[index]
            problems = run_scenario(scenario, driver, base)
            return scenario['name'], problems
        name, function = SWIFT_CHECKS[index]
        function(Side(base / 'swift', driver), problems)
        return 'swift: ' + name, problems


def default_jobs():
    # Every Swift step spawns a process per fake tool call (~150 ms each), so the
    # scenarios are I/O-bound; a few workers keep the CI Mac inside its job timeout.
    return max(1, min(4, os.cpu_count() or 1))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--driver', type=Path, help='a built InstallerParityDriver (default: build it)')
    parser.add_argument('-k', dest='only', help='run the scenarios whose name contains this text')
    parser.add_argument('-j', dest='jobs', type=int, default=default_jobs(),
                        help='worker processes (default: min(4, CPUs)); 1 runs everything in this process')
    args = parser.parse_args(argv)
    binary = args.driver or build_driver()
    work = [('scenario', i) for i, s in enumerate(SCENARIOS) if not args.only or args.only in s['name']]
    work += [('check', i) for i, c in enumerate(SWIFT_CHECKS) if not args.only or args.only in c[0]]
    failures = 0

    def report(label, problems):
        print(('ok    ' if not problems else 'FAIL  ') + label, flush=True)
        for problem in problems:
            print('      ' + problem.replace('\n', '\n      '), flush=True)
        return bool(problems)

    if args.jobs <= 1:
        for kind, index in work:
            failures += report(*run_one(kind, index, binary))
    else:
        with concurrent.futures.ProcessPoolExecutor(max_workers=args.jobs) as pool:
            futures = [pool.submit(run_one, kind, index, binary) for kind, index in work]
            for future in futures:  # in order, so the log reads like a serial run
                failures += report(*future.result())
    print(f'{len(work) - failures} of {len(work)} parity scenarios and Swift checks passed', flush=True)
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
