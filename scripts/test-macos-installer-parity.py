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

  test-macos-installer-parity.py [--driver PATH]   (default: builds it with swift build)

No root, no real account, no launchd: everything is under the temporary roots.
"""
import argparse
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
    def python(self, command, version, ids):
        argv = [command]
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
    def swift(self, verb, version):
        # The pkg places the provider bundle of its version at provider/<V> (§3.6).
        target = self.host.root / PKG_PROVIDER / version
        if not target.exists():
            shutil.copytree(self.bundle(version), target, symlinks=True)
        result = subprocess.run([str(self.driver), str(self.host.root), str(self.host.tools), version, PROVIDER_UUID, verb, '501'],
                                capture_output=True, text=True, timeout=300)
        refusal = next((line for line in result.stderr.splitlines() if line.startswith('refused ')), '')
        return (0 if result.returncode == 0 else 2), refusal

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


SWIFT_VERBS = {'install': 'provider.setup', 'upgrade': 'postinstall', 'start': 'service.start', 'stop': 'service.stop'}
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
]


def driver(side, verb, version='0.5.4', uid='501'):
    """Runs one Swift verb on a side; returns (exit code, stdout JSON or None, refusal line)."""
    target = side.host.root / PKG_PROVIDER / version
    if not target.exists():
        shutil.copytree(side.bundle(version), target, symlinks=True)
    result = subprocess.run([str(side.driver), str(side.host.root), str(side.host.tools), version, PROVIDER_UUID, verb, uid],
                            capture_output=True, text=True, timeout=300)
    body = json.loads(result.stdout) if result.returncode == 0 and result.stdout.strip() else None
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


SWIFT_CHECKS = [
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
    command, version, which = step
    if which == 'py' or engine == 'py':
        return side.python(command, version, ids)
    return side.swift(SWIFT_VERBS[command], version)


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
        if not last and (code_a != 0 or code_b != 0):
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
    if expect == 'refused' and not problems and code_a == 0:
        problems.append('expected a refusal on both sides; both succeeded')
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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--driver', type=Path, help='a built InstallerParityDriver (default: build it)')
    parser.add_argument('-k', dest='only', help='run the scenarios whose name contains this text')
    args = parser.parse_args(argv)
    binary = args.driver or build_driver()
    failures = 0
    selected = [s for s in SCENARIOS if not args.only or args.only in s['name']]
    for scenario in selected:
        with tempfile.TemporaryDirectory() as base:
            problems = run_scenario(scenario, binary, Path(os.path.realpath(base)))
        print(('ok    ' if not problems else 'FAIL  ') + scenario['name'])
        for problem in problems:
            print('      ' + problem.replace('\n', '\n      '))
        failures += bool(problems)
    checks = [c for c in SWIFT_CHECKS if not args.only or args.only in c[0]]
    for name, function in checks:
        problems = []
        with tempfile.TemporaryDirectory() as base:
            function(Side(Path(os.path.realpath(base)) / 'swift', binary), problems)
        print(('ok    ' if not problems else 'FAIL  ') + 'swift: ' + name)
        for problem in problems:
            print('      ' + problem.replace('\n', '\n      '))
        failures += bool(problems)
    print(f'{len(selected) + len(checks) - failures} of {len(selected) + len(checks)} parity scenarios and Swift checks passed')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
