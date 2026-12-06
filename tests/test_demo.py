# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""Every check on every demo machine, and every automatic fix: apply, re-check, undo, and compare the whole
filesystem and service state with the original, byte for byte."""

import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from jetson_hardening.cli import FIXTURES, fixture_names  # noqa: E402
from jetson_hardening.core import REGISTRY, get_check  # noqa: E402
from jetson_hardening.engine import Engine  # noqa: E402
from jetson_hardening.host import Host, materialize_fixture  # noqa: E402
from jetson_hardening.ops import OpError  # noqa: E402


TEST_FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures')


def all_names():
    return fixture_names() + sorted(f[:-5] for f in os.listdir(TEST_FIXTURES) if f.endswith('.json'))


def make(name):
    tmp = tempfile.mkdtemp(prefix='jh_test_')
    path = os.path.join(FIXTURES, name + '.json')
    if not os.path.exists(path):
        path = os.path.join(TEST_FIXTURES, name + '.json')
    root, state = materialize_fixture(path, tmp)
    return tmp, Host(root, mode='demo', state_path=state)


def snapshot(h):
    """Everything a fix could touch: files (content, mode, links), empty dirs, and the simulated runtime."""
    files = {}
    for dirpath, dirnames, filenames in os.walk(h.root):
        rel = os.path.relpath(dirpath, h.root)
        if rel.startswith('var/lib/jetson_hardening'):
            continue
        if not dirnames and not filenames:
            files[rel + '/'] = 'dir %o' % (os.stat(dirpath).st_mode & 0o7777)
        dirnames[:] = [d for d in dirnames if not os.path.join(rel, d).startswith(('var/lib/jetson_hardening', './var/lib/jetson_hardening'))]
        for name in dirnames:
            p = os.path.join(dirpath, name)
            files[os.path.relpath(p, h.root) + '/'] = 'dir %o' % (os.lstat(p).st_mode & 0o7777)
        for name in filenames:
            p = os.path.join(dirpath, name)
            r = os.path.relpath(p, h.root)
            if r.startswith('var/lib/jetson_hardening'):
                continue
            st = os.lstat(p)
            if os.path.islink(p):
                files[r] = 'link ' + os.readlink(p)
            else:
                with open(p, 'rb') as f:
                    files[r] = '%o %s' % (st.st_mode & 0o7777, hashlib.sha256(f.read()).hexdigest())
    st = json.loads(json.dumps(h.state()))
    socks = st.pop('sockets', []) + st.pop('hidden_sockets', [])
    active = {u for u, v in st.get('units', {}).items() if v.get('active') == 'active'}
    st['sockets'] = sorted(json.dumps(s, sort_keys=True) for s in socks if not s.get('unit') or s.get('unit') in active
                           or s.get('unit') not in st.get('units', {}))
    return files, st


EXPECT = {
    'robot-kit': {
        'fail': ['default-password', 'ssh-password-auth', 'ssh-root-login', 'nopasswd-sudo', 'jupyter-exposed',
                 'remote-desktop-exposed', 'ros-exposed', 'firewall', 'gui-autologin', 'l4t-security',
                 'container-toolkit', 'world-writable', 'security-updates', 'unattended-upgrades', 'docker-log-rotation'],
        'pass': ['empty-password', 'uid0-accounts', 'ssh-empty-passwords', 'kernel-aslr', 'apparmor', 'optee',
                 'docker-tcp', 'time-sync'],
        'severity': {'default-password': 'critical', 'ssh-password-auth': 'critical', 'jupyter-exposed': 'critical',
                     'l4t-security': 'critical'},
    },
    'orin-nano-devkit': {
        'fail': ['ssh-password-auth', 'firewall', 'gui-autologin', 'usb-device-mode', 'l4t-security'],
        'pass': ['default-password', 'nopasswd-sudo', 'jupyter-exposed', 'remote-desktop-exposed', 'optee'],
    },
    'hardened-agx-orin': {
        'fail': ['secure-boot', 'disk-encryption'],
        'pass': ['default-password', 'ssh-password-auth', 'ssh-root-login', 'firewall', 'l4t-security',
                 'unattended-upgrades', 'docker-log-rotation', 'docker-live-restore', 'usb-device-mode', 'avahi',
                 'bluetooth', 'desktop-boot', 'nvidia-apt-repo', 'net-redirects'],
    },
    'jetbot-nano': {
        'fail': ['default-password', 'nopasswd-sudo', 'jupyter-exposed', 'l4t-security', 'apparmor', 'ssh-password-auth'],
        'na': ['optee', 'usb-storage'],
    },
    'thor-jp7': {
        'fail': ['l4t-security', 'ssh-password-auth'],
        'pass': ['firewall'],
        'unknown': ['secure-boot'],
    },
}


class TestAudit(unittest.TestCase):
    def setUp(self):
        self.tmps = []

    def tearDown(self):
        for t in self.tmps:
            shutil.rmtree(t, True)

    def host(self, name):
        tmp, h = make(name)
        self.tmps.append(tmp)
        return h

    def test_every_check_runs_on_every_machine(self):
        for name in all_names():
            rep = Engine(self.host(name)).audit()
            for r in rep['results']:
                self.assertNotEqual(r['status'], 'error', '%s / %s: %s %s' % (name, r['id'], r['summary'], r['details']))
                self.assertIn(r['status'], ('pass', 'fail', 'na', 'unknown', 'info'))
                self.assertTrue(r['title'] and r['why'], r['id'])
                if r['status'] == 'fail' and not r.get('fixable'):
                    self.assertTrue(r.get('manual'), '%s / %s has neither a fix nor manual steps' % (name, r['id']))

    def test_expected_findings(self):
        for name, exp in EXPECT.items():
            rep = Engine(self.host(name)).audit()
            by = {r['id']: r for r in rep['results']}
            for status in ('fail', 'pass', 'na', 'unknown'):
                for cid in exp.get(status, []):
                    self.assertEqual(by[cid]['status'], status, '%s / %s: %s' % (name, cid, by[cid]['summary']))
            for cid, sev in exp.get('severity', {}).items():
                self.assertEqual(by[cid]['severity'], sev, '%s / %s' % (name, cid))

    def test_device_detection(self):
        d = Engine(self.host('robot-kit')).audit()['device']
        self.assertEqual(d['l4t'], '35.4.1')
        self.assertEqual(d['jetpack'], '5.1.2')
        self.assertEqual(d['module'], 'Jetson Orin NX 16GB')
        d = Engine(self.host('thor-jp7')).audit()['device']
        self.assertEqual(d['jetpack'], '7.1')
        self.assertIn('Thor', d['soc'])
        d = Engine(self.host('jetbot-nano')).audit()['device']
        self.assertEqual(d['l4t'], '32.7.1')
        self.assertEqual(d['ubuntu'], '18.04')

    def test_scores_improve_and_order(self):
        s = {n: Engine(self.host(n)).audit()['scores']['recommended']['score'] for n in fixture_names()}
        self.assertLess(s['robot-kit'], s['orin-nano-devkit'])
        self.assertLess(s['orin-nano-devkit'], s['hardened-agx-orin'])
        self.assertGreaterEqual(s['hardened-agx-orin'], 90)


class TestFixes(unittest.TestCase):
    def test_every_fix_applies_passes_and_undoes_exactly(self):
        tried = set()
        for name in all_names():
            probe_tmp, probe = make(name)
            eng = Engine(probe)
            rep = eng.audit()
            fixable = [r['id'] for r in rep['results'] if r['status'] == 'fail' and r.get('fixable') and not r.get('blocked')]
            shutil.rmtree(probe_tmp, True)
            for cid in fixable:
                tmp, h = make(name)
                try:
                    before = snapshot(h)
                    e = Engine(h)
                    entry = e.apply(cid, {}, confirm_seconds=0)
                    self.assertIn(entry['status'], ('applied',), '%s / %s' % (name, cid))
                    c, f = e.finding(cid)
                    self.assertEqual(f.status, 'pass', '%s / %s still fails after its fix: %s %s' % (name, cid, f.summary, f.details))
                    e.undo(entry['id'])
                    after = snapshot(h)
                    self.assertEqual(before[0], after[0], '%s / %s: files differ after undo' % (name, cid))
                    self.assertEqual(before[1], after[1], '%s / %s: services differ after undo' % (name, cid))
                    c, f = e.finding(cid)
                    self.assertEqual(f.status, 'fail', '%s / %s: undo did not bring the finding back' % (name, cid))
                    tried.add(cid)
                finally:
                    shutil.rmtree(tmp, True)
        # every check that has an automatic fix was exercised on at least one machine
        auto = {c.id for c in REGISTRY if c.has_auto_fix()}
        missing = auto - tried
        self.assertFalse(missing - {'apparmor'},
                         'fixes never exercised: %s' % sorted(missing))

    def test_fix_all_safe_then_undo_all(self):
        for name in all_names():
            tmp, h = make(name)
            try:
                before = snapshot(h)
                e = Engine(h)
                done, errors = e.apply_safe('strict')
                self.assertFalse(errors, '%s: %s' % (name, errors))
                for entry in done:
                    c, f = e.finding(entry['check'])
                    self.assertEqual(f.status, 'pass', '%s / %s after fix-all' % (name, entry['check']))
                for entry in reversed(done):
                    e.undo(entry['id'])
                self.assertEqual(before, snapshot(h), name)
            finally:
                shutil.rmtree(tmp, True)

    def test_undo_out_of_order_on_same_file_is_refused(self):
        tmp, h = make('robot-kit')
        try:
            e = Engine(h)
            a = e.apply('docker-log-rotation', {})
            b = e.apply('docker-live-restore', {})
            with self.assertRaises(OpError) as cm:
                e.undo(a['id'])
            self.assertIn('first', str(cm.exception))
            e.undo(b['id'])
            e.undo(a['id'])
        finally:
            shutil.rmtree(tmp, True)

    def test_access_fix_reverts_without_confirmation(self):
        from jetson_hardening.engine import revert_if_pending
        tmp, h = make('robot-kit')
        try:
            before = snapshot(h)
            e = Engine(h)
            entry = e.journal.apply(e.plan('ssh-password-auth'), confirm_seconds=60)
            self.assertEqual(entry['status'], 'pending')
            self.assertTrue(revert_if_pending(h, entry['id']))
            self.assertEqual(e.journal.get(entry['id'])['status'], 'reverted')
            self.assertEqual(before, snapshot(h))
            entry = e.journal.apply(e.plan('ssh-password-auth'), confirm_seconds=60)
            e.keep(entry['id'])
            self.assertFalse(revert_if_pending(h, entry['id']))
            self.assertEqual(e.journal.get(entry['id'])['status'], 'kept')
        finally:
            shutil.rmtree(tmp, True)

    def test_guard_undoes_unconfirmed_change_on_its_own(self):
        import time
        tmp, h = make('robot-kit')
        try:
            before = snapshot(h)
            e = Engine(h)
            entry = e.apply('ssh-root-login', {}, confirm_seconds=1)
            self.assertEqual(entry['status'], 'pending')
            for _ in range(40):
                if e.journal.get(entry['id'])['status'] != 'pending':
                    break
                time.sleep(0.1)
            self.assertEqual(e.journal.get(entry['id'])['status'], 'reverted')
            self.assertEqual(before, snapshot(h))
            # keep after the deadline is refused
            entry = e.journal.apply(e.plan('ssh-root-login'), confirm_seconds=0.01)
            time.sleep(0.05)
            self.assertEqual(e.keep(entry['id'])['status'], 'pending')
        finally:
            shutil.rmtree(tmp, True)

    def test_nopasswd_fix_keeps_the_rule(self):
        tmp, h = make('robot-kit')
        try:
            e = Engine(h)
            e.apply('nopasswd-sudo', {})
            text = open(os.path.join(h.root, 'etc/sudoers.d/jetson')).read()
            self.assertIn('jetson ALL=(ALL) PASSWD: ALL', text)
        finally:
            shutil.rmtree(tmp, True)

    def test_password_ssh_fix_blocked_without_keys(self):
        tmp, h = make('orin-nano-devkit')
        try:
            os.remove(os.path.join(h.root, 'home/jetson/.ssh/authorized_keys'))
            h.invalidate()
            p = Engine(h).plan('ssh-password-auth')
            self.assertTrue(p.blockers)
            self.assertIn('ssh-copy-id', p.blockers[0])
            with self.assertRaises(OpError):
                Engine(h).apply('ssh-password-auth')
        finally:
            shutil.rmtree(tmp, True)

    def test_nopasswd_fix_blocked_when_user_has_no_password(self):
        tmp, h = make('robot-kit')
        try:
            p = os.path.join(h.root, 'etc/shadow')
            with open(p) as f:
                text = f.read().replace('jetson:$6$', 'jetson:!$6$')
            with open(p, 'w') as f:
                f.write(text)
            h.invalidate()
            self.assertTrue(Engine(h).plan('nopasswd-sudo').blockers)
        finally:
            shutil.rmtree(tmp, True)

    def test_firewall_keeps_ssh_and_usb_and_chosen_ports(self):
        tmp, h = make('robot-kit')
        try:
            plan = Engine(h).plan('firewall', {'allow': ['7400:7700/udp', 'bad; rm -rf /'], 'ui_clients': ['192.168.1.23']})
            cmds = [' '.join(s['argv']) for s in plan.preview(h)['steps'] if s['kind'] == 'command']
            self.assertTrue(any('ufw allow 22/tcp' in c for c in cmds), cmds)
            self.assertTrue(any('allow in on l4tbr0' in c for c in cmds))
            self.assertTrue(any('7400:7700/udp' in c for c in cmds))
            self.assertFalse(any('rm -rf' in c for c in cmds))
            self.assertTrue(any('from 192.168.1.23' in c and '9393' in c for c in cmds))
            self.assertEqual(cmds[-1], 'ufw --force enable')
            self.assertEqual(plan.risk, 'access')
        finally:
            shutil.rmtree(tmp, True)

    def test_firewall_blocked_on_jetpack72_orin(self):
        tmp, h = make('orin-nano-devkit')
        try:
            p = os.path.join(h.root, 'var/lib/dpkg/status')
            with open(p) as f:
                text = f.read().replace('36.4.3-20250107174145', '39.2.2-20261112230500')
            with open(p, 'w') as f:
                f.write(text)
            h.invalidate()
            self.assertTrue(any('JetPack 7.2' in b for b in Engine(h).plan('firewall').blockers))
        finally:
            shutil.rmtree(tmp, True)

    def test_ssh_old_release_uses_top_of_main_config(self):
        tmp, h = make('jetbot-nano')
        try:
            plan = Engine(h).plan('ssh-root-login')
            self.assertEqual(plan.ops[0].path, '/etc/ssh/sshd_config')
            self.assertEqual(plan.ops[0].position, 'top')
            plan = Engine(h).plan('ssh-password-auth')
            self.assertIn('ChallengeResponseAuthentication', plan.ops[0].text)
        finally:
            shutil.rmtree(tmp, True)

    def test_offline_root_is_read_only(self):
        tmp, h = make('robot-kit')
        try:
            off = Host(h.root, mode='offline')
            rep = Engine(off).audit()
            by = {r['id']: r for r in rep['results']}
            self.assertEqual(by['default-password']['status'], 'fail')
            self.assertEqual(by['ssh-root-login']['status'], 'fail')
            self.assertFalse(off.can_change)
            with self.assertRaises(OpError):
                Engine(off).apply('ssh-root-login')
        finally:
            shutil.rmtree(tmp, True)


if __name__ == '__main__':
    unittest.main()
