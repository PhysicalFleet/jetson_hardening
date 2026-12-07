# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""Runs INSIDE a disposable systemd container (see run_container_tests.sh), as root, on the real system.

For every check with an automatic fix: snapshot the system, apply the fix for real, check it now passes,
undo it, and compare the snapshot. SSH fixes are also checked by logging in for real: key logins must keep
working, and password logins must stop. Never run this on a machine you care about.
"""

import hashlib
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, '/src')
os.environ['PYTHONDONTWRITEBYTECODE'] = '1'

from jetson_hardening.engine import Engine  # noqa: E402
from jetson_hardening.host import Host  # noqa: E402
from jetson_hardening.core import REGISTRY  # noqa: E402

# Things a container cannot do, so their fixes can't take effect here (they are still applied and undone).
CONTAINER_LIMITS = {
    'time-sync': 'systemd-timesyncd refuses to start in containers (ConditionVirtualization)',
    'auditd': 'the kernel audit subsystem is not available in containers',
    'apparmor': 'no AppArmor in the container kernel',
}
SYSCTL_KEYS = sorted({k for c in REGISTRY for k in getattr(c, 'values', {})})
UNITS = ['ssh.service', 'ufw.service', 'jupyter.service', 'x11vnc.service', 'nv-l4t-usb-device-mode.service',
         'avahi-daemon.service', 'avahi-daemon.socket', 'systemd-timesyncd.service', 'auditd.service']


def sh(*argv, timeout=60):
    p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def settled(unit, timeout=15):
    """A unit's state once it stopped changing (a reload shows as "activating"/"reloading" for a moment)."""
    end = time.time() + timeout
    while True:
        st = sh('systemctl', 'is-active', unit)[1].strip()
        if st not in ('activating', 'reloading', 'deactivating', 'refreshing') or time.time() > end:
            return st
        time.sleep(0.5)


def snapshot():
    files = {}
    for top in ('/etc', '/home', '/opt', '/root/.ssh'):
        for dp, dn, fn in os.walk(top):
            for name in dn + fn:
                p = os.path.join(dp, name)
                if p.endswith('-') and dp == '/etc' or name in ('.pwd.lock', 'ld.so.cache') or '/__pycache__' in p or '/.cache' in p:
                    continue
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if os.path.islink(p):
                    files[p] = 'L ' + os.readlink(p)
                elif os.path.isdir(p):
                    files[p] = 'D %o %d %d' % (st.st_mode & 0o7777, st.st_uid, st.st_gid)
                else:
                    with open(p, 'rb') as f:
                        files[p] = 'F %o %d %d %s' % (st.st_mode & 0o7777, st.st_uid, st.st_gid,
                                                      hashlib.sha256(f.read()).hexdigest()[:16])
    pk = sorted(l.split()[1] for l in sh('dpkg', '-l')[1].splitlines() if l.startswith('ii '))
    unit_files = sh('systemctl', 'list-unit-files', '--no-legend', '--no-pager')[1]
    active = {u: settled(u) for u in UNITS}
    sysctl = {}
    for k in SYSCTL_KEYS:
        try:
            with open('/proc/sys/' + k.replace('.', '/')) as f:
                sysctl[k] = f.read().strip()
        except OSError:
            pass
    return {'files': files, 'packages': pk, 'unit_files': unit_files, 'active': active, 'sysctl': sysctl,
            'ufw': sh('ufw', 'status', 'verbose')[1], 'target': sh('systemctl', 'get-default')[1].strip()}


def diff(a, b):
    out = []
    for k in a:
        if a[k] != b[k]:
            if isinstance(a[k], dict):
                for kk in sorted(set(a[k]) | set(b[k])):
                    if a[k].get(kk) != b[k].get(kk):
                        out.append('%s %s: %s -> %s' % (k, kk, a[k].get(kk), b[k].get(kk)))
            elif isinstance(a[k], list):
                out.append('%s: +%s -%s' % (k, sorted(set(b[k]) - set(a[k])), sorted(set(a[k]) - set(b[k]))))
            else:
                out.append('%s changed' % k)
    return out


def auth_methods(user):
    """The methods sshd offers this user: e.g. ['publickey', 'password']."""
    rc, out, err = sh('ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no', '-o', 'UserKnownHostsFile=/dev/null',
                      '-o', 'PubkeyAuthentication=no', '-o', 'PreferredAuthentications=none,password', '-o', 'NumberOfPasswordPrompts=0',
                      user + '@127.0.0.1', 'true', timeout=20)
    import re
    m = re.search(r'Permission denied \(([^)]*)\)', err)
    return m.group(1).split(',') if m else ['?' + err.strip()[-80:]]


def key_login(user):
    rc, out, err = sh('ssh', '-i', '/root/testkey', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no',
                      '-o', 'UserKnownHostsFile=/dev/null', user + '@127.0.0.1', 'true', timeout=20)
    return rc == 0


def roundtrip():
    h = Host('/', mode='live')
    e = Engine(h)
    rep = e.audit(profile='strict')
    print('Audit: score %(score)s (strict)' % rep['scores']['strict'], flush=True)
    for r in rep['results']:
        if r['status'] == 'error':
            print('  ERROR in check %s: %s %s' % (r['id'], r['summary'], r['details']))
    fixable = [r['id'] for r in rep['results'] if r['status'] == 'fail' and r.get('fixable')]
    only = sys.argv[2:]
    if only:
        fixable = [c for c in fixable if c in only]
    blocked = [r['id'] for r in rep['results'] if r['status'] == 'fail' and r.get('fixable') and r.get('blocked')]
    results = {}
    for cid in fixable:
        if cid in blocked:
            results[cid] = 'blocked (expected for this setup)'
            continue
        before = snapshot()
        pre = {}
        if cid.startswith('ssh-'):
            pre = {'jetson_methods': auth_methods('jetson'), 'jetson_key': key_login('jetson'), 'root_key': key_login('root')}
        try:
            entry = e.apply(cid, {}, confirm_seconds=0)
        except Exception as ex:
            d = diff(before, snapshot())
            if cid in CONTAINER_LIMITS and not d:
                results[cid] = 'refused here (%s); rolled back, system identical' % CONTAINER_LIMITS[cid]
            else:
                results[cid] = 'APPLY FAILED: %s%s' % (str(ex)[:200], (' | NOT ROLLED BACK: ' + '; '.join(d[:5])) if d else '')
            print('  %-28s %s' % (cid, results[cid]), flush=True)
            continue
        c, f = e.finding(cid)
        note = []
        if f.status != 'pass':
            if cid in CONTAINER_LIMITS:
                note.append('applied; cannot take effect here: ' + CONTAINER_LIMITS[cid])
            else:
                note.append('STILL FAILS AFTER FIX: %s' % f.summary)
        if cid.startswith('ssh-'):
            post = {'jetson_methods': auth_methods('jetson'), 'jetson_key': key_login('jetson'), 'root_key': key_login('root')}
            if not post['jetson_key']:
                note.append('LOCKOUT: key login for jetson broke')
            if cid == 'ssh-password-auth':
                if 'password' not in pre['jetson_methods'] or 'password' in post['jetson_methods']:
                    note.append('PASSWORD LOGIN NOT TURNED OFF: %s -> %s' % (pre['jetson_methods'], post['jetson_methods']))
                else:
                    note.append('verified: sshd offered %s, now %s; key login still works' % (
                        ','.join(pre['jetson_methods']), ','.join(post['jetson_methods'])))
            if cid == 'ssh-root-login':
                if not pre['root_key'] or post['root_key']:
                    note.append('ROOT LOGIN NOT BLOCKED: %s -> %s' % (pre['root_key'], post['root_key']))
                else:
                    note.append('verified: root key login refused, jetson key login works')
        try:
            e.undo(entry['id'])
        except Exception as ex:
            note.append('UNDO FAILED: %s' % ex)
        after = snapshot()
        d = diff(before, after)
        if d:
            note.append('NOT RESTORED: ' + '; '.join(d[:6]))
        if cid.startswith('ssh-') and not key_login('jetson'):
            note.append('LOCKOUT AFTER UNDO')
        results[cid] = ' | '.join(note) or 'ok: applied, passes, undone, system identical'
        print('  %-28s %s' % (cid, results[cid]), flush=True)
    bad = {k: v for k, v in results.items() if any(w in v for w in ('FAILED', 'STILL FAILS', 'LOCKOUT', 'NOT ', 'ERROR'))}
    print(json.dumps({'tested': len(results), 'problems': bad}, indent=1))
    return 1 if bad else 0


def guard():
    """An SSH change that nobody confirms is undone by the detached guard process, on its own."""
    h = Host('/', mode='live')
    e = Engine(h)
    before = snapshot()
    entry = e.apply('ssh-password-auth', {}, confirm_seconds=6)
    assert entry['status'] == 'pending', entry
    assert 'password' not in auth_methods('jetson'), 'fix not active'
    time.sleep(10)
    st = e.journal.get(entry['id'])['status']
    d = diff(before, snapshot())
    ok = st == 'reverted' and not d and 'password' in auth_methods('jetson') and key_login('jetson')
    print('guard: status=%s restored=%s password-login-back=%s key-login=%s' % (
        st, not d, 'password' in auth_methods('jetson'), key_login('jetson')))
    return 0 if ok else 1


def boot():
    """The machine restarts before anyone confirms: the boot unit undoes the change."""
    h = Host('/', mode='live')
    e = Engine(h)
    before = snapshot()
    entry = e.apply('ssh-password-auth', {}, confirm_seconds=600)
    unit_ok = os.path.exists('/etc/systemd/system/jetson-hardening-revert.service') and \
        sh('systemctl', 'is-enabled', 'jetson-hardening-revert.service')[1].strip() == 'enabled'
    guard_units = [l.split()[0] for l in sh('systemctl', 'list-units', '--no-legend', '--plain', 'jetson-hardening-revert-*')[1].splitlines() if l.strip()]
    for u in guard_units:
        sh('systemctl', 'stop', u)  # what a reboot does to the guard
    rc, out, err = sh('python3', '-I', '-B', '/src/run.py', '_revert-pending')
    st = e.journal.get(entry['id'])['status']
    d = diff(before, snapshot())
    ok = unit_ok and bool(guard_units) and st == 'reverted' and not d and 'password' in auth_methods('jetson')
    print('boot: boot-unit-installed=%s guard-unit=%s status-after-boot=%s restored=%s %s' % (
        unit_ok, guard_units, st, not d, d[:4]))
    return 0 if ok else 1


def cli():
    """The command line on the real system: audit formats, fix --safe, history, undo all."""
    before = snapshot()
    rc, out, err = sh('python3', '/src/run.py', 'audit', '--json')
    assert rc == 0 and json.loads(out)['results'], err
    rc, out, err = sh('python3', '/src/run.py', 'audit', '--sarif')
    assert json.loads(out)['runs'][0]['results'], 'no SARIF results'
    rc, out, err = sh('python3', '/src/run.py', 'audit', '--fail-on', 'critical')
    assert rc == 1, 'expected --fail-on critical to fail on this machine'
    rc, out, err = sh('python3', '/src/run.py', 'fix', '--safe', '--profile', 'strict', '--yes', timeout=600)
    print(out[-1500:])
    applied = out.count('  applied ')
    rc2, hist, _ = sh('python3', '/src/run.py', 'history')
    rc3, out3, err3 = sh('python3', '/src/run.py', 'undo', 'all', timeout=600)
    print(out3[-800:], err3[-400:])
    d = diff(before, snapshot())
    print('cli: fix --safe applied %d, undo all rc=%d, restored=%s %s' % (applied, rc3, not d, d[:5]))
    return 0 if applied and rc3 == 0 and not d else 1


def fw(action):
    h = Host('/', mode='live')
    e = Engine(h)
    if action == 'apply':
        entry = e.apply('firewall', {'allow': []}, confirm_seconds=0)
        print(entry['id'])
        print(sh('ufw', 'status', 'verbose')[1])
    else:
        last = [x for x in e.journal.active() if x['check'] == 'firewall'][-1]
        e.undo(last['id'])
        print(sh('ufw', 'status')[1])
    return 0


if __name__ == '__main__':
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'roundtrip'
    if cmd == 'snapshot':
        json.dump(snapshot(), open(sys.argv[2], 'w'))
        sys.exit(0)
    if cmd == 'compare':
        a = json.load(open(sys.argv[2]))
        b = snapshot()
        d = diff(a, b)
        print('identical to the start' if not d else 'DIFFERENT: ' + '; '.join(d[:10]))
        sys.exit(1 if d else 0)
    sys.exit({'roundtrip': roundtrip, 'guard': guard, 'cli': cli, 'boot': boot,
              'fw-apply': lambda: fw('apply'), 'fw-undo': lambda: fw('undo')}[cmd]())
