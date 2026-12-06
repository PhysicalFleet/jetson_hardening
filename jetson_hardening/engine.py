# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""Audit, plan, apply and undo: the API used by the CLI and the web UI."""

import os
import re
import socket
import subprocess
import sys
import time

from . import __version__
from . import checks  # noqa: F401  (registers every check)
from .core import REGISTRY, PROFILES, PROFILE_LABELS, PROFILE_HELP, get_check, evaluate, result_dict, score, \
    profile_includes, run_check
from .ops import Journal, OpError
from .jetson import device_info

CONFIRM_SECONDS = 90


class Engine:
    def __init__(self, host):
        self.h = host
        self.journal = Journal(host)
        self._findings = {}
        self.last_audit = None

    # -- audit ---------------------------------------------------------------
    def audit(self, profile='recommended', with_plans=True, ui_context=None):
        h = self.h
        h.invalidate()
        dev = device_info(h)
        t0 = time.time()
        self._findings = evaluate(h)
        results = []
        for c in REGISTRY:
            f = self._findings[c.id]
            if c.jetson_only and not dev['is_jetson'] and f.status != 'pass':
                f.status, f.summary = 'na', 'Only applies to NVIDIA Jetson.'
            r = result_dict(h, c, f, with_plan=with_plans)
            if f.status == 'fail' and with_plans and ui_context:
                self._plan_with_context(c, f, r, ui_context)
            results.append(r)
        scores = {p: score(results, p) for p in PROFILES}
        self.last_audit = time.time()
        return {
            'tool': 'jetson_hardening', 'version': __version__, 'time': time.time(),
            'elapsed': round(time.time() - t0, 2), 'mode': h.mode, 'can_change': h.can_change,
            'device': dev, 'profile': profile, 'profiles': [
                {'id': p, 'label': PROFILE_LABELS[p], 'help': PROFILE_HELP[p]} for p in PROFILES],
            'scores': scores, 'results': results,
            'history': self.history(),
        }

    def _plan_with_context(self, c, f, r, ctx):
        try:
            plan = c.plan(self.h, f, dict(ctx))
        except Exception:
            return
        if plan is not None:
            r['plan'] = plan.preview(self.h)
            r['blocked'] = bool(plan.blockers)
        if hasattr(c, 'options'):
            try:
                r['options'] = c.options(self.h, f)
            except Exception:
                pass

    def finding(self, check_id):
        c = get_check(check_id)
        if c is None:
            raise OpError('Unknown check: %s' % check_id)
        self.h.invalidate()
        f = run_check(self.h, c)
        self._findings[check_id] = f
        return c, f

    def plan(self, check_id, options=None):
        c, f = self.finding(check_id)
        if f.status != 'fail':
            raise OpError('%s: nothing to fix (%s).' % (check_id, f.status))
        plan = c.plan(self.h, f, options or {})
        if plan is None:
            raise OpError('%s has no automatic fix. Do it by hand:\n%s' % (check_id, c.manual(self.h, f)))
        return plan

    def safe_plans(self, profile):
        """Plans for every failing check in the profile whose fix is safe and not blocked."""
        out = []
        self.h.invalidate()
        for c in REGISTRY:
            if not profile_includes(profile, c.profile):
                continue
            f = run_check(self.h, c)
            if f.status != 'fail':
                continue
            try:
                p = c.plan(self.h, f, {})
            except Exception:
                continue
            if p is not None and p.risk == 'safe' and not p.blockers and p.ops:
                out.append(p)
        return out

    # -- apply ---------------------------------------------------------------
    def apply(self, check_id, options=None, by='cli', confirm_seconds=None):
        plan = self.plan(check_id, options)
        if plan.blockers:
            raise OpError('Not applied: ' + ' '.join(plan.blockers))
        if not plan.ops:
            raise OpError('Nothing to do.')
        secs = confirm_seconds if confirm_seconds is not None else (CONFIRM_SECONDS if plan.confirm else None)
        on_start = (lambda cid: start_revert_guard(self.h, cid)) if secs else None
        entry = self.journal.apply(plan, by=by, confirm_seconds=secs, on_start=on_start)
        c, f = self.finding(check_id)
        entry['after_status'] = f.status
        return entry

    def apply_safe(self, profile, by='cli', only=None):
        """Apply every safe fix. Each plan is made again right before it runs, so fixes that touch the
        same file (for example two daemon.json settings) build on each other instead of overwriting."""
        done, errors = [], []
        for first in self.safe_plans(profile):
            cid = first.check_id
            if only and cid not in only:
                continue
            try:
                c, f = self.finding(cid)
                if f.status != 'fail':
                    continue
                p = c.plan(self.h, f, {})
                if p is None or p.risk != 'safe' or p.blockers:
                    continue
                done.append(self.journal.apply(p, by=by))
            except OpError as e:
                errors.append({'check': cid, 'error': str(e)})
        return done, errors

    def undo(self, change_id, force=False):
        e = self.journal.undo(change_id, force=force)
        remove_boot_revert(self.h)
        return e

    def keep(self, change_id):
        e = self.journal.keep(change_id)
        remove_boot_revert(self.h)
        return e

    def history(self):
        out = []
        for e in reversed(self.journal.load()):
            out.append({k: e.get(k) for k in ('id', 'check', 'title', 'summary', 'applied_at', 'by', 'status',
                                               'risk', 'confirm_deadline', 'undone_at', 'error', 'undo_errors')})
        return out


BOOT_UNIT = '/etc/systemd/system/jetson-hardening-revert.service'
APPLY_TIMEOUT = 30 * 60


def start_revert_guard(h, change_id):
    """Watch a change that could cut remote access and undo it unless it is confirmed in time.

    The guard starts before the first operation and survives this process dying, the SSH session ending
    (systemd-run puts it in its own unit, outside the login session) and a reboot (a boot-time unit undoes
    unconfirmed changes before sshd starts). In demo mode a thread does the same.
    """
    if h.mode == 'demo':
        import threading

        def watch():
            revert_guard_main(h, change_id, poll=0.5)
        threading.Thread(target=watch, daemon=True).start()
        return
    install_boot_revert(h)
    run_py = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'run.py')
    argv = [sys.executable, '-I', '-B', run_py, '_revert-guard', change_id]
    if h.which('systemd-run') and os.path.isdir('/run/systemd/system'):
        unit = 'jetson-hardening-revert-%s' % re.sub(r'[^A-Za-z0-9]', '', change_id)[-24:]
        rc, out, err = h.run(['systemd-run', '--quiet', '--collect', '--unit', unit,
                              '--description', 'jetson_hardening: undo an unconfirmed change'] + argv)
        if rc == 0:
            return
    try:
        subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True, close_fds=True)
    except OSError as e:
        raise OpError('Could not start the automatic undo, so nothing was changed: %s' % e)


def install_boot_revert(h):
    """A unit that undoes unconfirmed changes at boot, before sshd and ufw start. Removed when none are left."""
    if h.mode != 'live' or not os.path.isdir('/etc/systemd/system'):
        return
    run_py = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'run.py')
    text = ('# Added by jetson_hardening while an SSH or firewall change waits for confirmation.\n'
            '# It undoes that change if the machine restarts first. Removed again automatically.\n'
            '[Unit]\nDescription=jetson_hardening: undo unconfirmed changes after a restart\n'
            'DefaultDependencies=no\nAfter=local-fs.target\nBefore=ssh.service sshd.service ufw.service network-pre.target\n'
            '[Service]\nType=oneshot\nExecStart=%s -I -B %s _revert-pending\n'
            '[Install]\nWantedBy=multi-user.target\n' % (sys.executable, run_py))
    try:
        if h.read(BOOT_UNIT) != text:
            h.write(BOOT_UNIT, text, mode=0o644)
            h.run(['systemctl', 'daemon-reload'])
        h.run(['systemctl', 'enable', '--quiet', os.path.basename(BOOT_UNIT)])
    except OSError:
        pass


def remove_boot_revert(h):
    if h.mode != 'live' or not h.exists(BOOT_UNIT):
        return
    if Journal(h).unconfirmed():
        return
    h.run(['systemctl', 'disable', '--quiet', os.path.basename(BOOT_UNIT)])
    h.remove(BOOT_UNIT)
    h.run(['systemctl', 'daemon-reload'])


def revert_if_pending(h, change_id, now=None):
    """Undo a change that was not confirmed by its deadline. Returns True if it was undone."""
    j = Journal(h)
    e = j.get(change_id)
    if not e or e['status'] not in ('pending', 'applying'):
        return False
    try:
        j.undo(change_id, force=True, status='reverted')
    except OpError:
        pass
    remove_boot_revert(h)
    return True


def revert_guard_main(h, change_id, seconds=None, poll=1.0):
    """Wait while the change is applying, then for its deadline; undo it unless it was kept or undone."""
    j = Journal(h)
    started = time.time()
    while True:
        e = j.get(change_id)
        if not e or e['status'] not in ('pending', 'applying'):
            remove_boot_revert(h)
            return 0
        if e['status'] == 'applying':
            if time.time() - started > APPLY_TIMEOUT:
                break  # the process applying it died: put things back
        elif time.time() >= e.get('confirm_deadline', 0):
            break
        time.sleep(poll)
    revert_if_pending(h, change_id)
    return 0


def revert_all_unconfirmed(h, reason='boot'):
    """At boot (or when the tool starts): undo every change still waiting for a confirmation that can't come."""
    done = []
    for e in Journal(h).unconfirmed():
        if reason == 'boot' or (e['status'] == 'pending' and time.time() >= e.get('confirm_deadline', 0)):
            if revert_if_pending(h, e['id']):
                done.append(e['id'])
    remove_boot_revert(h)
    return done


def local_addresses():
    addrs = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('10.255.255.255', 1))
        addrs.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            addrs.add(info[4][0])
    except OSError:
        pass
    return sorted(a for a in addrs if not a.startswith('127.'))
