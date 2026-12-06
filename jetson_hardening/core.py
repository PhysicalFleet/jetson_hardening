# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""Checks, findings, fix plans, profiles and the score."""

import time
import traceback

SEVERITIES = ['critical', 'high', 'medium', 'low', 'info']
WEIGHTS = {'critical': 10, 'high': 6, 'medium': 3, 'low': 1, 'info': 0}
PROFILES = ['essentials', 'recommended', 'strict']
PROFILE_LABELS = {
    'essentials': 'Essentials',
    'recommended': 'Recommended',
    'strict': 'Strict',
}
PROFILE_HELP = {
    'essentials': 'The must-fix basics. Safe on any Jetson, from the desk to the field.',
    'recommended': 'What every robot or edge device should have before it leaves your desk.',
    'strict': 'For machines in public places. Some changes trade convenience for safety.',
}
# How risky a fix is. "safe" fixes are included in "Fix all safe issues".
RISKS = {
    'safe': 'Safe: does not affect remote access or running apps.',
    'caution': 'Check first: it may change how you or your apps use this machine.',
    'access': 'Could cut remote access: applied with an automatic undo unless you confirm it still works.',
}

REGISTRY = []


def register(cls):
    REGISTRY.append(cls())
    return cls


def get_check(check_id):
    for c in REGISTRY:
        if c.id == check_id:
            return c
    return None


class Finding:
    def __init__(self, status, summary='', details=None, severity=None, data=None):
        assert status in ('pass', 'fail', 'na', 'unknown', 'info', 'error')
        self.status = status
        self.summary = summary
        self.details = details or []
        self.severity = severity
        self.data = data or {}


def ok(summary='', details=None, **data):
    return Finding('pass', summary, details, data=data)


def fail(summary, details=None, severity=None, **data):
    return Finding('fail', summary, details, severity=severity, data=data)


def na(summary='Not applicable here.'):
    return Finding('na', summary)


def unknown(summary, details=None):
    return Finding('unknown', summary, details)


def info(summary, details=None, **data):
    return Finding('info', summary, details, data=data)


class FixPlan:
    """What a fix will do, shown in full before anything runs."""

    def __init__(self, check_id, title, ops=None, summary='', risk='safe', risk_note='', validate=None,
                 after=None, blockers=None, warnings=None, confirm=False):
        self.check_id = check_id
        self.title = title
        self.summary = summary
        self.ops = ops or []
        self.risk = risk
        self.risk_note = risk_note
        self.validate = validate or []
        self.after = after or []
        self.blockers = blockers or []
        self.warnings = warnings or []
        self.confirm = confirm or risk == 'access'

    def preview(self, h):
        steps = []
        for op in self.ops:
            try:
                steps.append(op.preview(h))
            except Exception as e:  # pragma: no cover
                steps.append({'kind': 'note', 'text': 'preview failed: %s' % e})
        for argv in self.validate:
            steps.append({'kind': 'command', 'argv': argv, 'note': 'checked before going on; any error undoes the change'})
        for argv in self.after:
            steps.append({'kind': 'command', 'argv': argv, 'note': 'applies the new settings'})
        return {'check': self.check_id, 'title': self.title, 'summary': self.summary, 'risk': self.risk,
                'risk_label': RISKS[self.risk], 'risk_note': self.risk_note, 'steps': steps,
                'blockers': self.blockers, 'warnings': self.warnings, 'confirm': self.confirm}


class Check:
    id = ''
    title = ''          # the problem, in plain words ("SSH accepts passwords")
    ok_title = ''       # the good state ("SSH only accepts keys")
    category = 'System'
    severity = 'medium'
    profile = 'recommended'
    cis = None          # CIS Ubuntu benchmark recommendation, e.g. "22.04 5.2.8 / 24.04 5.1.20"
    why = ''            # why it matters on a robot or edge device
    refs = ()           # (label, url)
    jetson_only = False
    fix_risk = 'safe'
    fix_risk_note = ''
    auto_fix = None     # None: decided by whether the class implements plan()

    def has_auto_fix(self):
        if self.auto_fix is not None:
            return self.auto_fix
        return type(self).plan is not Check.plan

    def audit(self, h):
        raise NotImplementedError

    def plan(self, h, finding, options=None):
        """A FixPlan, or None when the fix must be done by hand (see manual())."""
        return None

    def manual(self, h, finding):
        """Exact steps when there is no automatic fix (or in addition to it)."""
        return ''

    def meta(self):
        return {'id': self.id, 'title': self.title, 'ok_title': self.ok_title or self.title,
                'category': self.category, 'severity': self.severity, 'profile': self.profile,
                'cis': self.cis, 'why': self.why, 'refs': [{'label': a, 'url': b} for a, b in self.refs],
                'jetson_only': self.jetson_only}


def profile_includes(selected, profile):
    return PROFILES.index(profile) <= PROFILES.index(selected)


def run_check(h, check):
    t0 = time.time()
    try:
        f = check.audit(h)
    except Exception as e:
        f = Finding('error', 'This check failed to run: %s' % e, traceback.format_exc().splitlines()[-3:])
    f._elapsed = time.time() - t0
    return f


def evaluate(h, checks=None):
    """Run every check. Returns (results, findings by id)."""
    findings = {}
    for c in checks or REGISTRY:
        findings[c.id] = run_check(h, c)
    return findings


def result_dict(h, check, f, with_plan=True):
    d = check.meta()
    d.update({'status': f.status, 'summary': f.summary, 'details': f.details,
              'severity': f.severity or check.severity})
    if f.status == 'fail':
        d['fixable'] = False
        if with_plan:
            try:
                plan = check.plan(h, f)
            except Exception as e:
                plan = None
                d['plan_error'] = str(e)
            if plan is not None:
                d['fixable'] = True
                d['risk'] = plan.risk
                d['blocked'] = bool(plan.blockers)
                d['plan'] = plan.preview(h)
        try:
            d['manual'] = check.manual(h, f) or ''
        except Exception:
            d['manual'] = ''
    return d


def score(results, profile):
    total = got = 0
    counts = {s: 0 for s in SEVERITIES}
    for r in results:
        if not profile_includes(profile, r['profile']):
            continue
        if r['status'] not in ('pass', 'fail'):
            continue
        w = WEIGHTS[r['severity'] if r['status'] == 'fail' else r['severity']]
        if r['status'] == 'fail':
            counts[r['severity']] += 1
        if w == 0:
            continue
        total += w
        if r['status'] == 'pass':
            got += w
    return {'score': round(100 * got / total) if total else 100, 'failed': counts,
            'issues': sum(v for k, v in counts.items() if k != 'info')}
