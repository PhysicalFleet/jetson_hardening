# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""Reports: terminal, JSON, SARIF (for CI and GitHub code scanning) and Markdown."""

import json
import os
import re
import sys

from .core import SEVERITIES, PROFILE_LABELS, profile_includes

ICON = {'pass': '✓', 'fail': '✗', 'na': '·', 'unknown': '?', 'info': 'i', 'error': '!'}
SEV_LEVEL = {'critical': 'error', 'high': 'error', 'medium': 'warning', 'low': 'note', 'info': 'note'}
HOME = 'https://github.com/PhysicalFleet/jetson_hardening'


class Style:
    def __init__(self, enabled):
        self.on = enabled

    def __call__(self, code, s):
        return '\033[%sm%s\033[0m' % (code, s) if self.on else s


SEV_COLOR = {'critical': '1;31', 'high': '31', 'medium': '33', 'low': '36', 'info': '2'}


def device_line(d):
    parts = [d.get('name') or 'Unknown machine']
    if d.get('module') and d['module'] not in (d.get('name') or ''):
        parts.append(d['module'])
    if d.get('jetpack'):
        parts.append('JetPack %s (L4T %s)' % (d['jetpack'], d['l4t']))
    elif d.get('l4t'):
        parts.append('L4T %s' % d['l4t'])
    if d.get('os'):
        parts.append(d['os'])
    return ' · '.join(parts)


def in_profile(r, profile, show_all):
    return show_all or profile_includes(profile, r['profile'])


def text(report, profile=None, color=None, show_all=False, verbose=False):
    profile = profile or report['profile']
    if color is None:
        color = sys.stdout.isatty() and os.environ.get('NO_COLOR') is None
    st = Style(color)
    out = []
    sc = report['scores'][profile]
    out.append(st('1', 'Jetson Hardening %s' % report['version']) + '  ' + device_line(report['device']))
    if report['mode'] == 'demo':
        out.append(st('2', 'Demo machine: nothing on this computer is read or changed.'))
    col = '32' if sc['score'] >= 80 else ('33' if sc['score'] >= 50 else '31')
    others = '  '.join('%s %d' % (PROFILE_LABELS[p], s['score']) for p, s in report['scores'].items() if p != profile)
    out.append('')
    out.append('  Score ' + st('1;' + col, '%d/100' % sc['score']) + '  %s profile   %s' % (
        PROFILE_LABELS[profile], st('2', '(' + others + ')')))
    out.append('')
    results = [r for r in report['results'] if in_profile(r, profile, show_all)]
    safe = []
    for sev in SEVERITIES:
        rows = [r for r in results if r['status'] == 'fail' and r['severity'] == sev]
        if not rows:
            continue
        out.append(st(SEV_COLOR[sev], '  ' + sev.upper()))
        for r in rows:
            fix = ''
            if r.get('fixable') and not r.get('blocked'):
                fix = 'fix: run.py fix %s' % r['id']
                if r.get('risk') == 'safe':
                    safe.append(r['id'])
            elif r.get('fixable'):
                fix = 'fix blocked (see run.py fix %s)' % r['id']
            else:
                fix = 'manual fix'
            out.append('   %s %-26s %s' % (st(SEV_COLOR[sev], ICON['fail']), r['id'], r['title']))
            out.append('     %s%s' % (r['summary'], st('2', '   [' + fix + ']')))
            if verbose:
                for d in r['details'][:8]:
                    out.append(st('2', '       ' + d))
                if r.get('manual') and not r.get('fixable'):
                    for line in r['manual'].splitlines():
                        out.append(st('2', '       $ ' + line if not line.startswith('#') else '       ' + line))
        out.append('')
    unknown = [r for r in results if r['status'] in ('unknown', 'error')]
    if unknown:
        out.append(st('2', '  NOT CHECKED'))
        for r in unknown:
            out.append(st('2', '   ? %-26s %s' % (r['id'], r['summary'])))
        out.append('')
    passed = [r for r in results if r['status'] == 'pass']
    nas = [r for r in results if r['status'] == 'na']
    out.append(st('32', '  %s %d passed' % (ICON['pass'], len(passed))) + st('2', ' · %d not applicable' % len(nas)))
    out.append('')
    prefix = 'sudo python3 run.py'
    if report['mode'] == 'demo':
        prefix = 'python3 run.py demo'
    if safe and report['mode'] != 'demo':
        out.append('  Fix the %d safe issue%s (with a preview): %s fix --safe --profile %s' % (
            len(safe), '' if len(safe) == 1 else 's', prefix, profile))
    out.append('  Details for one check:  %s audit -v     Web UI:  %s' % (prefix, prefix if report['mode'] != 'demo' else 'python3 run.py demo'))
    return '\n'.join(out)


def as_json(report):
    return json.dumps(report, indent=2, default=str)


def _location(r):
    for s in [r.get('summary', '')] + list(r.get('details', [])):
        m = re.search(r'(/(?:etc|usr|opt|var|home|lib|boot|root|sys|proc)/[\w./@+-]+)', s)
        if m:
            return m.group(1).rstrip('.:,)')
    return '/etc'


def sarif(report, profile=None):
    profile = profile or report['profile']
    rules, results = [], []
    for r in report['results']:
        rules.append({
            'id': r['id'], 'name': r['id'],
            'shortDescription': {'text': r['ok_title']},
            'fullDescription': {'text': r['why'] or r['title']},
            'help': {'text': (r['why'] or '') + ('\nCIS: ' + r['cis'] if r.get('cis') else ''),
                     'markdown': '%s\n\n%s' % (r['why'], ('CIS Ubuntu benchmark: ' + r['cis']) if r.get('cis') else '')},
            'helpUri': '%s#checks' % HOME,
            'properties': {'tags': ['security', 'jetson', r['category'], r['profile']],
                           'security-severity': {'critical': '9.5', 'high': '7.5', 'medium': '5.0',
                                                 'low': '3.0', 'info': '1.0'}[r['severity']]},
        })
        if r['status'] != 'fail' or not profile_includes(profile, r['profile']):
            continue
        msg = '%s: %s' % (r['title'], r['summary'])
        if r.get('fixable'):
            msg += ' Fix: sudo python3 run.py fix %s' % r['id']
        results.append({
            'ruleId': r['id'], 'level': SEV_LEVEL[r['severity']], 'message': {'text': msg},
            'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'file://' + _location(r)}}}],
            'properties': {'severity': r['severity'], 'details': r['details'][:20]},
        })
    return json.dumps({
        '$schema': 'https://json.schemastore.org/sarif-2.1.0.json', 'version': '2.1.0',
        'runs': [{'tool': {'driver': {'name': 'jetson_hardening', 'version': report['version'],
                                      'informationUri': HOME, 'rules': rules}},
                  'results': results,
                  'properties': {'device': report['device'], 'scores': report['scores']}}],
    }, indent=2)


def markdown(report, profile=None):
    profile = profile or report['profile']
    sc = report['scores'][profile]
    lines = ['## Jetson Hardening report', '',
             '**%s**  ' % device_line(report['device']),
             'Score **%d/100** (%s profile) · jetson_hardening %s' % (sc['score'], PROFILE_LABELS[profile], report['version']),
             '']
    rows = [r for r in report['results'] if r['status'] == 'fail' and profile_includes(profile, r['profile'])]
    if rows:
        lines += ['| Severity | Check | Found |', '|---|---|---|']
        for sev in SEVERITIES:
            for r in rows:
                if r['severity'] == sev:
                    lines.append('| %s | `%s` %s | %s |' % (sev, r['id'], r['title'], r['summary'].replace('|', '\\|')))
    else:
        lines.append('No issues in this profile.')
    passed = sum(1 for r in report['results'] if r['status'] == 'pass')
    lines += ['', '%d checks passed. Generated by [jetson_hardening](%s).' % (passed, HOME)]
    return '\n'.join(lines)

