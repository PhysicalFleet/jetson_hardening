# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""Command line: ui (default), audit, fix, undo, history, checks, demo."""

import argparse
import atexit
import os
import select
import shutil
import sys
import tempfile
import time

from . import __version__
from .core import PROFILES, SEVERITIES, REGISTRY
from .host import Host, materialize_fixture

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'fixtures')
DEFAULT_FIXTURE = 'robot-kit'


def fixture_names():
    return sorted(f[:-5] for f in os.listdir(FIXTURES) if f.endswith('.json'))


def demo_host(name):
    path = os.path.join(FIXTURES, name + '.json')
    if not os.path.exists(path):
        sys.exit('Unknown demo machine "%s". Choose one of: %s' % (name, ', '.join(fixture_names())))
    tmp = tempfile.mkdtemp(prefix='jetson_hardening_demo_')
    atexit.register(shutil.rmtree, tmp, True)
    root, state = materialize_fixture(path, tmp)
    return Host(root, mode='demo', state_path=state)


def make_host(args):
    if getattr(args, 'demo', False):
        return demo_host(args.fixture)
    if getattr(args, 'root', None):
        return Host(args.root, mode='offline')
    if not sys.platform.startswith('linux'):
        sys.exit('jetson_hardening audits the Linux machine it runs on. On this computer, try the demo:\n'
                 '    python3 run.py demo')
    h = Host('/', mode='live')
    if os.geteuid() == 0 and args.cmd not in ('_revert-guard', '_revert-pending'):
        from .engine import revert_all_unconfirmed
        done = revert_all_unconfirmed(h, reason='start')
        if done:
            print('Undid %d SSH/firewall change(s) that were never confirmed: %s' % (len(done), ', '.join(done)))
    return h


def _need_root(h, what):
    if h.mode == 'live' and os.geteuid() != 0:
        sys.exit('%s needs root. Run it with sudo:\n    sudo python3 %s' % (what, ' '.join(sys.argv)))


def cmd_audit(args):
    from .engine import Engine
    from . import report
    h = make_host(args)
    if h.mode == 'live' and os.geteuid() != 0:
        print('Note: running without sudo, so some checks (passwords, sudo rules, fuses) are skipped.\n'
              '      For the full audit: sudo python3 run.py audit\n', file=sys.stderr)
    rep = Engine(h).audit(profile=args.profile)
    fmt = 'json' if args.json else ('sarif' if args.sarif else args.format)
    if fmt == 'json':
        out = report.as_json(rep)
    elif fmt == 'sarif':
        out = report.sarif(rep, args.profile)
    elif fmt == 'md':
        out = report.markdown(rep, args.profile)
    else:
        out = report.text(rep, args.profile, show_all=args.all, verbose=args.verbose)
    if args.output:
        with open(args.output, 'w') as f:
            f.write(out + '\n')
        print('Report written to %s' % args.output, file=sys.stderr)
    else:
        print(out)
    if args.fail_on:
        limit = SEVERITIES.index(args.fail_on)
        from .core import profile_includes
        bad = [r for r in rep['results'] if r['status'] == 'fail' and profile_includes(args.profile, r['profile'])
               and SEVERITIES.index(r['severity']) <= limit]
        if bad:
            return 1
    if args.min_score is not None and rep['scores'][args.profile]['score'] < args.min_score:
        return 1
    return 0


def _print_plan(p):
    print('\n\033[1m%s\033[0m  [%s]' % (p['title'], p['check']) if sys.stdout.isatty() else '\n%s  [%s]' % (p['title'], p['check']))
    if p['summary']:
        print('  ' + p['summary'])
    print('  Risk: ' + p['risk_label'] + ((' ' + p['risk_note']) if p['risk_note'] else ''))
    for s in p['steps']:
        if s['kind'] == 'file':
            print('  Edit %s:' % s['path'])
            for line in s['diff'].splitlines():
                print('    ' + line)
        elif s['kind'] == 'command':
            print('  $ ' + ' '.join(s['argv']) + ('    # ' + s['note'] if s.get('note') else ''))
        else:
            print('  - ' + s.get('text', ''))
    for w in p['warnings']:
        print('  Warning: ' + w)
    for b in p['blockers']:
        print('  Blocked: ' + b)


def _ask(prompt, yes):
    if yes:
        return True
    if not sys.stdin.isatty():
        print('Not applying: no terminal to confirm. Add --yes to apply without asking.')
        return False
    try:
        return input(prompt + ' [y/N] ').strip().lower() in ('y', 'yes')
    except EOFError:
        return False


def _confirm_access(engine, entry):
    """Ask the person to test a new SSH session; undo on its own if they don't confirm in time."""
    secs = max(5, int(entry['confirm_deadline'] - time.time()))
    print('\nApplied, with automatic undo in %d seconds.' % secs)
    print('Open a NEW terminal now and log in again over SSH (keep this one open).')
    print('If it works, type "keep" and Enter. If you do nothing, everything goes back as it was.')
    deadline = entry['confirm_deadline']
    while time.time() < deadline:
        left = int(deadline - time.time())
        sys.stdout.write('\r  keep? (%3ds) > ' % left)
        sys.stdout.flush()
        try:
            r, _, _ = select.select([sys.stdin], [], [], 1)
        except (OSError, ValueError):
            time.sleep(1)
            continue
        if r:
            line = sys.stdin.readline().strip().lower()
            if line == 'keep':
                e = engine.keep(entry['id'])
                if e and e['status'] == 'kept':
                    print('\nKept. Undo any time with: sudo python3 run.py undo %s' % entry['id'])
                    return True
                print('\nToo late: the change was already undone.')
                return False
            if line in ('undo', 'revert', 'no', 'n'):
                engine.undo(entry['id'], force=True)
                print('\nUndone.')
                return False
    print('\nNo confirmation: reverting.')
    from .engine import revert_if_pending
    revert_if_pending(engine.h, entry['id'])
    return False


def cmd_fix(args):
    from .engine import Engine
    from .ops import OpError
    h = make_host(args)
    _need_root(h, 'Fixing')
    if h.mode == 'offline':
        sys.exit('An offline image is read-only. Fixes run on the machine itself.')
    eng = Engine(h)
    if args.safe:
        plans = eng.safe_plans(args.profile)
        if not plans:
            print('No safe fixes left in the %s profile.' % args.profile)
            return 0
        for p in plans:
            _print_plan(p.preview(h))
        if not _ask('\nApply these %d change%s?' % (len(plans), '' if len(plans) == 1 else 's'), args.yes):
            return 1
        done, errors = eng.apply_safe(args.profile)
        for e in done:
            print('  applied %s  (undo: run.py undo %s)' % (e['title'], e['id']))
        for e in errors:
            print('  failed  %s: %s' % (e['check'], e['error']))
        return 1 if errors else 0
    if not args.checks:
        sys.exit('Name a check to fix (see run.py audit), or use --safe.')
    rc = 0
    for cid in args.checks:
        options = {}
        if args.allow:
            options['allow'] = args.allow
        try:
            plan = eng.plan(cid, options)
        except OpError as e:
            print(str(e))
            rc = 1
            continue
        _print_plan(plan.preview(h))
        if plan.blockers:
            rc = 1
            continue
        if plan.confirm and not sys.stdin.isatty():
            print('This change could cut remote access, so it needs a terminal to confirm that SSH still works.')
            rc = 1
            continue
        if not _ask('Apply?', args.yes and not plan.confirm):
            rc = 1
            continue
        try:
            entry = eng.apply(cid, options, by='cli',
                              confirm_seconds=max(30, args.confirm_seconds) if plan.confirm else None)
        except OpError as e:
            print('Failed, nothing changed: %s' % e)
            rc = 1
            continue
        if entry['status'] == 'pending':
            if not _confirm_access(eng, entry):
                rc = 1
        else:
            print('Done. Undo with: sudo python3 run.py undo %s' % entry['id'])
    return rc


def cmd_undo(args):
    from .engine import Engine
    from .ops import OpError
    h = make_host(args)
    _need_root(h, 'Undo')
    eng = Engine(h)
    active = eng.journal.active()
    if args.change == 'last':
        if not active:
            print('Nothing to undo.')
            return 0
        targets = [active[-1]['id']]
    elif args.change == 'all':
        targets = [e['id'] for e in reversed(active)]
    else:
        targets = [args.change]
    rc = 0
    for cid in targets:
        try:
            e = eng.undo(cid, force=args.force)
            print('Undone: %s (%s)' % (e['title'], cid))
        except OpError as ex:
            print(str(ex))
            rc = 1
    return rc


def cmd_history(args):
    from .engine import Engine
    h = make_host(args)
    hist = Engine(h).history()
    if not hist:
        print('No changes made by jetson_hardening on this machine.')
    for e in hist:
        print('%s  %-9s %-28s %s' % (time.strftime('%Y-%m-%d %H:%M', time.localtime(e['applied_at'])),
                                     e['status'], e['id'], e['title']))
    return 0


def cmd_checks(args):
    from . import engine  # noqa: F401
    from .core import PROFILE_LABELS
    if args.format == 'md':
        print('| Check | Looks for | Profile | Fix | CIS |')
        print('|---|---|---|---|---|')
    for c in REGISTRY:
        fix = 'one click, with undo' if c.has_auto_fix() else ('report only' if c.severity == 'info' else 'exact steps')
        if args.format == 'md':
            print('| `%s` | %s | %s | %s | %s |' % (c.id, c.title, PROFILE_LABELS[c.profile], fix, c.cis or ''))
        else:
            print('%-28s %-12s %-9s %s' % (c.id, c.profile, c.severity, c.title))
    return 0


def cmd_ui(args):
    from .server import serve
    h = make_host(args)
    if h.mode == 'live' and os.geteuid() != 0:
        print('Note: without sudo the UI is read-only and some checks are skipped. For everything:\n'
              '    sudo python3 %s\n' % ' '.join(sys.argv))
    return serve(h, args)


def cmd_revert_guard(args):
    from .engine import revert_guard_main
    return revert_guard_main(Host('/', mode='live'), args.change)


def cmd_revert_pending(args):
    from .engine import revert_all_unconfirmed
    done = revert_all_unconfirmed(Host('/', mode='live'), reason='boot')
    print('jetson_hardening: undid %d unconfirmed change(s) after a restart' % len(done))
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog='run.py', description='Audit and harden an NVIDIA Jetson. Nothing changes until you confirm.')
    p.add_argument('--version', action='version', version='jetson_hardening ' + __version__)
    sub = p.add_subparsers(dest='cmd')

    def common(sp, demo_ok=True):
        sp.add_argument('--profile', choices=PROFILES, default='recommended')
        sp.add_argument('--root', help='audit an offline root filesystem (read-only), e.g. a mounted image')
        sp.set_defaults(demo=False, fixture=DEFAULT_FIXTURE)

    def ui_args(sp):
        sp.add_argument('--port', type=int, default=9393)
        sp.add_argument('--host', default=None, help='listen address (default: all interfaces, or 127.0.0.1 in demo)')
        sp.add_argument('--local', action='store_true', help='listen on 127.0.0.1 only (use ssh -L 9393:localhost:9393)')
        sp.add_argument('--no-browser', action='store_true')

    ui = sub.add_parser('ui', help='the web UI (default)')
    common(ui)
    ui_args(ui)

    a = sub.add_parser('audit', help='print a report and a score')

    def audit_args(sp):
        sp.add_argument('--format', choices=['text', 'json', 'sarif', 'md'], default='text')
        sp.add_argument('--json', action='store_true', help='same as --format json')
        sp.add_argument('--sarif', action='store_true', help='same as --format sarif')
        sp.add_argument('-o', '--output', help='write the report to a file')
        sp.add_argument('--all', action='store_true', help='show checks from every profile')
        sp.add_argument('-v', '--verbose', action='store_true', help='show evidence and manual steps')
        sp.add_argument('--fail-on', choices=SEVERITIES, help='exit 1 if an issue this severe or worse is found')
        sp.add_argument('--min-score', type=int, help='exit 1 if the score is lower')
    common(a)
    audit_args(a)

    f = sub.add_parser('fix', help='fix checks (shows every change first)')
    common(f)
    f.add_argument('checks', nargs='*')
    f.add_argument('--safe', action='store_true', help='fix every issue whose fix is safe, in the chosen profile')
    f.add_argument('-y', '--yes', action='store_true', help='do not ask (never skips the SSH/firewall confirmation)')
    f.add_argument('--allow', action='append', help='firewall: keep this port open, e.g. 8888/tcp or 7400:7700/udp')
    f.add_argument('--confirm-seconds', type=int, default=90, help='automatic undo delay for SSH and firewall changes (at least 30)')

    u = sub.add_parser('undo', help='undo a change: an id, "last" or "all"')
    common(u)
    u.add_argument('change', nargs='?', default='last')
    u.add_argument('--force', action='store_true', help='restore the original even if the file changed since')

    hi = sub.add_parser('history', help='list the changes made on this machine')
    common(hi)

    c = sub.add_parser('checks', help='list every check')
    c.add_argument('--format', choices=['text', 'md'], default='text')

    d = sub.add_parser('demo', help='try it on a made-up Jetson (works on any computer)')
    d.add_argument('what', nargs='?', choices=['ui', 'audit', 'fix', 'list'], default='ui')
    d.add_argument('checks', nargs='*')
    d.add_argument('--fixture', '-m', default=DEFAULT_FIXTURE, help='demo machine: ' + ', '.join(fixture_names()))
    d.add_argument('--profile', choices=PROFILES, default='recommended')
    d.add_argument('--safe', action='store_true')
    d.add_argument('-y', '--yes', action='store_true')
    d.add_argument('--allow', action='append')
    d.add_argument('--confirm-seconds', type=int, default=90)
    ui_args(d)
    audit_args(d)

    g = sub.add_parser('_revert-guard')
    g.add_argument('change')
    g.add_argument('seconds', nargs='?')
    sub.add_parser('_revert-pending')
    return p


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ('--json', '--sarif'):
        argv = ['audit'] + argv
    p = build_parser()
    args = p.parse_args(argv)
    if args.cmd is None:
        args = p.parse_args(['ui'] + argv)
    if args.cmd == 'demo':
        args.demo = True
        args.root = None
        if args.what == 'list':
            for n in fixture_names():
                print(n)
            return 0
        if args.what == 'audit':
            return cmd_audit(args)
        if args.what == 'fix':
            return cmd_fix(args)
        return cmd_ui(args)
    return {'ui': cmd_ui, 'audit': cmd_audit, 'fix': cmd_fix, 'undo': cmd_undo, 'history': cmd_history,
            'checks': cmd_checks, '_revert-guard': cmd_revert_guard,
            '_revert-pending': cmd_revert_pending}[args.cmd](args)
