# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""SSH server settings. Every change is checked with `sshd -t`, reloaded without dropping
sessions, and (when it could lock you out) undone automatically unless you confirm."""

import re

from ..core import Check, FixPlan, register, ok, fail, na, unknown
from ..ops import Block, Chmod
from .. import util
from .accounts import default_password_hits


def openssh_version(h):
    v = h.packages().get('openssh-server', '')
    m = re.search(r'(?:\d+:)?(\d+)\.(\d+)', v)
    return (int(m.group(1)), int(m.group(2))) if m else (8, 9)


class SshCheck(Check):
    category = 'Remote access'
    keys = ()          # sshd keywords this check sets
    want = {}          # keyword -> value to set
    fix_risk = 'safe'

    def settings(self, h):
        return dict(self.want)

    def audit(self, h):
        if not util.ssh_server(h):
            return na('No SSH server is installed.')
        return self.evaluate(h)

    def evaluate(self, h):
        raise NotImplementedError

    def plan(self, h, f, options=None):
        settings = self.settings(h)
        target, pos = util.ssh_dropin_target(h, {k.lower() for k in settings})
        text = ''.join('%s %s\n' % (k, v) for k, v in settings.items())
        unit = util.ssh_unit(h)
        plan = FixPlan(self.id, self.fix_title, [Block(target, self.id, text, position=pos, mode=0o644)],
                       summary=self.fix_summary, risk=self.fix_risk, risk_note=self.fix_risk_note,
                       validate=[['sshd', '-t']],
                       after=[['systemctl', 'try-reload-or-restart', unit]])
        plan.blockers, plan.warnings = self.safety(h)
        return plan

    def safety(self, h):
        return [], []

    fix_title = ''
    fix_summary = ''


def _src(source):
    return '' if source == 'default' else ' (%s)' % source


@register
class SshRootLogin(SshCheck):
    id = 'ssh-root-login'
    title = 'SSH lets root log in'
    ok_title = 'SSH does not let root log in'
    severity = 'high'
    profile = 'essentials'
    cis = '5.1.20'
    why = ('root is the one user name every attacker knows. Log in as yourself and use sudo, so every action is '
           'tied to a person and root\'s password or key is never exposed to the network.')
    want = {'PermitRootLogin': 'no'}
    fix_title = 'Stop root logging in over SSH'
    fix_summary = 'Sets PermitRootLogin no. Your own account and sudo keep working.'
    fix_risk = 'access'
    fix_risk_note = 'If you log in as root today, you will need another account with sudo.'

    def evaluate(self, h):
        v, src = util.sshd_get(h, 'permitrootlogin')
        if v == 'yes':
            return fail('PermitRootLogin yes%s' % _src(src))
        if v in ('prohibit-password', 'forced-commands-only'):
            return fail('PermitRootLogin %s%s: root can log in with a key' % (v, _src(src)), severity='low')
        return ok('PermitRootLogin %s%s' % (v, _src(src)))

    def safety(self, h):
        a = util.access_paths(h)
        blockers, warnings = [], []
        if not a['sudo_users']:
            blockers.append('No other account can use sudo. Create one first, or you will only have root on the console.')
        elif 'root' in a['sessions']:
            warnings.append('Someone is logged in over SSH as root right now. That session stays open, but new root '
                            'logins will be refused. Log in as %s instead.' % ' or '.join(a['sudo_users']))
        return blockers, warnings


@register
class SshPasswordAuth(SshCheck):
    id = 'ssh-password-auth'
    title = 'SSH accepts passwords'
    ok_title = 'SSH only accepts keys'
    severity = 'high'
    profile = 'recommended'
    why = ('Robots and edge boxes sit on shared networks for years. Password logins can be guessed, sprayed by '
           'bots and phished; keys can\'t. With a default password still set this is how machines get taken over.')
    fix_title = 'Turn off SSH passwords (keys only)'
    fix_summary = ('Sets PasswordAuthentication no and turns off keyboard-interactive login. Open sessions stay '
                   'connected. Accounts with an SSH key keep working.')
    fix_risk = 'access'
    fix_risk_note = 'Anyone who logs in with a password today (people, scripts, tools) will be refused.'

    def settings(self, h):
        kbd = 'KbdInteractiveAuthentication' if openssh_version(h) >= (8, 7) else 'ChallengeResponseAuthentication'
        return {'PasswordAuthentication': 'no', kbd: 'no'}

    def evaluate(self, h):
        pw, src = util.sshd_get(h, 'passwordauthentication')
        kbd, ksrc = util.sshd_get(h, 'kbdinteractiveauthentication')
        if 'kbdinteractiveauthentication' not in util.sshd_config(h):
            kbd, ksrc = util.sshd_get(h, 'challengeresponseauthentication')
        pam, _ = util.sshd_get(h, 'usepam')
        sev = None
        hits = default_password_hits(h)
        if hits and hits['hits']:
            sev = 'critical'
        if pw == 'yes':
            return fail('PasswordAuthentication yes%s' % _src(src), severity=sev)
        if kbd == 'yes' and pam == 'yes':
            return fail('Passwords still work through keyboard-interactive login%s' % _src(ksrc), severity=sev)
        return ok('PasswordAuthentication no%s' % _src(src))

    def safety(self, h):
        a = util.access_paths(h)
        blockers, warnings = [], []
        if not a['sudo_users_with_keys']:
            ip = next((x for xs in h.interfaces().values() for x in xs if not x.startswith('127.')), '<this-ip>')
            user = (a['sudo_users'] or ['<you>'])[0]
            blockers.append('No account that can use sudo has an SSH key yet, so this would lock you out. '
                            'From your laptop run: ssh-copy-id %s@%s, check that "ssh %s@%s" logs in without a '
                            'password, then run this again.' % (user, ip, user, ip))
        else:
            without = [u for u in a['sudo_users'] if u not in a['sudo_users_with_keys']]
            if without:
                warnings.append('%s will no longer be able to log in over SSH (no key).' % ', '.join(without))
        return blockers, warnings


@register
class SshEmptyPasswords(SshCheck):
    id = 'ssh-empty-passwords'
    title = 'SSH allows empty passwords'
    ok_title = 'SSH refuses empty passwords'
    severity = 'critical'
    profile = 'essentials'
    cis = '5.1.19'
    why = 'Any account without a password could be logged into from the network with just its name.'
    want = {'PermitEmptyPasswords': 'no'}
    fix_title = 'Refuse empty passwords over SSH'
    fix_summary = 'Sets PermitEmptyPasswords no.'

    def evaluate(self, h):
        v, src = util.sshd_get(h, 'permitemptypasswords')
        return fail('PermitEmptyPasswords yes%s' % _src(src)) if v == 'yes' else ok()


@register
class SshMaxAuthTries(SshCheck):
    id = 'ssh-max-auth-tries'
    title = 'SSH allows many password guesses per connection'
    ok_title = 'SSH limits login attempts'
    severity = 'low'
    profile = 'recommended'
    cis = '5.1.16'
    why = 'Fewer attempts per connection slows down password guessing and makes attacks show up in the logs sooner.'
    want = {'MaxAuthTries': '4'}
    fix_title = 'Limit SSH login attempts to 4'
    fix_summary = 'Sets MaxAuthTries 4.'
    fix_risk_note = 'If you keep many keys in your SSH agent, offer the right one with -i or IdentitiesOnly.'

    def evaluate(self, h):
        v, src = util.sshd_get(h, 'maxauthtries')
        try:
            n = int(v)
        except (TypeError, ValueError):
            return unknown('MaxAuthTries %s' % v)
        return fail('MaxAuthTries %d%s' % (n, _src(src))) if n > 4 else ok('MaxAuthTries %d' % n)


@register
class SshX11(SshCheck):
    id = 'ssh-x11-forwarding'
    title = 'SSH X11 forwarding is on'
    ok_title = 'SSH X11 forwarding is off'
    severity = 'low'
    profile = 'strict'
    cis = '5.1.8'
    why = 'X11 forwarding exposes your laptop\'s display to the robot and the robot\'s apps to your laptop.'
    want = {'X11Forwarding': 'no'}
    fix_title = 'Turn off SSH X11 forwarding'
    fix_summary = 'Sets X11Forwarding no.'
    fix_risk = 'caution'
    fix_risk_note = '"ssh -X" stops working (for example running rviz2 on the robot and seeing it on your laptop).'

    def evaluate(self, h):
        v, src = util.sshd_get(h, 'x11forwarding')
        return fail('X11Forwarding yes%s' % _src(src)) if v == 'yes' else ok()


@register
class SshIdleTimeout(SshCheck):
    id = 'ssh-idle-timeout'
    title = 'Dead SSH sessions are never cleaned up'
    ok_title = 'SSH drops dead sessions'
    severity = 'low'
    profile = 'strict'
    cis = '5.1.7'
    why = 'Sessions from a laptop that left the network stay open forever, holding a logged-in shell.'
    want = {'ClientAliveInterval': '300', 'ClientAliveCountMax': '3'}
    fix_title = 'Drop unresponsive SSH sessions after 15 minutes'
    fix_summary = 'Sets ClientAliveInterval 300 and ClientAliveCountMax 3. Idle but connected sessions stay open.'

    def evaluate(self, h):
        v, src = util.sshd_get(h, 'clientaliveinterval')
        try:
            n = int(str(v).rstrip('s'))
        except (TypeError, ValueError):
            return unknown('ClientAliveInterval %s' % v)
        return fail('ClientAliveInterval %s%s' % (v, _src(src))) if n == 0 else ok('ClientAliveInterval %s' % v)


@register
class SshKeyPermissions(Check):
    id = 'ssh-key-permissions'
    title = 'SSH key files can be changed by other users'
    ok_title = 'SSH key files are private'
    category = 'Remote access'
    severity = 'high'
    profile = 'essentials'
    why = ('If another account can write to your authorized_keys or .ssh folder, it can add its own key and log in '
           'as you. sshd also silently ignores keys in folders with loose permissions, which confuses key logins.')

    def audit(self, h):
        bad = []
        for u in h.login_users():
            for p, maxmode in ((u['home'] + '/.ssh', 0o755), (u['home'] + '/.ssh/authorized_keys', 0o644)):
                st = h.lstat(p)
                if st and (st.st_mode & 0o022) and not (st.st_mode & 0o170000 == 0o120000):
                    bad.append((p, st.st_mode & 0o777, 0o7700 if p.endswith('.ssh') else 0o7600, u['uid']))
        if bad:
            return fail(', '.join('%s (%s)' % (p, oct(m)[2:]) for p, m, _, _ in bad), paths=bad)
        return ok()

    def plan(self, h, f, options=None):
        return FixPlan(self.id, 'Make SSH key files private', [Chmod(p, m, owner=u) for p, _, m, u in f.data['paths']],
                       summary='Sets .ssh to 700 and authorized_keys to 600.', risk='safe')
