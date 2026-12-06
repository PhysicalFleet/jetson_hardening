# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""Accounts, passwords and sudo."""

import re

from ..core import Check, FixPlan, register, ok, fail, na, unknown, info
from ..ops import ReplaceLine, Command, Chmod
from .. import util

# Passwords that ship with Jetson images, kits and courses, or that people set during first boot
# because a guide told them to. Every one of these is public.
KNOWN_PASSWORDS = {
    'nvidia': 'NVIDIA images before L4T R32.1 (nvidia/nvidia)',
    'ubuntu': 'NVIDIA images before L4T R32.1 and some vendor images (ubuntu/ubuntu)',
    'jetson': 'JetRacer, JetCard and Waveshare images (jetson/jetson)',
    'yahboom': 'Yahboom kits (jetson/yahboom)',
    'jetbot': 'JetBot images from NVIDIA, Waveshare and SparkFun (jetbot/jetbot)',
    'dlinano': 'NVIDIA DLI Jetson Nano course image (dlinano)',
    'orin': 'a common first-boot choice',
    'robot': 'a common first-boot choice',
    'password': 'a common first-boot choice',
    'admin': 'a common first-boot choice',
    'root': 'a common first-boot choice',
    '123456': 'a common first-boot choice',
    '12345678': 'a common first-boot choice',
    '1234': 'a common first-boot choice',
    'raspberry': 'the Raspberry Pi default, often reused',
}


def default_password_hits(h):
    """[(user, password, source)] for login accounts whose password is a known default."""
    def compute():
        sh = h.shadow()
        if sh is None:
            return None
        hits, unchecked = [], []
        for u in h.login_users():
            hashed = sh.get(u['name'], '')
            if not hashed or hashed[0] in '!*':
                continue
            cands = [u['name']] + [p for p in KNOWN_PASSWORDS if p != u['name']]
            for pw in cands:
                r = util.verify_password(pw, hashed)
                if r is None:
                    unchecked.append(u['name'])
                    break
                if r:
                    src = KNOWN_PASSWORDS.get(pw, 'the same as the user name')
                    if pw == u['name']:
                        src = 'the same as the user name' + ('; ' + KNOWN_PASSWORDS[pw] if pw in KNOWN_PASSWORDS else '')
                    hits.append((u['name'], pw, src))
                    break
        return {'hits': hits, 'unchecked': unchecked}
    return h.cached('default_password_hits', compute)


@register
class DefaultPassword(Check):
    id = 'default-password'
    title = 'An account uses a known default password'
    ok_title = 'No account uses a known default password'
    category = 'Accounts'
    severity = 'critical'
    profile = 'essentials'
    why = ('Kit images, courses and setup guides publish their passwords. Anyone who can reach this machine over '
           'the network, or plug a keyboard into it, can log in and become root. Bots scan for exactly these.')
    
    def audit(self, h):
        r = default_password_hits(h)
        if r is None:
            return unknown('Needs sudo to read /etc/shadow.')
        if r['hits']:
            return fail('%d account%s with a known password' % (len(r['hits']), '' if len(r['hits']) == 1 else 's'),
                        ['%s: password is "%s" (%s)' % hit for hit in r['hits']], users=[x[0] for x in r['hits']])
        if r['unchecked']:
            return unknown('Could not verify the password type of: %s' % ', '.join(r['unchecked']))
        return ok('Checked %d password%s against %d known defaults.' % (
            len(h.login_users()), '' if len(h.login_users()) == 1 else 's', len(KNOWN_PASSWORDS)))

    def manual(self, h, f):
        return '\n'.join('sudo passwd %s' % u for u in f.data.get('users', [])) + \
            '\n# Pick a long passphrase. Then turn off SSH passwords (check ssh-password-auth).'


@register
class EmptyPassword(Check):
    id = 'empty-password'
    title = 'An account has no password'
    ok_title = 'Every account has a password or is locked'
    category = 'Accounts'
    severity = 'critical'
    profile = 'essentials'
    cis = '7.2.2'
    why = 'An empty password lets anyone log in on the console or serial port with just the user name.'

    def audit(self, h):
        sh = h.shadow()
        if sh is None:
            return unknown('Needs sudo to read /etc/shadow.')
        empty = [u for u, hsh in sh.items() if hsh == '']
        if empty:
            return fail('Empty password: ' + ', '.join(empty), users=empty)
        return ok()

    def plan(self, h, f, options=None):
        ops = []
        text = h.read('/etc/shadow') or ''
        for line in text.splitlines():
            parts = line.split(':')
            if len(parts) > 1 and parts[0] in f.data['users'] and parts[1] == '':
                parts[1] = '!'
                ops.append(ReplaceLine('/etc/shadow', line, ':'.join(parts),
                                       hide='lock the password of %s' % line.split(':')[0]))
        sudo = [u for u in f.data['users'] if u in {x['name'] for x in util.sudo_users(h)}]
        return FixPlan(self.id, 'Lock the empty passwords', ops,
                       summary='Locks %s. They can still log in with an SSH key.' % ', '.join(f.data['users']),
                       risk='caution', risk_note='These accounts can no longer log in on the console or use sudo '
                                                 'with an empty password.',
                       blockers=['%s can use sudo, and locking the password would take sudo away. Set a password '
                                 'instead: sudo passwd %s' % (', '.join(sudo), sudo[0])] if sudo else [])


@register
class ExtraRoot(Check):
    id = 'uid0-accounts'
    title = 'Another account has root\'s user ID 0'
    ok_title = 'Only root has user ID 0'
    category = 'Accounts'
    severity = 'critical'
    profile = 'essentials'
    cis = '5.4.2.1'
    why = 'A second account with UID 0 is a full root account that is easy to miss, and a classic backdoor.'

    def audit(self, h):
        extra = [u['name'] for u in h.passwd() if u['uid'] == 0 and u['name'] != 'root']
        if extra:
            return fail('UID 0: ' + ', '.join(extra), users=extra)
        return ok()

    def manual(self, h, f):
        return '# Find out who created it, then remove it:\n' + '\n'.join(
            'sudo userdel %s' % u for u in f.data.get('users', []))


@register
class NopasswdSudo(Check):
    id = 'nopasswd-sudo'
    title = 'sudo works without a password'
    ok_title = 'sudo asks for a password'
    category = 'Accounts'
    severity = 'high'
    profile = 'recommended'
    cis = '5.2.4'
    why = ('Kit images often let the default user run anything as root with no password. Then a leaked SSH key, '
           'a bug in your robot app or a malicious package goes straight to root.')
    fix_risk_note = ('Scripts and services that call sudo with no terminal (for example a startup script running '
                     'sudo jetson_clocks) will stop working. Allow just those commands instead.')

    def _entries(self, h):
        out = []
        login = {u['name'] for u in h.login_users()}
        for path, line in util.sudoers_lines(h):
            if line.startswith(('#include', '@include', 'Defaults')):
                if line.startswith('Defaults') and '!authenticate' in line.replace(' ', ''):
                    out.append((path, line, True))
                continue
            if 'NOPASSWD' not in line:
                continue
            who = line.split()[0]
            cmds = line.split('NOPASSWD:', 1)[-1].strip()
            all_cmds = cmds.split(',')[0].strip() == 'ALL' or cmds == 'ALL'
            if who.startswith('%') or who in login or who == 'ALL':
                out.append((path, line, all_cmds))
        return out

    def audit(self, h):
        if not h.is_root_user() and h.read('/etc/sudoers') is None:
            return unknown('Needs sudo to read /etc/sudoers.')
        entries = self._entries(h)
        full = [e for e in entries if e[2]]
        limited = [e for e in entries if not e[2]]
        if full:
            return fail('%d sudoers rule%s with NOPASSWD: ALL' % (len(full), '' if len(full) == 1 else 's'),
                        ['%s: %s' % (p, l) for p, l, _ in full] + ['%s: %s (limited, kept)' % (p, l) for p, l, _ in limited],
                        entries=[(p, l) for p, l, _ in full])
        if limited:
            return ok('Only specific commands run without a password.', ['%s: %s' % (p, l) for p, l, _ in limited])
        return ok()

    def plan(self, h, f, options=None):
        ops, users = [], set()
        for path, line in f.data['entries']:
            # find the raw line in the file (sudoers_lines joined continuations; only plain lines are fixed)
            raw = next((x for x in (h.read(path) or '').split('\n') if x.strip() == line), None)
            if raw is None:
                continue
            if 'NOPASSWD:' in raw:
                # Keep the rule, only ask for the password: NOPASSWD: -> PASSWD:. Commenting the line out could
                # remove the only sudo rule on kit images that rewrote "%sudo ALL=(ALL:ALL) ALL".
                ops.append(ReplaceLine(path, raw, raw.replace('NOPASSWD:', 'PASSWD:')))
            else:
                ops.append(ReplaceLine(path, raw, '# disabled by jetson_hardening: ' + raw))
            who = line.split()[0]
            if who.startswith('%'):
                users.update(m for m in h.group_members(who[1:]))
            else:
                users.add(who)
        blockers = []
        sh = h.shadow() or {}
        nopw = [u for u in sorted(users) if u in sh and (not sh[u] or sh[u][0] in '!*')]
        if nopw:
            blockers.append('%s %s no password, so they could not use sudo at all. Set one first: %s' % (
                ', '.join(nopw), 'has' if len(nopw) == 1 else 'have', '; '.join('sudo passwd %s' % u for u in nopw)))
        if not ops:
            return None
        return FixPlan(self.id, 'Ask for a password for sudo', ops, validate=[['visudo', '-c']],
                       summary='Changes NOPASSWD: to PASSWD: in these rules. The same people keep sudo; it now asks '
                               'for their own password.',
                       risk='caution', risk_note=self.fix_risk_note, blockers=blockers)

    def manual(self, h, f):
        return ('# Keep passwordless sudo only for the commands your robot needs, for example:\n'
                '# echo "jetson ALL=(root) NOPASSWD: /usr/bin/jetson_clocks" | sudo tee /etc/sudoers.d/robot\n'
                'sudo visudo -c')


@register
class GuiAutologin(Check):
    id = 'gui-autologin'
    title = 'The desktop logs in automatically'
    ok_title = 'The desktop asks who you are'
    category = 'Accounts'
    severity = 'medium'
    profile = 'recommended'
    why = ('Anyone who plugs a screen and keyboard into the robot gets a logged-in desktop, a terminal and '
           'often passwordless sudo. Auto-login is a first-boot option many people tick on a dev kit.')

    def _lines(self, h):
        out = []
        for path in ('/etc/gdm3/custom.conf', '/etc/gdm3/daemon.conf', '/etc/gdm/custom.conf'):
            for line in (h.read(path) or '').split('\n'):
                if re.match(r'^\s*AutomaticLoginEnable\s*=\s*(true|1|yes)\s*$', line, re.I):
                    out.append((path, line, 'gdm'))
                if re.match(r'^\s*TimedLoginEnable\s*=\s*(true|1|yes)\s*$', line, re.I):
                    out.append((path, line, 'gdm-timed'))
        for path in ['/etc/lightdm/lightdm.conf'] + h.glob('/etc/lightdm/lightdm.conf.d/*.conf'):
            for line in (h.read(path) or '').split('\n'):
                if re.match(r'^\s*autologin-user\s*=\s*\S+', line):
                    out.append((path, line, 'lightdm'))
        return out

    def audit(self, h):
        lines = self._lines(h)
        if lines:
            return fail('Automatic login is on', ['%s: %s' % (p, l.strip()) for p, l, _ in lines], lines=lines)
        return ok()

    def plan(self, h, f, options=None):
        ops = []
        for path, line, kind in f.data['lines']:
            if kind.startswith('gdm'):
                new = re.sub(r'=\s*\S+', '=false', line, count=1)
            else:
                new = '#' + line + '  # disabled by jetson_hardening'
            ops.append(ReplaceLine(path, line, new))
        return FixPlan(self.id, 'Turn off automatic desktop login', ops,
                       summary='Takes effect at the next boot. Your current session stays open.',
                       risk='caution',
                       risk_note='Apps that start with the desktop session (autostart GUIs, a kiosk screen) '
                                 'will wait until someone logs in.')


@register
class RootPassword(Check):
    id = 'root-password'
    title = 'root can log in with a password'
    ok_title = 'root has no password (use sudo)'
    category = 'Accounts'
    severity = 'low'
    profile = 'strict'
    why = 'Ubuntu locks root by default. A root password is one more secret to leak, and works on the serial console.'

    def audit(self, h):
        sh = h.shadow()
        if sh is None:
            return unknown('Needs sudo to read /etc/shadow.')
        hsh = sh.get('root', '!')
        if hsh and hsh[0] not in '!*':
            return fail('root has a password')
        return ok()

    def plan(self, h, f, options=None):
        if not util.sudo_users(h):
            return FixPlan(self.id, 'Lock root\'s password', [], blockers=[
                'No other account can use sudo, so locking root could lock you out.'])
        return FixPlan(self.id, 'Lock root\'s password', [Command(['passwd', '-l', 'root'], ['passwd', '-u', 'root'])],
                       summary='sudo keeps working. Undo unlocks the same password.', risk='caution',
                       risk_note='You can no longer use "su" or log in as root on the console with that password.')


@register
class DockerGroup(Check):
    id = 'docker-group'
    title = 'Users in the docker group are root without a password'
    ok_title = 'Nobody is in the docker group'
    category = 'Accounts'
    severity = 'low'
    profile = 'strict'
    why = ('Anyone in the docker group can start a privileged container that mounts the whole disk. On most '
           'Jetsons that is the default user, so it is effectively passwordless root.')
    refs = (('Docker: the docker group grants root-level privileges',
             'https://docs.docker.com/engine/security/#docker-daemon-attack-surface'),)

    def audit(self, h):
        if 'docker' not in h.groups():
            return na('Docker is not installed.')
        members = [m for m in h.group_members('docker') if m != 'root']
        if members:
            return fail('In the docker group: ' + ', '.join(members), users=members)
        return ok()

    def plan(self, h, f, options=None):
        ops = [Command(['gpasswd', '-d', u, 'docker'], ['gpasswd', '-a', u, 'docker']) for u in f.data['users']]
        return FixPlan(self.id, 'Remove users from the docker group', ops,
                       summary='They can still use Docker with sudo. Takes effect at their next login.',
                       risk='caution', risk_note='docker commands and scripts run as these users will need sudo.')


@register
class HomePermissions(Check):
    id = 'home-permissions'
    title = 'Home folders are readable by other accounts'
    ok_title = 'Home folders are private'
    category = 'Accounts'
    severity = 'low'
    profile = 'strict'
    why = ('Home folders hold SSH keys, API tokens, model weights and your code. Older Ubuntu releases (JetPack 4 '
           'and 5) create them readable by every account, including services.')

    def audit(self, h):
        bad = []
        for u in h.login_users():
            if u['uid'] == 0:
                continue
            st = h.lstat(u['home'])
            if st and (st.st_mode & 0o007):
                bad.append((u['home'], st.st_mode & 0o777, u['uid']))
        if bad:
            return fail(', '.join('%s (%s)' % (p, oct(m)[2:]) for p, m, _ in bad), homes=[(p, u) for p, _, u in bad])
        return ok()

    def plan(self, h, f, options=None):
        return FixPlan(self.id, 'Make home folders private',
                       [Chmod(p, 0o7750, owner=u) for p, u in f.data['homes']],
                       summary='Sets each home folder to 750 (owner and group only).', risk='caution',
                       risk_note='Services running as other users can no longer read files in these folders.')
