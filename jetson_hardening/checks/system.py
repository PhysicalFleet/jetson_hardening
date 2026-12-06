# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""Updates, time, audit logging, file permissions and the desktop."""

import os
import re
import time

from ..core import Check, FixPlan, register, ok, fail, na, unknown, info
from ..ops import AptInstall, WriteFile, Unit, Chmod, DefaultTarget, Block
from .. import util

AUTO_UPGRADES = '/etc/apt/apt.conf.d/20auto-upgrades'
AUTO_UPGRADES_TEXT = 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n'
NO_REBOOT_FILE = '/etc/apt/apt.conf.d/52jetson-hardening-unattended'


def apt_conf_value(h, key):
    val = None
    for p in h.glob('/etc/apt/apt.conf.d/*'):
        for m in re.finditer(r'^\s*%s\s+"([^"]*)"\s*;' % re.escape(key), h.read(p) or '', re.M):
            val = m.group(1)
    return val


@register
class UnattendedUpgrades(Check):
    id = 'unattended-upgrades'
    title = 'Security updates are not installed automatically'
    ok_title = 'Ubuntu security updates install automatically'
    category = 'Updates'
    severity = 'medium'
    profile = 'recommended'
    cis = '1.2.2.1'
    why = ('A robot in the field is rarely logged into. Without automatic security updates, a fixed OpenSSL or '
           'OpenSSH bug stays open on it for months.')
    fix_risk = 'caution'
    fix_risk_note = ('Ubuntu security updates install in the background each day; a service using an updated library '
                     'may be restarted. The machine never reboots by itself, and NVIDIA L4T packages (kernel, '
                     'bootloader) are left for you to update deliberately.')

    def audit(self, h):
        installed = 'unattended-upgrades' in h.packages()
        on = apt_conf_value(h, 'APT::Periodic::Unattended-Upgrade')
        if installed and on not in (None, '0'):
            return ok('unattended-upgrades is on.')
        if not installed:
            return fail('unattended-upgrades is not installed')
        return fail('unattended-upgrades is installed but turned off (APT::Periodic::Unattended-Upgrade "%s")' % on)

    def plan(self, h, f, options=None):
        ops = [AptInstall(['unattended-upgrades']),
               WriteFile(AUTO_UPGRADES, AUTO_UPGRADES_TEXT, mode=0o644),
               Block(NO_REBOOT_FILE, 'unattended-upgrades',
                     '// A robot must not reboot in the middle of a task.\nUnattended-Upgrade::Automatic-Reboot "false";\n')]
        return FixPlan(self.id, 'Install Ubuntu security updates automatically', ops,
                       summary='Turns on daily Ubuntu security updates, with automatic reboots off.',
                       risk='caution', risk_note=self.fix_risk_note)


@register
class PendingSecurityUpdates(Check):
    id = 'security-updates'
    title = 'Security updates are waiting to be installed'
    ok_title = 'No security updates waiting'
    category = 'Updates'
    severity = 'high'
    profile = 'essentials'
    cis = '1.2.2.1'
    why = 'Each one fixes a published vulnerability that attackers can look up.'

    def audit(self, h):
        if h.mode == 'offline':
            return unknown('Needs a running system.')
        lists_age = self._lists_age(h)
        rc, out, err = h.run(['apt-get', '-s', '-o', 'Debug::NoLocking=1', 'upgrade'], timeout=120)
        if rc != 0:
            return unknown('Could not simulate an upgrade: %s' % (err or out).strip()[-200:])
        sec, l4t, total = [], [], 0
        for line in out.splitlines():
            m = re.match(r'^Inst (\S+) (?:\[(\S+)\] )?\((\S+) (.+?)\)', line)
            if not m:
                continue
            total += 1
            name, old, new, origin = m.groups()
            if name.startswith('nvidia-l4t'):
                l4t.append('%s %s -> %s' % (name, old or '?', new))
            if '-security' in origin or 'security' in origin.lower():
                sec.append('%s %s -> %s' % (name, old or '?', new))
        details = []
        if lists_age is not None and lists_age > 30:
            details.append('The package lists are %d days old: run "sudo apt update" to see newer fixes.' % lists_age)
        if l4t:
            details.append('%d NVIDIA L4T package update%s available (installed separately, see below).' % (
                len(l4t), '' if len(l4t) == 1 else 's'))
        if sec:
            return fail('%d security update%s waiting' % (len(sec), '' if len(sec) == 1 else 's'),
                        details + sec[:20] + (['... and %d more' % (len(sec) - 20)] if len(sec) > 20 else []),
                        count=len(sec), l4t=bool(l4t))
        if lists_age is not None and lists_age > 30:
            return fail('Package lists not refreshed for %d days' % lists_age, details, severity='low')
        return ok('%d update%s available, none from the security pocket.' % (total, '' if total == 1 else 's')
                  if total else 'Up to date with the downloaded package lists.', details)

    def _lists_age(self, h):
        stamps = [h.lstat('/var/lib/apt/periodic/update-success-stamp')]
        stamps += [h.lstat(p) for p in h.glob('/var/lib/apt/lists/*_InRelease')[:5]]
        stamps = [s for s in stamps if s]
        if not stamps:
            return None
        return int((time.time() - max(s.st_mtime for s in stamps)) / 86400)

    def manual(self, h, f):
        return ('sudo apt update\nsudo apt upgrade\n'
                '# nvidia-l4t-* updates can update the boot firmware: do them with stable power,\n'
                '# not over a flaky link, and reboot afterwards.')


@register
class RebootRequired(Check):
    id = 'reboot-required'
    title = 'Installed updates are waiting for a reboot'
    ok_title = 'No reboot pending'
    category = 'Updates'
    severity = 'low'
    profile = 'recommended'
    why = 'A patched kernel or library only protects you after a reboot; until then the old, vulnerable code runs.'

    def audit(self, h):
        if not h.exists('/var/run/reboot-required') and not h.exists('/run/reboot-required'):
            return ok()
        pkgs = (h.read('/var/run/reboot-required.pkgs') or h.read('/run/reboot-required.pkgs') or '').split()
        return fail('Reboot required' + (' for ' + ', '.join(sorted(set(pkgs))[:8]) if pkgs else ''))

    def manual(self, h, f):
        return 'sudo reboot   # when the robot is idle'


@register
class TimeSync(Check):
    id = 'time-sync'
    title = 'The clock is not synchronized'
    ok_title = 'The clock is synchronized'
    category = 'System'
    severity = 'medium'
    profile = 'recommended'
    cis = '2.3.x'
    why = ('Most Jetson carrier boards have no clock battery, so they boot with the wrong time. Then TLS certificates, '
           'signed updates and log timelines all break. A time service fixes it as soon as there is a network.')

    def audit(self, h):
        for u in ('systemd-timesyncd.service', 'chrony.service', 'chronyd.service', 'ntp.service', 'ntpsec.service'):
            st = h.unit(u)
            if st['active'] == 'active' or (h.mode == 'offline' and st['enabled'] == 'enabled'):
                return ok('%s is running.' % u)
        if h.mode == 'offline':
            return unknown('No time service is enabled in this image.')
        return fail('No time service is running', ts=h.unit('systemd-timesyncd.service')['exists'])

    def plan(self, h, f, options=None):
        ops = [] if f.data.get('ts') else [AptInstall(['systemd-timesyncd'])]
        ops.append(Unit('systemd-timesyncd.service', 'enable'))
        return FixPlan(self.id, 'Start systemd-timesyncd', ops,
                       summary='Syncs the clock with ntp.ubuntu.com (change it in /etc/systemd/timesyncd.conf).',
                       risk='safe')


AUDIT_RULES = '''## Added by jetson_hardening: who changed accounts, sudo, SSH and the time.
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d/ -p wa -k scope
-w /etc/ssh/sshd_config -p wa -k sshd
-w /etc/ssh/sshd_config.d/ -p wa -k sshd
-w /var/log/sudo.log -p wa -k actions
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k modules
'''


@register
class Auditd(Check):
    id = 'auditd'
    title = 'There is no audit log of security-relevant changes'
    ok_title = 'auditd records security-relevant changes'
    category = 'System'
    severity = 'low'
    profile = 'strict'
    cis = '6.2.1.1-2 (22.04: 6.3.1.x)'
    why = ('When something goes wrong on a robot in the field, the audit log tells you who changed accounts, sudo '
           'rules or SSH settings, and when. Logs are capped at 40 MB.')
    fix_risk = 'caution'
    fix_risk_note = 'Uses a little CPU and up to about 40 MB of disk for logs.'

    def audit(self, h):
        st = h.unit('auditd.service')
        if 'auditd' not in h.packages() and not st['exists']:
            return fail('auditd is not installed')
        if st['active'] != 'active' and not (h.mode == 'offline' and st['enabled'] == 'enabled'):
            return fail('auditd is installed but not running', installed=True)
        return ok()

    def plan(self, h, f, options=None):
        ops = [AptInstall(['auditd']),
               WriteFile('/etc/audit/rules.d/60-jetson-hardening.rules', AUDIT_RULES, mode=0o640),
               Unit('auditd.service', 'enable')]
        return FixPlan(self.id, 'Install and start auditd with a small rule set', ops,
                       after=[['augenrules', '--load']],
                       summary='Watches accounts, sudo rules, SSH settings, clock changes and kernel modules.',
                       risk='caution', risk_note=self.fix_risk_note)


@register
class WorldWritable(Check):
    id = 'world-writable'
    title = 'System files that any user can change'
    ok_title = 'No world-writable system files'
    category = 'System'
    severity = 'medium'
    profile = 'recommended'
    cis = '7.1.11'
    why = ('A world-writable file in /etc, /usr or /opt lets any program, including a compromised one, change what '
           'root runs. Kit installers often chmod 777 their folders to make demos work.')
    fix_risk = 'caution'
    fix_risk_note = 'A vendor app that writes into its own folder as a normal user may need its folder owned by that user instead.'

    def audit(self, h):
        found, truncated = h.cached('world_writable', lambda: util.world_writable_scan(h))
        if not found:
            return ok('Scanned /etc, /usr, /opt, /var/lib, /boot, /lib and /srv.')
        lines = ['%s %s (%s)' % (kind, p, oct(m)[2:]) for p, m, kind in found[:30]]
        if len(found) > 30 or truncated:
            lines.append('... more not shown' if truncated else '... and %d more' % (len(found) - 30))
        return fail('%d%s world-writable path%s' % (len(found), '+' if truncated else '', '' if len(found) == 1 else 's'),
                    lines, paths=[(p, m) for p, m, _ in found])

    def plan(self, h, f, options=None):
        ops = [Chmod(p, 0o7775) for p, m in f.data['paths']]
        return FixPlan(self.id, 'Remove write access for other users', ops,
                       summary='Runs chmod o-w on %d path%s. Owners and groups keep their access.' % (
                           len(ops), '' if len(ops) == 1 else 's'), risk='caution', risk_note=self.fix_risk_note)


@register
class DesktopOnRobot(Check):
    id = 'desktop-boot'
    title = 'The full desktop starts at boot'
    ok_title = 'Boots without a desktop'
    category = 'System'
    severity = 'low'
    profile = 'strict'
    why = ('A deployed robot rarely needs GNOME. The desktop brings screen sharing, auto-login, a browser and a large '
           'attack surface, and costs about 0.5 to 1 GB of memory you could give to your models.')
    fix_risk = 'caution'
    fix_risk_note = ('From the next boot there is no desktop on a connected monitor (a text login instead). Your apps '
                     'and SSH are not affected. Undo brings the desktop back.')

    def audit(self, h):
        t = h.default_target()
        if t == 'graphical.target' and (h.unit('gdm.service')['exists'] or h.unit('gdm3.service')['exists']
                                        or h.unit('lightdm.service')['exists'] or h.unit('display-manager.service')['exists']):
            return fail('Default boot target is graphical.target')
        return ok('Default boot target is %s.' % t)

    def plan(self, h, f, options=None):
        return FixPlan(self.id, 'Boot to a text console (no desktop)', [DefaultTarget('multi-user.target')],
                       summary='Sets the default target to multi-user.target. Takes effect at the next boot.',
                       risk='caution', risk_note=self.fix_risk_note)
