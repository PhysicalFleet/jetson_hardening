# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""Kernel settings (sysctl), AppArmor and USB storage."""

import os
import re

from ..core import Check, FixPlan, register, ok, fail, na, unknown
from ..ops import Block, Sysctl, WriteFile, Unit

SYSCTL_FILE = '/etc/sysctl.d/99-zz-jetson-hardening.conf'


class SysctlCheck(Check):
    category = 'Kernel'
    values = {}            # key -> wanted value (string)
    minimum = False        # True: any value >= wanted passes
    pass_at = {}           # with minimum: a lower value that still passes (key -> value)
    fix_risk = 'safe'

    def good(self, key, val):
        want = self.values[key]
        if val is None:
            return None
        if self.minimum:
            try:
                return int(val) >= int(self.pass_at.get(key, want))
            except ValueError:
                return False
        return val.split() == want.split()

    def audit(self, h):
        conf = h.sysctl_configured()
        bad, missing, persist = [], 0, []
        for key in self.values:
            run = h.sysctl(key)
            cfg = conf.get(key)
            if run is None and h.mode != 'offline':
                missing += 1
                continue
            val = run if run is not None else (cfg[0] if cfg else None)
            g = self.good(key, val)
            if g is None:
                missing += 1
                continue
            if not g:
                bad.append('%s = %s (should be %s%s)' % (key, val, self.values[key], ' or more' if self.minimum else ''))
            elif cfg and not self.good(key, cfg[0]):
                persist.append('%s is %s now, but %s sets %s, so it changes back at the next boot' % (
                    key, val, cfg[1], cfg[0]))
        if missing == len(self.values):
            if h.mode == 'offline':
                return unknown('Not set in /etc/sysctl.d; the runtime value depends on the kernel.')
            return na('This kernel does not have %s.' % ', '.join(self.values))
        if bad or persist:
            return fail('; '.join(bad + persist) if len(bad + persist) == 1 else '%d settings to change' % len(bad + persist),
                        bad + persist)
        return ok(', '.join('%s = %s' % (k, h.sysctl(k) or (conf.get(k) or ('?',))[0]) for k in self.values))

    def plan(self, h, f, options=None):
        keys = [k for k in self.values if h.sysctl(k) is not None or h.mode == 'offline']
        text = ''.join('%s = %s\n' % (k, self.values[k]) for k in keys)
        ops = [Block(SYSCTL_FILE, self.id, text)] + [Sysctl(k, self.values[k]) for k in keys]
        detail = ('%s = %s' % (keys[0], self.values[keys[0]])) if len(keys) == 1 else '%d settings' % len(keys)
        return FixPlan(self.id, self.fix_title or ('%s (%s)' % (self.ok_title, detail)), ops,
                       summary='Applies now and at every boot (%s).' % SYSCTL_FILE,
                       risk=self.fix_risk, risk_note=self.fix_risk_note)

    fix_title = ''


def sysctl_check(id, title, ok_title, values, severity, profile, why, cis=None, minimum=False, risk='safe',
                 risk_note='', fix_title='', pass_at=None):
    cls = type(id.replace('-', '_'), (SysctlCheck,), dict(
        id=id, title=title, ok_title=ok_title, values=values, severity=severity, profile=profile, why=why,
        cis=cis, minimum=minimum, fix_risk=risk, fix_risk_note=risk_note, fix_title=fix_title, pass_at=pass_at or {}))
    return register(cls)


sysctl_check('kernel-aslr', 'Memory layout randomization (ASLR) is weakened', 'ASLR is fully on',
             {'kernel.randomize_va_space': '2'}, 'medium', 'essentials',
             'ASLR makes memory-corruption bugs in your robot stack (camera drivers, parsers, network code) much '
             'harder to exploit. Some performance guides tell you to turn it off.',
             cis='1.5.1')
sysctl_check('kernel-protected-links', 'Hard and symbolic link protections are off', 'Link protections are on',
             {'fs.protected_hardlinks': '1', 'fs.protected_symlinks': '1'}, 'medium', 'essentials',
             'Stops a whole class of attacks where a local program tricks a root service into writing through a link in /tmp.')
sysctl_check('kernel-ptrace', 'Any program can attach to and read other programs', 'Process tracing is restricted',
             {'kernel.yama.ptrace_scope': '1'}, 'medium', 'recommended',
             'Without this, any compromised process can read the memory of your other processes as the same user, '
             'including keys and tokens.', cis='1.5.2', minimum=True,
             risk_note='Debuggers can only attach to their own child processes unless run with sudo.')
sysctl_check('kernel-pointers', 'Kernel addresses are visible to every user', 'Kernel addresses are hidden',
             {'kernel.kptr_restrict': '1'}, 'low', 'recommended',
             'Leaked kernel addresses help an attacker turn a kernel bug into root.', minimum=True, cis='1.5.8 (24.04 v2)')
sysctl_check('kernel-dmesg', 'Every user can read the kernel log', 'Only root reads the kernel log',
             {'kernel.dmesg_restrict': '1'}, 'low', 'recommended',
             'The kernel log shows hardware details and kernel addresses that help attackers.',
             risk_note='"dmesg" needs sudo.', cis='1.5.5 (24.04 v2)')
sysctl_check('kernel-suid-dumps', 'Programs that change user can dump memory to disk', 'Privileged core dumps are off',
             {'fs.suid_dumpable': '0'}, 'low', 'recommended',
             'A crash of a setuid program could write root\'s secrets to a core file.', cis='1.5.3')
sysctl_check('net-redirects', 'The network stack accepts ICMP redirects', 'ICMP redirects are ignored',
             {'net.ipv4.conf.all.accept_redirects': '0', 'net.ipv4.conf.default.accept_redirects': '0',
              'net.ipv6.conf.all.accept_redirects': '0', 'net.ipv6.conf.default.accept_redirects': '0'},
             'low', 'recommended',
             'Anyone on the same network can reroute this machine\'s traffic through themselves with a forged redirect.',
             cis='3.3.x')
sysctl_check('net-send-redirects', 'This machine sends ICMP redirects like a router', 'ICMP redirects are not sent',
             {'net.ipv4.conf.all.send_redirects': '0', 'net.ipv4.conf.default.send_redirects': '0'},
             'low', 'recommended', 'Only routers should send redirects; it leaks routing information.',
             cis='3.3.x')
sysctl_check('net-source-route', 'Source-routed packets are accepted', 'Source-routed packets are refused',
             {'net.ipv4.conf.all.accept_source_route': '0', 'net.ipv4.conf.default.accept_source_route': '0',
              'net.ipv6.conf.all.accept_source_route': '0', 'net.ipv6.conf.default.accept_source_route': '0'},
             'low', 'recommended', 'Source routing lets a sender choose the path, which can bypass network filters.',
             cis='3.3.x')
sysctl_check('net-syncookies', 'SYN flood protection is off', 'SYN cookies are on',
             {'net.ipv4.tcp_syncookies': '1'}, 'low', 'recommended',
             'Keeps SSH and your services reachable during a SYN flood.', cis='3.3.x')
sysctl_check('net-icmp-broadcast', 'The machine answers broadcast pings', 'Broadcast pings are ignored',
             {'net.ipv4.icmp_echo_ignore_broadcasts': '1'}, 'low', 'recommended',
             'Answering broadcast pings lets this machine be used to amplify attacks (smurf).',
             cis='3.3.x')
sysctl_check('net-bogus-icmp', 'Bogus ICMP error responses are logged', 'Bogus ICMP responses are ignored',
             {'net.ipv4.icmp_ignore_bogus_error_responses': '1'}, 'low', 'strict',
             'Stops log spam from malformed ICMP errors filling small eMMC and SD cards.', cis='3.3.x')
sysctl_check('net-martians', 'Packets with impossible addresses are not logged', 'Martian packets are logged',
             {'net.ipv4.conf.all.log_martians': '1', 'net.ipv4.conf.default.log_martians': '1'}, 'low', 'strict',
             'Logs spoofed packets, an early sign of someone probing the network.', cis='3.3.x')
sysctl_check('net-rp-filter', 'Reverse path filtering is not strict', 'Reverse path filtering is strict',
             {'net.ipv4.conf.all.rp_filter': '1', 'net.ipv4.conf.default.rp_filter': '1'}, 'low', 'strict',
             'Drops packets with forged source addresses.', cis='3.3.x', risk='caution',
             risk_note='Machines on two networks at once (Wi-Fi plus Ethernet to a robot arm) may drop valid traffic '
                       'with asymmetric routes.')
sysctl_check('kernel-perf', 'Any user can use kernel performance events', 'Performance events are restricted',
             {'kernel.perf_event_paranoid': '2'}, 'low', 'strict',
             'perf events have been a source of kernel bugs and side channels.', minimum=True, risk='caution',
             risk_note='Profilers such as perf and Nsight Systems need sudo for system-wide traces.')
sysctl_check('kernel-bpf', 'Unprivileged users can load BPF programs', 'Unprivileged BPF is off',
             {'kernel.unprivileged_bpf_disabled': '2'}, 'low', 'strict',
             'Unprivileged BPF has been used in several kernel privilege-escalation exploits. NVIDIA\'s L4T kernels do '
             'not always ship Ubuntu\'s defaults. (Set to 2, which root can still undo; 1 is permanent until reboot.)',
             minimum=True, pass_at={'kernel.unprivileged_bpf_disabled': '1'})


@register
class AppArmor(Check):
    id = 'apparmor'
    title = 'AppArmor is off'
    ok_title = 'AppArmor is on'
    category = 'Kernel'
    severity = 'medium'
    profile = 'recommended'
    cis = '1.3.1.1-4'
    why = ('AppArmor confines services (and Docker containers, through the docker-default profile) so a bug in one '
           'of them can\'t read or change the rest of the system.')

    def audit(self, h):
        if h.mode == 'offline':
            return unknown('Needs a running system.')
        en = (h.read('/sys/module/apparmor/parameters/enabled') or '').strip()
        if en != 'Y':
            return fail('The kernel was started without AppArmor', kernel=True)
        profiles = h.read('/sys/kernel/security/apparmor/profiles')
        if profiles is None and not h.is_root_user():
            return unknown('Needs sudo to list AppArmor profiles.')
        n = len([l for l in (profiles or '').splitlines() if '(enforce)' in l])
        u = h.unit('apparmor.service')
        if n == 0:
            return fail('AppArmor is on in the kernel but no profile is loaded', unit=u['exists'])
        return ok('%d profiles enforced.' % n)

    def plan(self, h, f, options=None):
        if f.data.get('kernel') or not f.data.get('unit'):
            return None
        return FixPlan(self.id, 'Start AppArmor', [Unit('apparmor.service', 'enable')],
                       summary='Enables and starts apparmor.service, which loads the profiles in /etc/apparmor.d.',
                       risk='caution', risk_note='A service whose profile is too strict could fail; undo stops AppArmor again.')

    def manual(self, h, f):
        if f.data.get('kernel'):
            return ('# AppArmor must be enabled on the kernel command line, which lives in the bootloader config\n'
                    '# (/boot/extlinux/extlinux.conf, APPEND line: add "apparmor=1 security=apparmor").\n'
                    '# This tool never edits boot configuration; make this change on a machine you can reach\n'
                    '# over the serial console in case it does not boot.')
        return 'sudo systemctl enable --now apparmor'


@register
class UsbStorage(Check):
    id = 'usb-storage'
    title = 'USB drives can be plugged in and mounted'
    ok_title = 'USB storage is blocked'
    category = 'Physical access'
    severity = 'low'
    profile = 'strict'
    why = ('Anyone near a robot can plug in a USB stick to copy your models and data or bring in malware. If the '
           'machine never needs USB drives, block the driver.')
    fix_risk = 'caution'
    fix_risk_note = 'USB drives stop working (for example copying rosbags off the robot). Drives mounted now stay mounted.'
    FILE = '/etc/modprobe.d/jetson-hardening-usb-storage.conf'

    def _release(self, h):
        if h.mode == 'demo':
            return h.state().get('kernel_release', '5.15.148-tegra')
        if h.mode == 'live':
            return os.uname().release
        rels = h.listdir('/lib/modules')
        return rels[-1] if rels else ''

    def audit(self, h):
        rel = self._release(h)
        builtin = h.read('/lib/modules/%s/modules.builtin' % rel) or ''
        if re.search(r'/usb-storage\.ko$', builtin, re.M):
            return na('usb-storage is built into this kernel, so it can\'t be blocked with modprobe. '
                      'Watchdogs or USBGuard can block devices instead.')
        for p in h.glob('/etc/modprobe.d/*.conf') + h.glob('/lib/modprobe.d/*.conf'):
            text = h.read(p) or ''
            if re.search(r'^\s*install\s+usb[-_]storage\s+/bin/(false|true)', text, re.M):
                return ok('Blocked in %s.' % p)
        return fail('The usb-storage driver can load')

    def plan(self, h, f, options=None):
        return FixPlan(self.id, 'Block USB storage', [WriteFile(self.FILE, (
            '# Added by jetson_hardening (usb-storage). Undo: sudo python3 run.py undo\n'
            'install usb-storage /bin/false\nblacklist usb-storage\ninstall uas /bin/false\nblacklist uas\n'))],
            summary='New USB drives will not mount.', risk='caution', risk_note=self.fix_risk_note)
