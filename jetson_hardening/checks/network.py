# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""What this machine exposes to the network, the firewall, USB networking, serial consoles, radios."""

import re

from ..core import Check, FixPlan, register, ok, fail, na, unknown, info
from ..ops import (AptInstall, Command, Snapshot, Unit, UfwState, SysctlKeep, ufw_enabled, ufw_sysctl_keys)
from .. import util

LOOPBACK = ('127.', '::1')


def exposed(h):
    """Sockets reachable from other machines (bound to all or to a non-loopback address)."""
    out = []
    for s in h.sockets():
        ip = s['ip']
        if ip.startswith(LOOPBACK) or ip.startswith('fe80') and s['proto'] == 'udp':
            continue
        out.append(s)
    return out


def _units_for(socks):
    units = []
    for s in socks:
        u = s.get('unit')
        if u and u.endswith('.service') and u not in units:
            units.append(u)
    return units


def _fmt(s):
    who = s.get('process') or '?'
    unit = (' via %s' % s['unit']) if s.get('unit') and s['unit'].endswith('.service') else ''
    return '%s %s:%d  %s%s' % (s['proto'].upper(), s['ip'], s['port'], who, unit)


def classify(s):
    """Name a well-known service from its port or process."""
    cmd = (s.get('cmdline') or '') + ' ' + (s.get('process') or '')
    p, proto = s['port'], s['proto']
    if 'jupyter' in cmd or (proto == 'tcp' and 8888 <= p <= 8899 and 'python' in cmd):
        return 'jupyter'
    if re.search(r'x11vnc|vino-server|Xvnc|Xtigervnc|vncserver|gnome-remote-desktop|grd', cmd) or \
            (proto == 'tcp' and 5900 <= p <= 5910):
        return 'vnc'
    if 'xrdp' in cmd or (proto == 'tcp' and p == 3389):
        return 'rdp'
    if 'dockerd' in cmd and proto == 'tcp' and p in (2375, 2376):
        return 'docker-tcp'
    if p == 11311 or 'rosmaster' in cmd:
        return 'ros1'
    if 'rosbridge' in cmd or (proto == 'tcp' and p == 9090 and 'python' in cmd):
        return 'rosbridge'
    if 'foxglove_bridge' in cmd or (proto == 'tcp' and p == 8765):
        return 'foxglove'
    if proto == 'udp' and 7400 <= p <= 7700:
        return 'dds'
    if 'zenohd' in cmd or 'rmw_zenohd' in cmd or (proto == 'tcp' and p == 7447):
        return 'zenoh'
    if proto == 'tcp' and p == 22 or 'sshd' in cmd:
        return 'ssh'
    if 'avahi' in cmd or (proto == 'udp' and p == 5353):
        return 'mdns'
    return 'other'


def jupyter_open(h, socks):
    """True if a Jupyter server runs without a token or password."""
    for s in socks:
        c = s.get('cmdline') or ''
        if re.search(r"--(NotebookApp|ServerApp|IdentityProvider)\.token=(''|\"\"|\s|$)", c) and \
                not re.search(r'--(NotebookApp|ServerApp|PasswordIdentityProvider)\.(hashed_)?password=\S', c):
            return True
    for path in h.glob('/home/*/.jupyter/jupyter_*config.py') + h.glob('/root/.jupyter/jupyter_*config.py'):
        text = h.read(path) or ''
        if re.search(r"^\s*c\.(NotebookApp|ServerApp|IdentityProvider)\.token\s*=\s*(''|\"\")", text, re.M) and \
                not re.search(r"^\s*c\.(NotebookApp|ServerApp|PasswordIdentityProvider)\.(hashed_)?password\s*=\s*['\"].+['\"]", text, re.M):
            return True
    return False


class ServiceCheck(Check):
    category = 'Network'
    kinds = ()
    fix_risk = 'caution'

    def matches(self, h):
        return [s for s in exposed(h) if classify(s) in self.kinds]

    def audit(self, h):
        if not h.runtime:
            return unknown('Needs a running system (not an offline image).')
        socks = self.matches(h)
        if not socks:
            return ok()
        return self.found(h, socks)

    def found(self, h, socks):
        return fail(self.summary(socks), [_fmt(s) for s in socks], units=_units_for(socks))

    def summary(self, socks):
        ports = sorted({'%s/%d' % (s['proto'], s['port']) for s in socks})
        return 'Reachable from the network on ' + ', '.join(ports)

    def plan(self, h, f, options=None):
        units = [u for u in f.data.get('units', []) if h.unit(u)['exists']]
        if not units:
            return None
        return FixPlan(self.id, self.fix_title, [Unit(u, 'disable') for u in units],
                       summary='Stops and disables %s. Undo starts and enables it again.' % ', '.join(units),
                       risk=self.fix_risk, risk_note=self.fix_risk_note)

    fix_title = 'Stop the service'


@register
class Jupyter(ServiceCheck):
    id = 'jupyter-exposed'
    title = 'Jupyter is open to the network'
    ok_title = 'No Jupyter server is open to the network'
    severity = 'high'
    profile = 'essentials'
    kinds = ('jupyter',)
    why = ('A Jupyter server runs any code it is sent, with the rights of its user (often with passwordless sudo). '
           'JetBot and course images start one on port 8888 with a published password.')
    fix_title = 'Stop the Jupyter service'
    fix_risk_note = 'Notebooks served from this machine stop. Run Jupyter on localhost and use "ssh -L 8888:localhost:8888".'

    def found(self, h, socks):
        sev = 'critical' if jupyter_open(h, socks) else None
        f = fail(self.summary(socks) + (' with no token or password' if sev else ''), [_fmt(s) for s in socks],
                 severity=sev, units=_units_for(socks))
        return f

    def manual(self, h, f):
        return ('# Keep Jupyter, but only on localhost, then reach it through SSH:\n'
                'jupyter lab --ip=127.0.0.1 --port=8888\n'
                '# from your laptop: ssh -L 8888:localhost:8888 <user>@<jetson>')


@register
class RemoteDesktop(ServiceCheck):
    id = 'remote-desktop-exposed'
    title = 'Remote desktop (VNC or RDP) is open to the network'
    ok_title = 'No remote desktop is open to the network'
    severity = 'high'
    profile = 'essentials'
    kinds = ('vnc', 'rdp')
    why = ('VNC usually has a short password or none, and sends the screen unencrypted. Jetson guides often set up '
           'x11vnc or desktop sharing with a weak password so the kit can be used without a monitor.')
    fix_title = 'Stop the remote desktop service'
    fix_risk_note = 'You lose the remote desktop. Tunnel it instead: ssh -L 5900:localhost:5900 <user>@<jetson>.'

    def found(self, h, socks):
        nopw = any('-nopw' in (s.get('cmdline') or '') for s in socks)
        units = _units_for(socks)
        if any(classify(s) == 'rdp' for s in socks):
            for extra in ('xrdp-sesman.service',):
                if h.unit(extra)['exists'] and extra not in units:
                    units.append(extra)
        return fail(self.summary(socks) + (' with no password' if nopw else ''), [_fmt(s) for s in socks],
                    severity='critical' if nopw else None, units=units)

    def manual(self, h, f):
        return ('# Desktop sharing started from a user session (vino / gnome-remote-desktop): turn it off in\n'
                '# Settings > Sharing, or: gsettings set org.gnome.desktop.remote-access enabled false\n'
                '# For x11vnc, listen on localhost only: x11vnc -localhost -rfbauth ~/.vnc/passwd')


@register
class DockerTcp(ServiceCheck):
    auto_fix = False
    id = 'docker-tcp'
    title = 'The Docker API is open to the network'
    ok_title = 'The Docker API is not on the network'
    severity = 'critical'
    profile = 'essentials'
    kinds = ('docker-tcp',)
    why = 'Anyone who can reach port 2375 can run a privileged container and own the machine. No password is involved.'

    def found(self, h, socks):
        tls = all(s['port'] == 2376 for s in socks)
        return fail(self.summary(socks) + (' (TLS)' if tls else ' with no TLS'), [_fmt(s) for s in socks],
                    severity='medium' if tls else None)

    def plan(self, h, f, options=None):
        return None

    def manual(self, h, f):
        return ('# Remove "tcp://..." from "hosts" in /etc/docker/daemon.json and any -H tcp:// in\n'
                '# systemctl cat docker.service (overrides in /etc/systemd/system/docker.service.d/), then:\n'
                'sudo systemctl daemon-reload && sudo systemctl restart docker\n'
                '# Remote use: DOCKER_HOST=ssh://<user>@<jetson> docker ps')


@register
class RosExposed(ServiceCheck):
    auto_fix = False
    id = 'ros-exposed'
    title = 'ROS is reachable from the whole network'
    ok_title = 'ROS is not open to the network'
    severity = 'medium'
    profile = 'recommended'
    kinds = ('ros1', 'rosbridge', 'foxglove', 'dds', 'zenoh')
    why = ('ROS has no login. Anyone on the same network can list your topics, read camera and lidar data, and '
           'publish /cmd_vel to drive the robot. Fine on your desk, risky on a customer\'s Wi-Fi.')

    def found(self, h, socks):
        kinds = sorted({classify(s) for s in socks})
        names = {'ros1': 'ROS 1 master', 'rosbridge': 'rosbridge', 'foxglove': 'Foxglove bridge',
                 'dds': 'ROS 2 / DDS discovery', 'zenoh': 'Zenoh router'}
        sev = 'high' if set(kinds) & {'ros1', 'rosbridge'} else None
        return fail(', '.join(names[k] for k in kinds) + ' open to every network', [_fmt(s) for s in socks][:12],
                    severity=sev)

    def plan(self, h, f, options=None):
        return None

    def manual(self, h, f):
        return ('# Only this machine (ROS 2 Jazzy and newer):\n'
                'export ROS_AUTOMATIC_DISCOVERY_RANGE=LOCALHOST\n'
                '# Humble and older:\n'
                'export ROS_LOCALHOST_ONLY=1\n'
                '# Several machines: allow only your robot network in the firewall, for example\n'
                'sudo ufw allow from 192.168.1.0/24 to any port 7400:7700 proto udp\n'
                '# and consider SROS 2 (encrypted, authenticated DDS): https://docs.ros.org/en/rolling/Tutorials/Advanced/Security/Introducing-ros2-security.html')


@register
class ExposedServices(Check):
    id = 'exposed-services'
    title = 'Services reachable from the network'
    category = 'Network'
    severity = 'info'
    profile = 'essentials'
    why = 'Everything listed here can be reached by any machine on the same network unless a firewall blocks it.'

    def audit(self, h):
        if not h.runtime:
            return unknown('Needs a running system.')
        socks = exposed(h)
        tcp = [s for s in socks if s['proto'] == 'tcp']
        udp = [s for s in socks if s['proto'] == 'udp']
        if not socks:
            return ok('Nothing listens on the network.')
        lines = [_fmt(s) for s in sorted(tcp, key=lambda s: s['port'])] + \
                [_fmt(s) for s in sorted(udp, key=lambda s: s['port'])][:15]
        return info('%d TCP and %d UDP port%s open to the network' % (len(tcp), len(udp), '' if len(udp) == 1 else 's'),
                    lines)


# What /etc/ufw/sysctl.conf sets on Ubuntu, used when ufw is not installed yet.
UFW_SYSCTL_DEFAULT = ['net.ipv4.conf.default.rp_filter', 'net.ipv4.conf.all.rp_filter',
                      'net.ipv4.icmp_echo_ignore_broadcasts', 'net.ipv4.icmp_ignore_bogus_error_responses',
                      'net.ipv4.icmp_echo_ignore_all', 'net.ipv4.conf.all.log_martians',
                      'net.ipv4.conf.default.log_martians', 'net.ipv4.conf.all.accept_redirects',
                      'net.ipv4.conf.default.accept_redirects', 'net.ipv6.conf.all.accept_redirects',
                      'net.ipv6.conf.default.accept_redirects']


def ssh_ports(h):
    ports = []
    if util.ssh_server(h):
        eff = util.sshd_config(h)
        for p in eff.get('ports', []) or [util.sshd_get(h, 'port')[0] or '22']:
            for x in str(p).split():
                if x.isdigit():
                    ports.append(int(x))
    for s in h.sockets():
        # only the real sshd (a system unit), not any process that calls itself sshd
        if s.get('unit') in ('ssh.service', 'sshd.service', 'ssh.socket') and s['proto'] == 'tcp' \
                and s['port'] not in ports and not s['ip'].startswith(LOOPBACK):
            ports.append(s['port'])
    return sorted(set(ports)) or ([22] if util.ssh_server(h) else [])


def firewall_active(h):
    """(active, how)"""
    if h.which('ufw') or h.exists('/etc/ufw/ufw.conf'):
        if ufw_enabled(h):
            return True, 'ufw'
    if h.live:
        # Another firewall (nftables or plain iptables). Only a DROP policy or a DROP/REJECT rule in the input
        # chain counts: ufw leaves "-j ufw-reject-input" jumps behind after "ufw disable", which filter nothing.
        if h.which('iptables'):
            rc, out, _ = h.run(['iptables', '-S', 'INPUT'])
            if rc == 0 and re.search(r'^-P INPUT (DROP|REJECT)\b|^-A INPUT\b.*-j (DROP|REJECT)\s*$', out, re.M):
                return True, 'iptables'
        if h.which('nft'):
            rc, out, _ = h.run(['nft', 'list', 'ruleset'])
            if rc == 0:
                for chain in re.findall(r'chain \S+ \{(.*?)\n\s*\}', out, re.S):
                    if 'hook input' in chain and (re.search(r'policy drop', chain) or
                                                  re.search(r'^\s*[^#\n]*\b(drop|reject)\s*$', chain, re.M)):
                        return True, 'nftables'
    return False, None


@register
class Firewall(Check):
    id = 'firewall'
    title = 'No firewall: every service is open to the network'
    ok_title = 'The firewall is on'
    category = 'Network'
    severity = 'high'
    profile = 'recommended'
    cis = '4.2.3, 4.2.7 (22.04: 4.1.x)'
    why = ('Robots move between networks: your lab, a customer site, a hotspot. A firewall makes sure only what you '
           'chose (SSH) is reachable, whatever else a package or a ROS node happens to open.')
    fix_risk = 'access'
    fix_risk_note = ('Other machines can no longer reach services on this machine except SSH and the ones you keep '
                     'open. Multi-machine ROS 2 needs its ports kept open.')
    refs = (('Docker publishes container ports around ufw (see the DOCKER-USER chain)',
             'https://docs.docker.com/engine/network/packet-filtering-firewalls/'),)

    def audit(self, h):
        active, how = firewall_active(h)
        if h.mode == 'offline' and not active:
            return unknown('Offline image: ufw is not set to start (ENABLED=no in /etc/ufw/ufw.conf).')
        if active:
            pol = (h.read('/etc/default/ufw') or '')
            m = re.search(r'DEFAULT_INPUT_POLICY="?(\w+)', pol)
            if how == 'ufw' and m and m.group(1) == 'ACCEPT':
                return fail('ufw is on but allows all incoming traffic by default', severity='medium', default_accept=True)
            return ok('Firewall active (%s).' % how)
        socks = [s for s in exposed(h) if classify(s) not in ('ssh',)]
        details = ['Open to the network: ' + _fmt(s) for s in socks][:10]
        if h.packages().get('docker-ce') or h.packages().get('docker.io'):
            details.append('Note: ports published by Docker containers bypass ufw; see the DOCKER-USER chain.')
        return fail('No firewall is active', details, open_ports=[(s['proto'], s['port'], classify(s)) for s in socks])

    def options(self, h, f):
        seen, opts = set(), []
        for proto, port, kind in f.data.get('open_ports', []):
            key = '%s/%s' % (port, proto)
            if kind == 'dds':
                key = '7400:7700/udp'
            if key in seen:
                continue
            seen.add(key)
            label = {'dds': 'ROS 2 / DDS (UDP 7400-7700)', 'jupyter': 'Jupyter', 'vnc': 'VNC', 'rdp': 'RDP',
                     'ros1': 'ROS 1 master', 'rosbridge': 'rosbridge', 'foxglove': 'Foxglove bridge',
                     'mdns': 'mDNS (hostname.local)', 'zenoh': 'Zenoh'}.get(kind, '')
            opts.append({'id': key, 'label': ('%s %s' % (label, key)).strip(), 'default': kind in ('mdns',)})
        return opts

    def plan(self, h, f, options=None):
        options = options or {}
        ports = ssh_ports(h)
        keep = options.get('allow')
        if keep is None:
            keep = [o['id'] for o in self.options(h, f) if o['default']]
        keep = [k for k in keep if re.fullmatch(r'\d{1,5}(:\d{1,5})?/(tcp|udp)', k)]
        # SysctlKeep first so its undo runs last, after ufw is off again.
        ops = [SysctlKeep(ufw_sysctl_keys(h) or UFW_SYSCTL_DEFAULT), UfwState(), AptInstall(['ufw']),
               Snapshot(['/etc/ufw/user.rules', '/etc/ufw/user6.rules', '/etc/ufw/ufw.conf', '/etc/default/ufw'])]
        default_accept = bool(f.data.get('default_accept'))
        ops += [Command(['ufw', 'default', 'deny', 'incoming'], None)]
        if not default_accept:
            ops.append(Command(['ufw', 'default', 'allow', 'outgoing'], None))
        for p in ports:
            ops.append(Command(['ufw', 'allow', '%d/tcp' % p, 'comment', 'SSH (jetson_hardening)'], None))
        for iface in ('l4tbr0', 'usb0', 'usb1'):
            if iface in h.interfaces():
                ops.append(Command(['ufw', 'allow', 'in', 'on', iface, 'comment', 'USB cable link (jetson_hardening)'], None))
        for k in keep:
            ops.append(Command(['ufw', 'allow', k, 'comment', 'kept open (jetson_hardening)'], None))
        for ip in options.get('ui_clients', []):
            ops.append(Command(['ufw', 'allow', 'from', ip, 'to', 'any', 'port', str(options.get('ui_port', 9393)),
                                'proto', 'tcp', 'comment', 'jetson_hardening UI'], None))
        ops.append(Command(['ufw', 'reload'] if default_accept else ['ufw', '--force', 'enable'], None))
        warnings = []
        blocked = [o['label'] for o in self.options(h, f) if o['id'] not in keep]
        if blocked:
            warnings.append('These will no longer be reachable from other machines: ' + ', '.join(blocked))
        title = 'Block incoming traffic by default (allow SSH)' if default_accept else \
            'Turn on the firewall (allow SSH, block the rest)'
        return FixPlan(self.id, title, ops,
                       summary='Denies incoming connections except SSH on port %s%s. Outgoing traffic and open '
                               'sessions are not affected.' % (', '.join(map(str, ports)) or '22',
                                                               ' and the USB-C cable link' if any(
                                                                   i in h.interfaces() for i in ('l4tbr0', 'usb0')) else ''),
                       risk='access', risk_note=self.fix_risk_note, blockers=self._blockers(h, ports),
                       warnings=warnings)

    def _blockers(self, h, ports):
        from ..jetson import l4t_version, device_info
        out = []
        if not ports and h.clients([22]):
            out.append('SSH is in use but its port could not be found. Not changing the firewall.')
        v, _ = l4t_version(h)
        if v and v[0] == 39 and any(c.endswith('tegra234') for c in device_info(h)['compatible']):
            out.append('ufw is reported to fail on JetPack 7.2 on Orin (nf_tables "RULE_APPEND failed" errors that drop '
                       'SSH; https://forums.developer.nvidia.com/t/jetpack-7-2-firewall-missing-ufw-init-error/374550). '
                       'Not enabling it automatically here; set up nftables rules by hand and test them on the desk.')
        if h.live and h.which('iptables'):
            rc, out_, err = h.run(['iptables', '-S', 'INPUT'])
            if rc != 0:
                out.append('iptables does not work on this kernel (%s), so ufw would fail. Not changing the firewall.'
                           % (err or out_).strip()[-160:])
        return out

    def manual(self, h, f):
        return ('sudo ufw allow OpenSSH\nsudo ufw default deny incoming\nsudo ufw enable\n'
                '# Docker-published ports bypass ufw. To filter them, add rules to the DOCKER-USER chain.')


@register
class UsbDeviceMode(Check):
    id = 'usb-device-mode'
    title = 'USB-C cable networking and serial login are on'
    ok_title = 'USB device-mode networking is off'
    category = 'Physical access'
    severity = 'medium'
    profile = 'strict'
    jetson_only = True
    why = ('Jetsons act as a USB network adapter and serial port on their USB-C/micro-USB port (192.168.55.1). '
           'Anyone who plugs a laptop into that port gets a direct network link, past any Wi-Fi or firewall, and a '
           'login prompt. Handy on the desk, an open door on a robot in a public place.')
    fix_risk = 'caution'
    fix_risk_note = 'You can no longer reach the Jetson over the USB cable. Make sure SSH over the network works.'

    UNITS = ('nv-l4t-usb-device-mode.service', 'nv-l4t-usb-device-mode-runtime.service')

    def audit(self, h):
        units = [u for u in self.UNITS if h.unit(u)['enabled'] in ('enabled', 'static') or h.unit(u)['active'] == 'active']
        br = 'l4tbr0' in h.interfaces()
        known = any(h.unit(u)['exists'] for u in self.UNITS)
        if not units:
            if not known and not br:
                return na('No USB device-mode service on this machine.')
            if br and not known:
                return fail('USB device-mode network l4tbr0 is up', ['Interface l4tbr0 is up, started outside systemd.'], units=[])
            return ok('Turned off.' + (' The l4tbr0 bridge goes away at the next reboot.' if br else ''))
        d = []
        if br:
            d.append('Interface l4tbr0 is up (%s)' % ', '.join(h.interfaces().get('l4tbr0') or ['192.168.55.1']))
        d += ['%s is %s' % (u, h.unit(u)['enabled']) for u in units]
        return fail('USB device mode is on', d, units=[u for u in units if h.unit(u)['enabled'] == 'enabled'] or list(units))

    def plan(self, h, f, options=None):
        units = [u for u in f.data.get('units', []) if h.unit(u)['exists']]
        if not units:
            return None
        blockers = []
        if any(c.startswith('192.168.55.') for c in h.clients(ssh_ports(h) or [22]) + list(options.get('ui_clients', []) if options else [])):
            blockers.append('You are connected over the USB cable right now (192.168.55.x). Connect over the network first.')
        return FixPlan(self.id, 'Turn off USB device-mode networking', [Unit(u, 'disable') for u in units],
                       summary='Stops the USB network and serial gadget. Undo turns it back on.',
                       risk='caution', risk_note=self.fix_risk_note, blockers=blockers)


@register
class SerialConsole(Check):
    id = 'serial-console'
    title = 'A login prompt runs on the debug serial port'
    ok_title = 'No login prompt on the debug serial port'
    category = 'Physical access'
    severity = 'low'
    profile = 'strict'
    jetson_only = True
    why = ('The debug UART (pins on the carrier board or the micro-USB debug port on AGX kits) gives a login prompt '
           'and kernel messages to anyone with a 3-dollar adapter. Keep it for rescue on the desk; on a fielded robot '
           'it is a way in that no firewall sees.')
    fix_risk = 'caution'
    fix_risk_note = ('You lose the serial login you would use to rescue a machine that does not come up on the network. '
                     'Boot messages still appear on the UART (changing that means editing the bootloader, which this '
                     'tool never does).')
    TTYS = ('ttyTCU0', 'ttyS0', 'ttyTHS0', 'ttyAMA0', 'ttyGS0')

    def audit(self, h):
        if not h.runtime:
            return unknown('Needs a running system.')
        units = []
        for t in self.TTYS:
            u = 'serial-getty@%s.service' % t
            st = h.unit(u)
            if st['active'] == 'active' and st['enabled'] != 'masked':
                units.append(u)
        if h.unit('nvgetty.service')['active'] == 'active':
            units.append('nvgetty.service')
        usb = [u for u in units if 'ttyGS0' in u]
        units = [u for u in units if 'ttyGS0' not in u]
        if not units:
            return ok('No getty on a debug UART.' + (' (USB serial login is covered by usb-device-mode.)' if usb else ''))
        return fail('Login prompt on ' + ', '.join(units), units=units)

    def plan(self, h, f, options=None):
        return FixPlan(self.id, 'Remove the serial login prompt', [Unit(u, 'mask') for u in f.data['units']],
                       summary='Masks %s. Undo brings it back.' % ', '.join(f.data['units']),
                       risk='caution', risk_note=self.fix_risk_note)


@register
class Bluetooth(Check):
    id = 'bluetooth'
    title = 'Bluetooth is on'
    ok_title = 'Bluetooth is off'
    category = 'Network'
    severity = 'low'
    profile = 'strict'
    cis = '3.1.3'
    why = 'Bluetooth stacks have had remotely exploitable bugs (BlueBorne, BleedingTooth). If nothing uses it, turn it off.'
    fix_risk_note = 'Bluetooth gamepads and teleop controllers, speakers and keyboards stop working.'

    def audit(self, h):
        u = h.unit('bluetooth.service')
        if not u['exists']:
            return na('Bluetooth is not installed.')
        if u['enabled'] in ('masked', 'disabled') and u['active'] != 'active':
            return ok()
        has_adapter = bool(h.listdir('/sys/class/bluetooth')) if h.mode != 'demo' else h.state().get('bluetooth_adapter', True)
        if not has_adapter:
            return ok('bluetooth.service is on but there is no Bluetooth adapter.')
        return fail('bluetooth.service is %s and %s' % (u['enabled'], u['active']))

    def plan(self, h, f, options=None):
        return FixPlan(self.id, 'Turn off Bluetooth', [Unit('bluetooth.service', 'disable')],
                       summary='Stops and disables bluetooth.service.', risk='caution', risk_note=self.fix_risk_note)


@register
class OpenHotspot(Check):
    id = 'wifi-open-hotspot'
    title = 'The Wi-Fi hotspot has no password'
    ok_title = 'No open Wi-Fi hotspot'
    category = 'Network'
    severity = 'high'
    profile = 'essentials'
    why = 'An open hotspot on the robot puts anyone nearby on its network, next to SSH, ROS and every service.'

    def audit(self, h):
        found = []
        for p in h.glob('/etc/NetworkManager/system-connections/*'):
            text = h.read(p)
            if text is None:
                continue
            if re.search(r'^mode=ap\s*$', text, re.M) and not re.search(r'^(psk|wep-key0|key-mgmt)=', text, re.M):
                found.append(p)
            elif re.search(r'^mode=ap\s*$', text, re.M) and re.search(r'^key-mgmt=none\s*$', text, re.M) and \
                    not re.search(r'^wep-key0=', text, re.M):
                found.append(p)
        if found:
            return fail('Open hotspot: ' + ', '.join(p.rsplit('/', 1)[-1] for p in found))
        return ok()

    def manual(self, h, f):
        return 'sudo nmcli connection modify <hotspot> wifi-sec.key-mgmt wpa-psk wifi-sec.psk "<a long passphrase>"'


@register
class WifiUnused(Check):
    id = 'wifi-unused'
    title = 'Wi-Fi radio is on but not used'
    ok_title = 'Wi-Fi is off or in use'
    category = 'Network'
    severity = 'low'
    profile = 'strict'
    cis = '3.1.2'
    why = 'A radio that is on but unused can still be attacked, and joins open networks it remembers.'
    fix_risk_note = 'Wi-Fi stops until you turn it on again (nmcli radio wifi on).'

    def audit(self, h):
        if not h.runtime:
            return unknown('Needs a running system.')
        ifs = h.interfaces()
        wl = [i for i in ifs if i.startswith(('wlan', 'wlp', 'wlx'))]
        if not wl:
            return na('No Wi-Fi interface.')
        if h.mode == 'demo' and h.state().get('wifi_radio') == 'off':
            return ok()
        used = [i for i in wl if ifs.get(i)] or [i for i in wl if h.default_route_iface() == i]
        if used:
            return ok('Wi-Fi in use (%s).' % ', '.join(used))
        if not h.which('nmcli'):
            return na('NetworkManager is not installed.')
        if h.live:
            rc, out, _ = h.run(['nmcli', 'radio', 'wifi'])
            if rc == 0 and out.strip() == 'disabled':
                return ok()
        return fail('Wi-Fi (%s) is on with no connection' % ', '.join(wl))

    def plan(self, h, f, options=None):
        return FixPlan(self.id, 'Turn the Wi-Fi radio off', [Command(['nmcli', 'radio', 'wifi', 'off'], ['nmcli', 'radio', 'wifi', 'on'])],
                       summary='NetworkManager remembers this across reboots.', risk='caution',
                       risk_note=self.fix_risk_note)


@register
class Avahi(Check):
    id = 'avahi'
    title = 'mDNS (Avahi) announces this machine on the network'
    ok_title = 'Avahi is off'
    category = 'Network'
    severity = 'low'
    profile = 'strict'
    why = 'Avahi tells every device on the network this machine\'s name, address and services, which makes it easy to find.'
    fix_risk_note = 'Names like jetson.local stop working; use the IP address.'

    def audit(self, h):
        u = h.unit('avahi-daemon.service')
        if not u['exists']:
            return na('Avahi is not installed.')
        if u['active'] != 'active' and u['enabled'] != 'enabled':
            return ok()
        return fail('avahi-daemon is %s' % u['active'])

    def plan(self, h, f, options=None):
        ops = [Unit('avahi-daemon.socket', 'disable')] if h.unit('avahi-daemon.socket')['exists'] else []
        ops.append(Unit('avahi-daemon.service', 'disable'))
        return FixPlan(self.id, 'Turn off Avahi', ops, summary='Stops and disables avahi-daemon.',
                       risk='caution', risk_note=self.fix_risk_note)
