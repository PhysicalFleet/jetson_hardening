#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""Build the demo fixtures in jetson_hardening/fixtures/ (synthetic Jetsons for the demo and the tests).

    python3 tools/build_fixtures.py

Each fixture is the files a check reads plus a "state" standing in for systemd, processes and sockets.
They are made up, but every file follows the format of a real Jetson.
"""

import copy
import json
import os

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'jetson_hardening', 'fixtures')

H = {  # SHA-512 crypt hashes of the demo passwords
    'strong': '$6$2584071192951d25$kdsMfNoHrIzI5tCde9vrFk741xjCYc550X3FqtxRX7WVL.Uo8LesqgiEHUgCuOHrWJQ1jUXJ5k9eTvxpnYKSb0',
    'yahboom': '$6$ad50e1345caebdef$jSXR8pyBbK.QosPEsc8nsbr1O2TcpKFcsZjQ0XsHjT.3a9wMRT/6Cr96p4.Ph8KFp71tZ9J.clJKL0qwRQy1z0',
    'jetbot': '$6$995e731a66af044d$FJKDCoKTBldc0Pps1X199QBZpfEAAZehp7dZf5dilT43e4AJ3hjrYwnaYzg/3.J81PTkM5yl5llhicBSLX5Jf1',
    'ops': '$6$772de2b91ae4daa3$JY/E1j4iPtS98MOYmE2znbuiwvvfT5kQYsABbl.kLu/7mzx62mC5dtuM8O1AawMfISXM/rXJwsu9av71ay86X/',
}
KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq3m0f8Wq8bH1n2Yk3pQ7v4sT9uX0cR5dE6fA7gB8hC laptop'
HOSTKEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM9fK2xQ8rT5vW1yZ3aB4cD6eF7gH8iJ0kL1mN2oP3qR root@%s'

SSHD_2204 = '''# This is the sshd server system-wide configuration file.  See
# sshd_config(5) for more information.

Include /etc/ssh/sshd_config.d/*.conf

#Port 22
#AddressFamily any
#ListenAddress 0.0.0.0

#PermitRootLogin prohibit-password
#MaxAuthTries 6

#PubkeyAuthentication yes

# To disable tunneled clear text passwords, change to no here!
#PasswordAuthentication yes
#PermitEmptyPasswords no

KbdInteractiveAuthentication no

UsePAM yes

X11Forwarding yes
PrintMotd no

AcceptEnv LANG LC_*

Subsystem\tsftp\t/usr/lib/openssh/sftp-server
'''

SSHD_1804 = '''#\t$OpenBSD: sshd_config,v 1.101 2017/03/14 07:19:07 djm Exp $

#Port 22
#PermitRootLogin prohibit-password
#MaxAuthTries 6
#PasswordAuthentication yes
#PermitEmptyPasswords no

ChallengeResponseAuthentication no
UsePAM yes
X11Forwarding yes
PrintMotd no
AcceptEnv LANG LC_*
Subsystem sftp /usr/lib/openssh/sftp-server
'''

PASSWD = '''root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
systemd-network:x:100:102:systemd Network Management,,,:/run/systemd:/usr/sbin/nologin
messagebus:x:103:106::/nonexistent:/usr/sbin/nologin
sshd:x:110:65534::/run/sshd:/usr/sbin/nologin
avahi:x:114:120:Avahi mDNS daemon,,,:/run/avahi-daemon:/usr/sbin/nologin
gdm:x:121:128:Gnome Display Manager:/var/lib/gdm3:/bin/false
{user}:x:1000:1000:{user},,,:/home/{user}:/bin/bash
'''

GROUP = '''root:x:0:
adm:x:4:syslog,{user}
sudo:x:27:{user}
video:x:44:{user}
gdm:x:128:
docker:x:998:{docker}
{user}:x:1000:
i2c:x:999:{user}
'''

SUDOERS = '''#
# This file MUST be edited with the 'visudo' command as root.
#
Defaults\tenv_reset
Defaults\tmail_badpass
Defaults\tsecure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"
Defaults\tuse_pty

# User privilege specification
root\tALL=(ALL:ALL) ALL

# Allow members of group sudo to execute any command
%sudo\tALL=(ALL:ALL) ALL

@includedir /etc/sudoers.d
'''

UFW_DEFAULT = '''# /etc/default/ufw
IPV6=yes
DEFAULT_INPUT_POLICY="DROP"
DEFAULT_OUTPUT_POLICY="ACCEPT"
DEFAULT_FORWARD_POLICY="DROP"
DEFAULT_APPLICATION_POLICY="SKIP"
MANAGE_BUILTINS=no
IPT_SYSCTL=/etc/ufw/sysctl.conf
'''

USER_RULES = '''*filter
:ufw-user-input - [0:0]
:ufw-user-output - [0:0]
### RULES ###

### END RULES ###
COMMIT
'''

GDM = '''# GDM configuration storage
[daemon]
{autologin}
[security]

[xdmcp]

[chooser]

[debug]
'''

SYSCTL_UBUNTU = {
    '/etc/sysctl.d/10-kernel-hardening.conf': 'kernel.kptr_restrict = 1\n',
    '/etc/sysctl.d/10-ptrace.conf': 'kernel.yama.ptrace_scope = 1\n',
    '/etc/sysctl.d/10-network-security.conf': 'net.ipv4.conf.default.rp_filter=2\nnet.ipv4.conf.all.rp_filter=2\n',
    '/etc/sysctl.d/10-magic-sysrq.conf': 'kernel.sysrq = 176\n',
    '/etc/sysctl.conf': '#\n# /etc/sysctl.conf - Configuration file for setting system variables\n#\n#net.ipv4.tcp_syncookies=1\n',
}

SYSCTL_RUNTIME = {
    'kernel.randomize_va_space': '2', 'fs.protected_hardlinks': '1', 'fs.protected_symlinks': '1',
    'kernel.yama.ptrace_scope': '1', 'kernel.kptr_restrict': '1', 'kernel.dmesg_restrict': '0',
    'fs.suid_dumpable': '2',
    'net.ipv4.conf.all.accept_redirects': '1', 'net.ipv4.conf.default.accept_redirects': '1',
    'net.ipv6.conf.all.accept_redirects': '1', 'net.ipv6.conf.default.accept_redirects': '1',
    'net.ipv4.conf.all.send_redirects': '1', 'net.ipv4.conf.default.send_redirects': '1',
    'net.ipv4.conf.all.accept_source_route': '0', 'net.ipv4.conf.default.accept_source_route': '1',
    'net.ipv6.conf.all.accept_source_route': '0', 'net.ipv6.conf.default.accept_source_route': '0',
    'net.ipv4.tcp_syncookies': '1', 'net.ipv4.icmp_echo_ignore_broadcasts': '1',
    'net.ipv4.icmp_ignore_bogus_error_responses': '1',
    'net.ipv4.conf.all.log_martians': '0', 'net.ipv4.conf.default.log_martians': '0',
    'net.ipv4.conf.all.rp_filter': '2', 'net.ipv4.conf.default.rp_filter': '2',
    'kernel.perf_event_paranoid': '2', 'kernel.unprivileged_bpf_disabled': '2',
}

PKGS_COMMON = {
    'openssh-server': '1:8.9p1-3ubuntu0.10', 'sudo': '1.9.9-1ubuntu2.4', 'ufw': '0.36.1-4ubuntu0.1',
    'apparmor': '3.0.4-2ubuntu2.3', 'systemd-timesyncd': '249.11-0ubuntu3.12', 'avahi-daemon': '0.8-5ubuntu5.2',
    'bluez': '5.64-0ubuntu1.3', 'network-manager': '1.36.6-0ubuntu2', 'gdm3': '42.0-1ubuntu7.22.04.4',
    'docker.io': '24.0.7-0ubuntu2~22.04.1', 'nvidia-container-toolkit': '1.16.2-1',
    'nvidia-container-toolkit-base': '1.16.2-1', 'unattended-upgrades': '2.8ubuntu1', 'nvidia-l4t-tools': '',
}


def dpkg_status(pkgs):
    out = []
    for name, ver in sorted(pkgs.items()):
        out.append('Package: %s\nStatus: install ok installed\nArchitecture: arm64\nVersion: %s\n' % (name, ver or '1.0'))
    return '\n'.join(out)


def sysctl_files(values):
    return {'/proc/sys/' + k.replace('.', '/'): v + '\n' for k, v in values.items()}


def sock(proto, ip, port, process, cmdline, unit, pid):
    return {'proto': proto, 'ip': ip, 'port': port, 'process': process, 'cmdline': cmdline, 'unit': unit, 'pid': pid}


def proc(pid, comm, cmdline, unit=None, uid=0):
    return {'pid': pid, 'comm': comm, 'cmdline': cmdline, 'unit': unit, 'uid': uid}


def apt_sim(lines):
    return {'rc': 0, 'out': 'Reading package lists...\nBuilding dependency tree...\nCalculating upgrade...\n' +
            ''.join(l + '\n' for l in lines), 'err': ''}


APT_KEY = 'apt-get -s -o Debug::NoLocking=1 upgrade'


def base(user='jetson', model='NVIDIA Jetson Orin Nano Engineering Reference Developer Kit Super',
         compat=('nvidia,p3768-0000+p3767-0005-super', 'nvidia,p3767-0005', 'nvidia,tegra234'),
         l4t='36.4.3', l4t_date='20250107174145', ubuntu=('22.04', 'jammy', 'Ubuntu 22.04.5 LTS'),
         sshd=SSHD_2204, hostname='orin-nano'):
    major, rest = l4t.split('.', 1)
    rel = '# R%s (release), REVISION: %s, GCID: 38968081, BOARD: generic, EABI: aarch64, DATE: Wed Jan  8 01:49:37 UTC 2025\n' % (major, rest)
    platform = {'36': 't234', '35': 't234', '32': 't210', '38': 'som', '39': 'som'}[major]
    files = {
        '/etc/os-release': 'PRETTY_NAME="%s"\nNAME="Ubuntu"\nVERSION_ID="%s"\nVERSION_CODENAME=%s\nID=ubuntu\n' % (
            ubuntu[2], ubuntu[0], ubuntu[1]),
        '/etc/hostname': hostname + '\n',
        '/etc/machine-id': 'a3f19c2b7d4e4f0a9b1c2d3e4f5a6b7c\n',
        '/etc/nv_tegra_release': rel,
        '/proc/device-tree/model': model + '\0',
        '/proc/device-tree/compatible': '\0'.join(compat) + '\0',
        '/etc/passwd': PASSWD.format(user=user),
        '/etc/group': GROUP.format(user=user, docker=user),
        '/etc/shadow': {'text': 'root:!:19700:0:99999:7:::\ndaemon:*:19700:0:99999:7:::\nsshd:*:19700:0:99999:7:::\n'
                                '%s:%s:19700:0:99999:7:::\n' % (user, H['strong']), 'mode': '640'},
        '/etc/sudoers': {'text': SUDOERS, 'mode': '440'},
        '/etc/sudoers.d/README': {'text': '# files in this directory are read by sudo\n', 'mode': '440'},
        '/etc/ssh/sshd_config': sshd,
        '/etc/ssh/ssh_host_ed25519_key.pub': HOSTKEY % hostname + '\n',
        '/home/%s/.ssh/authorized_keys' % user: {'text': KEY + '\n', 'mode': '600'},
        '/etc/default/ufw': UFW_DEFAULT,
        '/etc/ufw/ufw.conf': '# /etc/ufw/ufw.conf\nENABLED=no\nLOGLEVEL=low\n',
        '/etc/ufw/user.rules': USER_RULES,
        '/etc/ufw/user6.rules': USER_RULES.replace('ufw-', 'ufw6-'),
        '/etc/gdm3/custom.conf': GDM.format(autologin='# AutomaticLoginEnable = true\n# AutomaticLogin = user1'),
        '/etc/apt/sources.list.d/nvidia-l4t-apt-source.list':
            'deb https://repo.download.nvidia.com/jetson/common r%s main\ndeb https://repo.download.nvidia.com/jetson/%s r%s main\n'
            % ('.'.join(l4t.split('.')[:2]), platform, '.'.join(l4t.split('.')[:2])),
        '/etc/apt/apt.conf.d/20auto-upgrades': 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "0";\n',
        '/var/lib/apt/periodic/update-success-stamp': '',
        '/etc/docker/daemon.json': json.dumps({'runtimes': {'nvidia': {'args': [], 'path': 'nvidia-container-runtime'}}},
                                              indent=4) + '\n',
        '/lib/modules/5.15.148-tegra/modules.builtin': 'kernel/drivers/usb/core/usbcore.ko\n',
        '/sys/module/apparmor/parameters/enabled': 'Y\n',
        '/sys/kernel/security/apparmor/profiles': ''.join('%s (enforce)\n' % p for p in (
            '/usr/sbin/cupsd', 'docker-default', '/usr/bin/man', 'nvidia_modprobe', '/usr/lib/snapd/snap-confine',
            'lsb_release', '/usr/sbin/tcpdump', 'ubuntu_pro_apt_news')),
        '/var/lib/dpkg/status': dpkg_status(dict(PKGS_COMMON, **{'nvidia-l4t-core': '%s-%s' % (l4t, l4t_date)})),
        '/home/%s/robot_ws/README.md' % user: '# robot workspace\n',
    }
    files.update(SYSCTL_UBUNTU)
    files.update(sysctl_files(SYSCTL_RUNTIME))
    units = {
        'ssh.service': {'enabled': 'enabled', 'active': 'active'},
        'ufw.service': {'enabled': 'enabled', 'active': 'active'},
        'apparmor.service': {'enabled': 'enabled', 'active': 'active'},
        'systemd-timesyncd.service': {'enabled': 'enabled', 'active': 'active'},
        'avahi-daemon.service': {'enabled': 'enabled', 'active': 'active'},
        'avahi-daemon.socket': {'enabled': 'enabled', 'active': 'active'},
        'bluetooth.service': {'enabled': 'enabled', 'active': 'active'},
        'gdm.service': {'enabled': 'static', 'active': 'active'},
        'docker.service': {'enabled': 'enabled', 'active': 'active'},
        'nv-l4t-usb-device-mode.service': {'enabled': 'enabled', 'active': 'active'},
        'serial-getty@ttyTCU0.service': {'enabled': 'enabled', 'active': 'active'},
        'serial-getty@ttyGS0.service': {'enabled': 'static', 'active': 'active'},
        'nv-tee-supplicant.service': {'enabled': 'enabled', 'active': 'active'},
        'unattended-upgrades.service': {'enabled': 'enabled', 'active': 'active'},
        'nvargus-daemon.service': {'enabled': 'enabled', 'active': 'active'},
    }
    processes = [
        proc(1, 'systemd', '/sbin/init splash'),
        proc(812, 'sshd', 'sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups', 'ssh.service'),
        proc(2210, 'sshd', 'sshd: %s [priv]' % user, 'session-3.scope'),
        proc(2290, 'sshd', 'sshd: %s@pts/0' % user, 'session-3.scope', 1000),
        proc(640, 'avahi-daemon', 'avahi-daemon: running [%s.local]' % hostname, 'avahi-daemon.service'),
        proc(702, 'nvargus-daemon', '/usr/sbin/nvargus-daemon', 'nvargus-daemon.service'),
        proc(711, 'tee-supplicant', '/usr/sbin/tee-supplicant', 'nv-tee-supplicant.service'),
        proc(950, 'dockerd', '/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock', 'docker.service'),
        proc(990, 'dnsmasq', '/usr/sbin/dnsmasq --conf-file=/opt/nvidia/l4t-usb-device-mode/dhcpd.conf',
             'nv-l4t-usb-device-mode.service'),
    ]
    sockets = [
        sock('tcp', '0.0.0.0', 22, 'sshd', 'sshd: /usr/sbin/sshd -D [listener]', 'ssh.service', 812),
        sock('tcp', '::', 22, 'sshd', 'sshd: /usr/sbin/sshd -D [listener]', 'ssh.service', 812),
        sock('tcp', '127.0.0.53', 53, 'systemd-resolve', '/lib/systemd/systemd-resolved', 'systemd-resolved.service', 600),
        sock('udp', '0.0.0.0', 5353, 'avahi-daemon', 'avahi-daemon: running', 'avahi-daemon.service', 640),
        sock('udp', '192.168.55.1', 67, 'dnsmasq', '/usr/sbin/dnsmasq --conf-file=/opt/nvidia/l4t-usb-device-mode/dhcpd.conf',
             'nv-l4t-usb-device-mode.service', 990),
    ]
    return {
        'files': files,
        'dirs': ['/etc/ssh/sshd_config.d', '/etc/sysctl.d', '/etc/modprobe.d', '/var/lib/docker/containers'],
        'state': {
            'units': units, 'processes': processes, 'sockets': sockets,
            'interfaces': {'lo': ['127.0.0.1'], 'eth0': ['192.168.1.42'], 'wlan0': [], 'l4tbr0': ['192.168.55.1'],
                           'docker0': ['172.17.0.1']},
            'default_route': 'eth0',
            'connections': [{'port': 22, 'remote': '192.168.1.23'}],
            'fuses': {'security_mode': 0, 'boot_security_info': 0, 'public_key_hash': 0},
            'tee_device': True, 'rootfs_encrypted': False, 'bluetooth_adapter': True, 'wifi_radio': 'on',
            'kernel_release': '5.15.148-tegra', 'default_target': 'graphical.target',
            'apt_lists_age_days': 2,
            'command_output': {APT_KEY: apt_sim([])},
        },
    }


def write(name, title, spec, description, out=None):
    spec = copy.deepcopy(spec)
    spec['name'] = name
    spec['title'] = title
    spec['description'] = description
    out = out or OUT
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, name + '.json'), 'w') as f:
        json.dump(spec, f, indent=1, sort_keys=True)
        f.write('\n')


def main():
    # 1. A robot kit with a vendor image: the classic first unboxing.
    kit = base(user='jetson', model='NVIDIA Jetson Orin NX Engineering Reference Developer Kit',
               compat=('nvidia,p3768-0000+p3767-0000', 'nvidia,p3767-0000', 'nvidia,tegra234'),
               l4t='35.4.1', l4t_date='20230801124926', ubuntu=('20.04', 'focal', 'Ubuntu 20.04.6 LTS'),
               hostname='yahboom')
    f = kit['files']
    f['/etc/shadow']['text'] = f['/etc/shadow']['text'].replace(H['strong'], H['yahboom'])
    f['/etc/sudoers.d/jetson'] = {'text': 'jetson ALL=(ALL) NOPASSWD: ALL\n', 'mode': '440'}
    f['/etc/gdm3/custom.conf'] = GDM.format(autologin='AutomaticLoginEnable=true\nAutomaticLogin=jetson')
    f['/etc/ssh/sshd_config'] = SSHD_2204.replace('#PermitRootLogin prohibit-password', 'PermitRootLogin yes')
    f['/opt/robot_demo/config.yaml'] = {'text': 'camera: csi\n', 'mode': '666'}
    f['/opt/robot_demo/scripts'] = {'dir': True, 'mode': '777'}
    f['/home/jetson/.jupyter/jupyter_notebook_config.py'] = "c.NotebookApp.ip = '0.0.0.0'\nc.NotebookApp.token = ''\n"
    f['/etc/docker/daemon.json'] = json.dumps({'default-runtime': 'nvidia', 'runtimes': {
        'nvidia': {'path': 'nvidia-container-runtime', 'runtimeArgs': []}}}, indent=4) + '\n'
    pk = dict(PKGS_COMMON, **{'nvidia-l4t-core': '35.4.1-20230801124926', 'nvidia-container-toolkit': '1.11.0~rc.1-1',
                              'nvidia-container-toolkit-base': '1.11.0~rc.1-1', 'openssh-server': '1:8.2p1-4ubuntu0.9',
                              'x11vnc': '0.9.16-3'})
    f['/var/lib/dpkg/status'] = dpkg_status(pk)
    f['/lib/modules/5.10.120-tegra/modules.builtin'] = 'kernel/drivers/usb/core/usbcore.ko\n'
    f['/lib/modules/5.15.148-tegra/modules.builtin'] = None
    for k, v in {'kernel.unprivileged_bpf_disabled': '0', 'kernel.kptr_restrict': '0'}.items():
        f['/proc/sys/' + k.replace('.', '/')] = v + '\n'
    st = kit['state']
    st['kernel_release'] = '5.10.120-tegra'
    st['units'].update({
        'jupyter.service': {'enabled': 'enabled', 'active': 'active'},
        'x11vnc.service': {'enabled': 'enabled', 'active': 'active'},
        'unattended-upgrades.service': {'enabled': 'disabled', 'active': 'inactive'},
    })
    st['processes'] += [
        proc(1301, 'jupyter-lab', "/usr/bin/python3 /usr/local/bin/jupyter-lab --ip=0.0.0.0 --port=8888 --no-browser "
                                  "--NotebookApp.token=''", 'jupyter.service', 1000),
        proc(1320, 'x11vnc', 'x11vnc -display :0 -forever -loop -noxdamage -repeat -rfbauth /home/jetson/.vnc/passwd '
                             '-rfbport 5900 -shared', 'x11vnc.service', 1000),
        proc(1501, 'python3', '/usr/bin/python3 /opt/ros/foxy/lib/rosbridge_server/rosbridge_websocket', 'session-2.scope', 1000),
        proc(1502, 'yahboom_driver', '/home/jetson/robot_ws/install/lib/yahboom/driver_node', 'session-2.scope', 1000),
    ]
    st['sockets'] += [
        sock('tcp', '0.0.0.0', 8888, 'jupyter-lab', st['processes'][-4]['cmdline'], 'jupyter.service', 1301),
        sock('tcp', '0.0.0.0', 5900, 'x11vnc', st['processes'][-3]['cmdline'], 'x11vnc.service', 1320),
        sock('tcp', '0.0.0.0', 9090, 'python3', st['processes'][-2]['cmdline'], 'session-2.scope', 1501),
        sock('udp', '0.0.0.0', 7400, 'yahboom_driver', st['processes'][-1]['cmdline'], 'session-2.scope', 1502),
        sock('udp', '0.0.0.0', 7410, 'yahboom_driver', st['processes'][-1]['cmdline'], 'session-2.scope', 1502),
        sock('udp', '0.0.0.0', 7411, 'yahboom_driver', st['processes'][-1]['cmdline'], 'session-2.scope', 1502),
    ]
    st['command_output'][APT_KEY] = apt_sim([
        'Inst openssh-server [1:8.2p1-4ubuntu0.9] (1:8.2p1-4ubuntu0.13 Ubuntu:20.04/focal-security [arm64])',
        'Inst libssl1.1 [1.1.1f-1ubuntu2.19] (1.1.1f-1ubuntu2.24 Ubuntu:20.04/focal-security [arm64])',
        'Inst sudo [1.8.31-1ubuntu1.5] (1.8.31-1ubuntu1.6 Ubuntu:20.04/focal-security [arm64])',
        'Inst curl [7.68.0-1ubuntu2.20] (7.68.0-1ubuntu2.25 Ubuntu:20.04/focal-security [arm64])',
        'Inst libc6 [2.31-0ubuntu9.12] (2.31-0ubuntu9.17 Ubuntu:20.04/focal-security [arm64])',
        'Inst nvidia-l4t-core [35.4.1-20230801124926] (35.6.5-20260701000000 NVIDIA:r35.6/stable [arm64])',
    ])
    st['apt_lists_age_days'] = 190
    st['connections'] = [{'port': 22, 'remote': '192.168.1.23'}, {'port': 5900, 'remote': '192.168.1.23'}]
    write('robot-kit', 'Orin NX robot kit, vendor image (JetPack 5.1.2)', kit,
          'A robot kit as it comes out of the box: a published default password, passwordless sudo, Jupyter and VNC '
          'open to the network, an old JetPack.')

    # 2. A fresh Orin Nano Super developer kit with JetPack 6.2.
    dk = base()
    dk['files']['/etc/gdm3/custom.conf'] = GDM.format(autologin='AutomaticLoginEnable=true\nAutomaticLogin=jetson')
    dk['state']['command_output'][APT_KEY] = apt_sim([
        'Inst libssl3 [3.0.2-0ubuntu1.18] (3.0.2-0ubuntu1.20 Ubuntu:22.04/jammy-security [arm64])',
        'Inst openssh-server [1:8.9p1-3ubuntu0.10] (1:8.9p1-3ubuntu0.13 Ubuntu:22.04/jammy-security [arm64])',
        'Inst libgnutls30 [3.7.3-4ubuntu1.5] (3.7.3-4ubuntu1.7 Ubuntu:22.04/jammy-updates [arm64])',
    ])
    write('orin-nano-devkit', 'Orin Nano Super developer kit (JetPack 6.2)', dk,
          'A developer kit after first-boot setup with auto-login: good bones, but open to the network.')

    # 3. A hardened production AGX Orin: the target.
    hd = base(user='ops', model='NVIDIA Jetson AGX Orin Developer Kit',
              compat=('nvidia,p3737-0000+p3701-0005', 'nvidia,p3701-0005', 'nvidia,tegra234'),
              l4t='36.5.2', l4t_date='20260716114719', hostname='amr-114')
    f = hd['files']
    f['/etc/shadow']['text'] = f['/etc/shadow']['text'].replace(H['strong'], H['ops'])
    f['/etc/ufw/ufw.conf'] = '# /etc/ufw/ufw.conf\nENABLED=yes\nLOGLEVEL=low\n'
    f['/etc/ssh/sshd_config.d/00-site.conf'] = ('PermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 3\n'
                                                 'X11Forwarding no\nClientAliveInterval 300\n')
    f['/etc/apt/apt.conf.d/20auto-upgrades'] = 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n'
    f['/etc/docker/daemon.json'] = json.dumps({'live-restore': True, 'log-opts': {'max-size': '10m', 'max-file': '3'},
                                               'runtimes': {'nvidia': {'path': 'nvidia-container-runtime', 'args': []}}},
                                              indent=4) + '\n'
    f['/etc/sysctl.d/60-site.conf'] = ''.join('%s = %s\n' % kv for kv in {
        'kernel.dmesg_restrict': '1', 'fs.suid_dumpable': '0', 'net.ipv4.conf.all.accept_redirects': '0',
        'net.ipv4.conf.default.accept_redirects': '0', 'net.ipv6.conf.all.accept_redirects': '0',
        'net.ipv6.conf.default.accept_redirects': '0', 'net.ipv4.conf.all.send_redirects': '0',
        'net.ipv4.conf.default.send_redirects': '0', 'net.ipv4.conf.default.accept_source_route': '0'}.items())
    for k in ('kernel.dmesg_restrict',):
        f['/proc/sys/' + k.replace('.', '/')] = '1\n'
    for k in ('fs.suid_dumpable', 'net.ipv4.conf.all.accept_redirects', 'net.ipv4.conf.default.accept_redirects',
              'net.ipv6.conf.all.accept_redirects', 'net.ipv6.conf.default.accept_redirects',
              'net.ipv4.conf.all.send_redirects', 'net.ipv4.conf.default.send_redirects',
              'net.ipv4.conf.default.accept_source_route'):
        f['/proc/sys/' + k.replace('.', '/')] = '0\n'
    f['/etc/group'] = GROUP.format(user='ops', docker='')
    st = hd['state']
    st['units'].update({'avahi-daemon.service': {'enabled': 'disabled', 'active': 'inactive'},
                        'avahi-daemon.socket': {'enabled': 'disabled', 'active': 'inactive'},
                        'bluetooth.service': {'enabled': 'disabled', 'active': 'inactive'},
                        'nv-l4t-usb-device-mode.service': {'enabled': 'disabled', 'active': 'inactive'}})
    st['default_target'] = 'multi-user.target'
    st['sockets'] = [s for s in st['sockets'] if s['process'] not in ('avahi-daemon', 'dnsmasq')]
    st['interfaces'].pop('l4tbr0')
    st['interfaces']['wlan0'] = ['10.20.0.31']
    st['processes'] = [p for p in st['processes'] if p['comm'] not in ('avahi-daemon', 'dnsmasq')]
    st['processes'] = [dict(p, cmdline=p['cmdline'].replace('jetson', 'ops')) for p in st['processes']]
    st['units'].pop('gdm.service')
    write('hardened-agx-orin', 'AGX Orin in production (JetPack 6.2.3), hardened', hd,
          'What good looks like: keys only, firewall on, patched. Only the strict, physical-access items remain.')

    # 4. A Jetson Nano JetBot on JetPack 4 (end of life), sshd without sshd_config.d.
    nano = base(user='jetbot', model='NVIDIA Jetson Nano Developer Kit',
                compat=('nvidia,p3450-0000', 'nvidia,p3448-0000', 'nvidia,tegra210'),
                l4t='32.7.1', l4t_date='20220219090432', ubuntu=('18.04', 'bionic', 'Ubuntu 18.04.6 LTS'),
                sshd=SSHD_1804, hostname='jetbot')
    f = nano['files']
    f['/etc/shadow']['text'] = f['/etc/shadow']['text'].replace(H['strong'], H['jetbot'])
    f['/etc/sudoers.d/jetbot'] = {'text': 'jetbot ALL=(ALL) NOPASSWD: ALL\n', 'mode': '440'}
    f['/var/lib/dpkg/status'] = dpkg_status(dict(PKGS_COMMON, **{
        'nvidia-l4t-core': '32.7.1-20220219090432', 'openssh-server': '1:7.6p1-4ubuntu0.7',
        'nvidia-container-toolkit': '1.7.0-1', 'nvidia-container-toolkit-base': '1.7.0-1'}))
    f['/lib/modules/4.9.253-tegra/modules.builtin'] = 'kernel/drivers/usb/storage/usb-storage.ko\n'
    f['/lib/modules/5.15.148-tegra/modules.builtin'] = None
    f['/sys/module/apparmor/parameters/enabled'] = 'N\n'
    f['/proc/sys/kernel/unprivileged_bpf_disabled'] = None
    f['/proc/sys/kernel/dmesg_restrict'] = '0\n'
    st = nano['state']
    st['kernel_release'] = '4.9.253-tegra'
    st['units']['jetbot_jupyter.service'] = {'enabled': 'enabled', 'active': 'active'}
    st['units']['nvgetty.service'] = {'enabled': 'enabled', 'active': 'active'}
    st['units'].pop('serial-getty@ttyTCU0.service')
    st['units'].pop('nv-tee-supplicant.service')
    st['units']['unattended-upgrades.service'] = {'enabled': 'disabled', 'active': 'inactive'}
    st['processes'] = [dict(p, cmdline=p['cmdline'].replace('jetson', 'jetbot')) for p in st['processes']
                       if p['comm'] != 'tee-supplicant']
    st['processes'].append(proc(1201, 'jupyter-lab', '/usr/bin/python3 /usr/local/bin/jupyter lab --ip=0.0.0.0 '
                                '--no-browser --allow-root', 'jetbot_jupyter.service', 1000))
    st['sockets'].append(sock('tcp', '0.0.0.0', 8888, 'jupyter-lab', st['processes'][-1]['cmdline'],
                              'jetbot_jupyter.service', 1201))
    st['tee_device'] = False
    st['fuses'] = {'odm_production_mode': 0, 'public_key': 0}
    st['command_output'][APT_KEY] = apt_sim([
        'Inst openssh-server [1:7.6p1-4ubuntu0.7] (1:7.6p1-4ubuntu0.7+esm2 Ubuntu:18.04/bionic-security [arm64])',
    ])
    write('jetbot-nano', 'Jetson Nano JetBot (JetPack 4.6.1, end of life)', nano,
          'An end-of-life Jetson Nano with the JetBot image: jetbot/jetbot, Jupyter open, no more NVIDIA fixes.')

    # 5. Jetson AGX Thor on JetPack 7.1: patched for 5797 but stuck before the 5894 fix (R39 only).
    thor = base(user='jetson', model='NVIDIA Jetson AGX Thor Developer Kit',
                compat=('nvidia,p4071-0000+p3834-0008', 'nvidia,p3834-0008', 'nvidia,tegra264'),
                l4t='38.4.0', l4t_date='20260106000000', ubuntu=('24.04', 'noble', 'Ubuntu 24.04.3 LTS'),
                hostname='thor')
    f = thor['files']
    f['/etc/ufw/ufw.conf'] = '# /etc/ufw/ufw.conf\nENABLED=yes\nLOGLEVEL=low\n'
    f['/etc/ssh/sshd_config.d/50-cloud-init.conf'] = 'PasswordAuthentication yes\n'
    f['/var/lib/dpkg/status'] = dpkg_status(dict(PKGS_COMMON, **{
        'nvidia-l4t-core': '38.4.0-20260106000000', 'openssh-server': '1:9.6p1-3ubuntu13.14',
        'nvidia-container-toolkit': '1.18.1-1', 'nvidia-container-toolkit-base': '1.18.1-1'}))
    f['/lib/modules/6.8.12-tegra/modules.builtin'] = 'kernel/drivers/usb/core/usbcore.ko\n'
    f['/lib/modules/5.15.148-tegra/modules.builtin'] = None
    thor['state']['kernel_release'] = '6.8.12-tegra'
    thor['state']['fuses'] = {'security_mode': 0, 'boot_security_info': 0, 'public_key_hash': 0}
    write('thor-jp7', 'Jetson AGX Thor (JetPack 7.1)', thor,
          'A Thor developer kit on JetPack 7.1: firewall on, but SSH passwords re-enabled by cloud-init and '
          'NVIDIA\'s November 2026 fixes only exist for JetPack 7.2.')

    # 6. Test-only: every remaining mistake at once, so every automatic fix is exercised by the tests.
    bad = base(hostname='tegra-ubuntu')
    f = bad['files']
    f['/etc/passwd'] += 'guest:x:1001:1001:Guest,,,:/home/guest:/bin/bash\n'
    f['/etc/shadow']['text'] = f['/etc/shadow']['text'].replace('root:!:', 'root:%s:' % H['ops']) + \
        'guest::19700:0:99999:7:::\n'
    f['/etc/ssh/sshd_config'] = SSHD_2204.replace('#PermitEmptyPasswords no', 'PermitEmptyPasswords yes')
    f['/home/jetson/.ssh/authorized_keys'] = {'text': KEY + '\n', 'mode': '666'}
    for k, v in {'kernel.randomize_va_space': '0', 'kernel.perf_event_paranoid': '1', 'fs.protected_hardlinks': '0',
                 'kernel.yama.ptrace_scope': '0', 'net.ipv4.icmp_ignore_bogus_error_responses': '0',
                 'net.ipv4.icmp_echo_ignore_broadcasts': '0', 'net.ipv4.tcp_syncookies': '0'}.items():
        f['/proc/sys/' + k.replace('.', '/')] = v + '\n'
    f['/etc/sysctl.d/10-ptrace.conf'] = 'kernel.yama.ptrace_scope = 0\n'
    bad['state']['units']['systemd-timesyncd.service'] = {'enabled': 'disabled', 'active': 'inactive'}
    write('misconfigured', 'Test machine: every mistake at once', bad, 'Used by the tests only.',
          out=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'tests', 'fixtures'))


if __name__ == '__main__':
    main()
    print('fixtures written to', OUT)
