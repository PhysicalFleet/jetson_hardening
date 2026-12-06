# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""Docker daemon settings. These fixes edit /etc/docker/daemon.json and take effect the next time
Docker restarts: we never restart Docker for you, because that restarts your robot's containers."""

import json
import re

from ..core import Check, FixPlan, register, ok, fail, na, unknown
from ..ops import WriteFile

DAEMON_JSON = '/etc/docker/daemon.json'


def docker_installed(h):
    p = h.packages()
    return any(x in p for x in ('docker-ce', 'docker.io', 'moby-engine', 'docker-engine')) or h.unit('docker.service')['exists']


def daemon_config(h):
    text = h.read(DAEMON_JSON)
    if text is None or not text.strip():
        return {}, None
    try:
        cfg = json.loads(text)
        return (cfg if isinstance(cfg, dict) else {}), None
    except ValueError as e:
        return None, str(e)


class DaemonCheck(Check):
    category = 'Docker'

    def audit(self, h):
        if not docker_installed(h):
            return na('Docker is not installed.')
        cfg, err = daemon_config(h)
        if cfg is None:
            return unknown('%s is not valid JSON: %s' % (DAEMON_JSON, err))
        return self.evaluate(h, cfg)

    def edit(self, cfg):
        raise NotImplementedError

    def plan(self, h, f, options=None):
        cfg, err = daemon_config(h)
        if cfg is None:
            return None
        new = json.loads(json.dumps(cfg))
        self.edit(new)
        return FixPlan(self.id, self.fix_title, [WriteFile(DAEMON_JSON, json.dumps(new, indent=4) + '\n', base=h.read(DAEMON_JSON))],
                       summary=self.fix_summary + ' Takes effect the next time Docker restarts (for example at the '
                               'next boot); Docker is not restarted now.',
                       risk=self.fix_risk, risk_note=self.fix_risk_note)


@register
class DockerLogs(DaemonCheck):
    id = 'docker-log-rotation'
    title = 'Container logs can fill the disk'
    ok_title = 'Container logs are capped'
    severity = 'medium'
    profile = 'recommended'
    why = ('Docker keeps every line a container prints, forever, by default. On a 64 GB eMMC or SD card a chatty ROS '
           'node fills the disk in weeks, and a full disk takes the robot down.')
    fix_title = 'Cap container logs at 3 x 10 MB'
    fix_summary = 'Sets log-opts max-size 10m and max-file 3 for new containers.'
    fix_risk_note = 'Applies to containers created after Docker restarts; existing containers keep their settings.'

    def evaluate(self, h, cfg):
        drv = cfg.get('log-driver', 'json-file')
        if drv not in ('json-file', 'local'):
            return ok('log-driver is %s.' % drv)
        if drv == 'local' or (cfg.get('log-opts') or {}).get('max-size'):
            return ok('Logs are capped (%s).' % ((cfg.get('log-opts') or {}).get('max-size') or 'local driver'))
        return fail('json-file logs with no max-size')

    def edit(self, cfg):
        lo = cfg.setdefault('log-opts', {})
        lo.setdefault('max-size', '10m')
        lo.setdefault('max-file', '3')


@register
class DockerNoNewPrivs(DaemonCheck):
    id = 'docker-no-new-privileges'
    title = 'Containers can gain new privileges'
    ok_title = 'Containers can\'t gain new privileges'
    severity = 'low'
    profile = 'strict'
    why = 'Stops a process inside a container from becoming root through setuid programs such as sudo.'
    fix_title = 'Set no-new-privileges for all containers'
    fix_summary = 'Sets "no-new-privileges": true.'
    fix_risk = 'caution'
    fix_risk_note = 'Containers that use sudo or su inside will fail there.'

    def evaluate(self, h, cfg):
        return ok() if cfg.get('no-new-privileges') is True else fail('no-new-privileges is not set')

    def edit(self, cfg):
        cfg['no-new-privileges'] = True


@register
class DockerLiveRestore(DaemonCheck):
    id = 'docker-live-restore'
    title = 'Updating Docker stops every container'
    ok_title = 'Containers survive Docker restarts'
    severity = 'low'
    profile = 'recommended'
    why = ('Without live-restore, every Docker upgrade (including automatic security updates) stops your robot\'s '
           'containers. With it, they keep running while the daemon restarts, so you can keep Docker patched.')
    fix_title = 'Keep containers running when Docker restarts'
    fix_summary = 'Sets "live-restore": true.'

    def evaluate(self, h, cfg):
        return ok() if cfg.get('live-restore') is True else fail('live-restore is off')

    def edit(self, cfg):
        cfg['live-restore'] = True


@register
class DockerIptablesRaw(Check):
    id = 'docker-iptables-raw'
    title = 'Docker runs with a network protection turned off'
    ok_title = 'Docker\'s direct-access filtering is on'
    category = 'Docker'
    severity = 'medium'
    profile = 'recommended'
    why = ('Docker 28 needs the iptable_raw kernel module, which stock JetPack 6 kernels lack. A common forum fix is '
           'DOCKER_INSECURE_NO_IPTABLES_RAW=1, which turns off the filtering that stops other machines on the LAN '
           'from reaching container ports directly.')
    refs = (('NVIDIA forum: Docker 28 on Jetson Orin', 'https://forums.developer.nvidia.com/t/problems-with-docker-version-28-0-1-on-jetson-orin-nx/325541/6'),)

    def audit(self, h):
        if not docker_installed(h):
            return na('Docker is not installed.')
        files = h.glob('/etc/systemd/system/docker.service.d/*.conf') + ['/etc/default/docker', '/etc/environment']
        hits = [p for p in files if re.search(r'DOCKER_INSECURE_NO_IPTABLES_RAW\s*=\s*"?1', h.read(p) or '')]
        if hits:
            return fail('DOCKER_INSECURE_NO_IPTABLES_RAW=1 in ' + ', '.join(hits))
        return ok()

    def manual(self, h, f):
        return ('# Either build the kernel with CONFIG_IP_NF_RAW (iptable_raw), or stay on Docker 27.5.x, then\n'
                '# remove DOCKER_INSECURE_NO_IPTABLES_RAW and restart Docker.')


@register
class DockerPortsBypassFirewall(Check):
    id = 'docker-ports-bypass-firewall'
    title = 'Container ports are open to the network despite the firewall'
    ok_title = 'No container port bypasses the firewall'
    category = 'Docker'
    severity = 'medium'
    profile = 'recommended'
    why = ('Ports published with docker run -p go around ufw: Docker routes them before ufw\'s rules run. Many people '
           'believe their firewall protects a container that is in fact open to the whole network.')
    refs = (('Docker: packet filtering and firewalls', 'https://docs.docker.com/engine/network/packet-filtering-firewalls/'),)

    def audit(self, h):
        if not docker_installed(h):
            return na('Docker is not installed.')
        from ..ops import ufw_enabled
        if not ufw_enabled(h):
            return ok('ufw is off, so nothing is bypassed (see the firewall check).')
        if not h.is_root_user():
            return unknown('Needs sudo to read container settings.')
        found = []
        for p in h.glob('/var/lib/docker/containers/*/hostconfig.json'):
            try:
                cfg = json.loads(h.read(p) or '{}')
            except ValueError:
                continue
            for cport, binds in (cfg.get('PortBindings') or {}).items():
                for b in binds or []:
                    ip = b.get('HostIp') or '0.0.0.0'
                    if not ip.startswith(('127.', '::1')):
                        found.append('%s:%s -> container %s (%s)' % (ip, b.get('HostPort'), cport, p.split('/')[-2][:12]))
        if found:
            return fail('%d published port%s reachable around ufw' % (len(found), '' if len(found) == 1 else 's'), found)
        return ok()

    def manual(self, h, f):
        return ('# Publish on localhost only:  docker run -p 127.0.0.1:8080:8080 ...\n'
                '# or filter in the DOCKER-USER chain, for example with https://github.com/chaifeng/ufw-docker')
