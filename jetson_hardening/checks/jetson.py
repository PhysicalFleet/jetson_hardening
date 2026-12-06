# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""Jetson-only checks: L4T release vs NVIDIA security bulletins, NVIDIA apt repo, Secure Boot fuses
(read-only, never burned), disk encryption, OP-TEE, Container Toolkit, cloned identities."""

import base64
import hashlib
import re

from ..core import Check, register, ok, fail, na, unknown, info
from ..jetson import device_info, load_data, l4t_version, parse_version, vstr

NEVER_BURN = ('This tool only reads fuses. Burning them is permanent: a wrong key or order bricks the module, '
              'so do it from a host PC following NVIDIA\'s guide, on a test unit first.')


def _branch(h):
    v, _ = l4t_version(h)
    return v, (str(v[0]) if v else None)


def _doc(kind, branch):
    docs = load_data()['docs'][kind]
    return docs.get(branch) or docs[sorted(docs)[-1]]


class JetsonCheck(Check):
    jetson_only = True
    category = 'Jetson'


@register
class L4TBulletins(JetsonCheck):
    id = 'l4t-security'
    title = 'Jetson Linux has unpatched NVIDIA security bulletins'
    ok_title = 'Jetson Linux is patched for every NVIDIA bulletin'
    severity = 'high'
    profile = 'essentials'
    why = ('NVIDIA publishes Jetson vulnerabilities (kernel, GPU driver, bootloader, video codecs) with the release '
           'that fixes them. A Jetson on an older release is exposed to bugs anyone can read about.')
    refs = (('NVIDIA product security bulletins', 'https://www.nvidia.com/en-us/security/'),
            ('Jetson Linux archive', 'https://developer.nvidia.com/embedded/jetson-linux-archive'))

    def audit(self, h):
        v, src = l4t_version(h)
        if not v:
            return na('Jetson Linux version not found.') if not device_info(h)['is_jetson'] else unknown(
                'Could not read the Jetson Linux version (/etc/nv_tegra_release).')
        data = load_data()
        dev = device_info(h)
        soc = next((c.split(',', 1)[1] for c in dev['compatible'] if c.endswith(('tegra194', 'tegra234', 'tegra264',
                                                                                 'tegra186', 'tegra210'))), None)
        compat = ' '.join(dev['compatible']).lower()
        branch = str(v[0])
        binfo = data['branches'].get(branch)
        open_, details, worst = [], [], 0.0
        for b in data['bulletins']:
            if soc and b.get('socs') and soc not in b['socs']:
                continue
            if b.get('modules') and compat and not any(m in compat for m in b['modules']):
                continue
            fixed = b['fixed'].get(branch, 'absent')
            if fixed == 'absent':
                continue
            if fixed is None or v < parse_version(fixed):
                open_.append(b)
                worst = max(worst, b['max_cvss'])
                details.append('Bulletin %s (%s, CVSS up to %.1f): %s. %s' % (
                    b['id'], b['date'], b['max_cvss'], ', '.join(b['cves']),
                    'Fixed in %s.' % fixed if fixed else 'No fix for this branch: move to a newer JetPack.'))
        latest = parse_version(binfo['latest']) if binfo else None
        eol = binfo.get('eol') if binfo else None
        head = 'L4T %s (%s)' % (vstr(v), src)
        if eol:
            details.insert(0, binfo['eol_note'])
        if open_ or eol:
            sev = 'critical' if worst >= 9.0 else ('high' if worst >= 7.0 or eol else 'medium')
            target = binfo['latest'] if binfo else '?'
            fixed_all = max((parse_version(b['fixed'].get(branch) or '0.0.0') for b in open_), default=None)
            msg = '%s: %d unpatched bulletin%s' % (head, len(open_), '' if len(open_) == 1 else 's') if open_ else head
            if eol:
                msg += '; end of life' if open_ else ': end of life, no more security fixes'
            return fail(msg, details, severity=sev, target=target, fixed_all=vstr(fixed_all) if fixed_all else None)
        if latest and v < latest:
            return ok('%s has every bulletin fix. %s is the newest release on this branch.' % (head, binfo['latest']))
        return ok('%s, the newest release on this branch.' % head)

    def manual(self, h, f):
        v, branch = _branch(h)
        if branch in ('32', '34', '38'):
            return ('# This branch gets no more fixes. Reflash with a supported JetPack release:\n'
                    '# https://developer.nvidia.com/embedded/jetpack-archive')
        return ('# Point releases come through apt (keep stable power; this can update boot firmware):\n'
                'sudo apt update && sudo apt dist-upgrade\nsudo reboot\n'
                '# Moving to a newer minor release (for example r36.4 -> r36.5): edit the release in\n'
                '# /etc/apt/sources.list.d/nvidia-l4t-apt-source.list first. Guide: ' + _doc('updates', branch or '36'))


@register
class NvidiaAptRepo(JetsonCheck):
    id = 'nvidia-apt-repo'
    title = 'NVIDIA\'s apt repository is missing or out of date'
    ok_title = 'NVIDIA\'s apt repository is set up'
    severity = 'medium'
    profile = 'recommended'
    why = 'NVIDIA ships Jetson security fixes through its apt repository. Without it, apt upgrade never patches L4T.'

    def audit(self, h):
        v, src = l4t_version(h)
        if not v:
            return unknown('Jetson Linux version not found.')
        path = '/etc/apt/sources.list.d/nvidia-l4t-apt-source.list'
        text = h.read(path)
        lines = [l.strip() for l in (text or '').splitlines() if l.strip().startswith('deb ')]
        if not lines:
            for p in h.glob('/etc/apt/sources.list.d/*.sources'):
                t = h.read(p) or ''
                if 'repo.download.nvidia.com/jetson' in t:
                    lines = ['deb ' + t]
                    path = p
        if not lines:
            return fail('No NVIDIA L4T apt source', ['%s is missing or empty.' % path])
        bad = [l for l in lines if 'http://' in l and 'nvidia' in l]
        if bad:
            return fail('NVIDIA repo uses plain HTTP', bad, severity='low')
        rel = re.findall(r'\br(\d+)\.(\d+)\b', ' '.join(lines))
        if rel:
            maj, mnr = int(rel[0][0]), int(rel[0][1])
            if (maj, mnr) < v[:2]:
                return fail('apt points at r%d.%d but L4T %s is installed' % (maj, mnr, vstr(v)), lines, severity='low')
        return ok('%s' % lines[0][:120])


def read_fuses(h):
    """{name: int} from nv_fuse_read.sh (R35+) or the fuse sysfs nodes (R32, R35). Read-only."""
    out, how = {}, None
    if h.mode == 'demo':
        return h.state().get('fuses'), 'demo'
    if not h.live:
        return None, None
    if h.exists('/usr/sbin/nv_fuse_read.sh') and h.is_root_user():
        rc, text, _ = h.run(['/usr/sbin/nv_fuse_read.sh'], timeout=30)
        if rc == 0:
            for m in re.finditer(r'^\s*([a-z0-9_]+)\s*:\s*(0x[0-9a-fA-F]+)', text, re.M):
                out[m.group(1)] = int(m.group(2), 16)
            if out:
                return out, 'nv_fuse_read.sh'
    for d in ['/sys/devices/platform/tegra-fuse', '/sys/devices/platform/efuse-burn'] + \
            h.glob('/sys/devices/*efuse*/*efuse-burn*'):
        for name in ('odm_production_mode', 'security_mode', 'public_key', 'public_key_hash', 'boot_security_info',
                     'secure_boot_key', 'odm_lock'):
            t = h.read('%s/%s' % (d, name))
            if t and t.strip():
                try:
                    out[name] = int(t.strip(), 16)
                except ValueError:
                    pass
        if out:
            return out, d
    return None, None


def uefi_secure_boot(h):
    data = h.read_bytes('/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c')
    if data and len(data) >= 5:
        return data[4] == 1
    return None


@register
class SecureBoot(JetsonCheck):
    id = 'secure-boot'
    title = 'Secure Boot is not fused: anyone with the robot can flash it'
    ok_title = 'Secure Boot is fused (production mode)'
    severity = 'medium'
    profile = 'strict'
    category = 'Physical access'
    why = ('Without Secure Boot fuses, anyone who can hold the recovery button and plug in a USB cable can flash '
           'their own bootloader and OS, or read your disk. Dev kits ship unfused; production robots in public '
           'places should be fused (together with disk encryption).')

    def audit(self, h):
        v, branch = _branch(h)
        fuses, how = read_fuses(h)
        uefi = uefi_secure_boot(h)
        extra = ['UEFI Secure Boot: %s' % ('on' if uefi else 'off')] if uefi is not None else []
        if fuses is None:
            if not h.is_root_user():
                return unknown('Needs sudo to read the fuses.', extra)
            return unknown('Could not read the fuses on this release.', extra)
        mode = fuses.get('security_mode', fuses.get('odm_production_mode'))
        key = fuses.get('public_key_hash', fuses.get('public_key'))
        details = ['%s = 0x%x' % (k, fuses[k]) for k in ('security_mode', 'odm_production_mode', 'boot_security_info',
                                                          'public_key_hash', 'public_key') if k in fuses] + extra
        details.append('Read with %s.' % how)
        soc = ' '.join(device_info(h)['compatible'])
        if not any(fuses.values()) and 'tegra264' in soc:
            return unknown('All fuses read as zero. On Jetson Thor this is not reliable; check with flash.sh --read-info '
                           'from a host.', details)
        if mode == 1 and key:
            return ok('Production mode with a PKC key.', details)
        if key:
            return fail('A PKC key is burned but production mode (SecurityMode) is not set', details,
                        severity='medium', partial=True)
        return fail('Not fused (the dev kit default)', details)

    def manual(self, h, f):
        v, branch = _branch(h)
        return ('# %s\n# NVIDIA Secure Boot guide for this release:\n# %s\n'
                '# Plan it with disk encryption (check disk-encryption): Secure Boot alone does not protect data on the disk.'
                % (NEVER_BURN, _doc('secure_boot', branch or '36')))


def _root_on_luks(h):
    if h.mode == 'demo':
        return h.state().get('rootfs_encrypted', False), []
    hits = []
    for line in (h.read('/proc/self/mountinfo') or '').splitlines():
        f = line.split()
        if len(f) > 4 and f[4] == '/':
            src = line.split(' - ')[-1].split()
            if len(src) > 1 and ('/dev/mapper/' in src[1] or '/dev/dm-' in src[1]):
                hits.append('/ is on %s' % src[1])
    for u in h.glob('/sys/block/dm-*/dm/uuid'):
        if (h.read(u) or '').startswith('CRYPT-'):
            hits.append('%s: %s' % (u.split('/')[3], (h.read('/sys/block/%s/dm/name' % u.split('/')[3]) or '').strip()))
    root = any(x.startswith('/ is on') for x in hits) and any(not x.startswith('/ is on') for x in hits)
    return root, hits


@register
class DiskEncryption(JetsonCheck):
    id = 'disk-encryption'
    title = 'The disk is not encrypted'
    ok_title = 'The root filesystem is encrypted'
    severity = 'medium'
    profile = 'strict'
    category = 'Physical access'
    why = ('A robot can be stolen or lost. Without encryption, pulling the NVMe or SD card (or booting it in recovery '
           'mode) gives away your models, code, Wi-Fi passwords and keys. Jetson Linux encrypts with LUKS, unlocked '
           'by OP-TEE at boot, so it needs no password on the robot.')

    def audit(self, h):
        if h.mode == 'offline':
            return unknown('Needs a running system.')
        root, hits = _root_on_luks(h)
        if root:
            return ok('Root is on dm-crypt.', hits)
        uda = [x for x in hits if 'UDA' in x or 'crypt_' in x]
        if uda:
            return fail('Root is not encrypted (other volumes are)', hits, severity='low')
        return fail('No encrypted root filesystem', hits)

    def manual(self, h, f):
        v, branch = _branch(h)
        return ('# Encryption is set up when flashing (needs a reflash): ROOTFS_ENC=1 with your own disk key.\n'
                '# Never ship NVIDIA\'s sample keys. Guide: %s' % _doc('disk_encryption', branch or '36'))


@register
class OpTee(JetsonCheck):
    id = 'optee'
    title = 'The secure world (OP-TEE) is not running'
    ok_title = 'OP-TEE is running'
    severity = 'low'
    profile = 'strict'
    why = ('OP-TEE holds the disk-encryption key service and hardware-backed keys. If it is not running, disk '
           'encryption and secure key storage do not work.')

    def audit(self, h):
        v, branch = _branch(h)
        if branch == '32':
            return na('JetPack 4 uses Trusty instead of OP-TEE.')
        if h.mode == 'offline':
            return unknown('Needs a running system.')
        procs = [p for p in h.processes() if p.get('comm') == 'tee-supplicant']
        dev = h.exists('/dev/tee0') if h.mode != 'demo' else h.state().get('tee_device', False)
        unit = h.unit('nv-tee-supplicant.service')
        if (dev or procs) and (procs or unit['active'] == 'active'):
            return ok('tee-supplicant is running.')
        d = ['/dev/tee0 %s' % ('present' if dev else 'missing'),
             'nv-tee-supplicant.service is %s' % unit['active']]
        return fail('OP-TEE is not running', d, unit=unit['exists'])

    def manual(self, h, f):
        v, branch = _branch(h)
        return ('sudo systemctl enable --now nv-tee-supplicant.service\n# Guide: %s' % _doc('optee', branch or '36'))


@register
class ContainerToolkit(JetsonCheck):
    id = 'container-toolkit'
    title = 'NVIDIA Container Toolkit has known container-escape bugs'
    ok_title = 'NVIDIA Container Toolkit is patched'
    severity = 'medium'
    profile = 'recommended'
    category = 'Docker'
    jetson_only = False
    why = ('Bugs in the NVIDIA Container Toolkit (for example CVE-2024-0132 and "NVIDIAScape" CVE-2025-23266) let a '
           'malicious container image escape to the host. A robot pulling images from a registry is exposed. The '
           'Jetson apt repos ship older toolkits than the fixed ones on every branch except r39.2.')

    def audit(self, h):
        pk = h.packages()
        ver = pk.get('nvidia-container-toolkit') or pk.get('nvidia-container-toolkit-base') or pk.get('libnvidia-container1')
        if not ver:
            return na('NVIDIA Container Toolkit is not installed.')
        v = parse_version(re.sub(r'~.*', '', ver))
        if not v:
            return unknown('Unknown version %s' % ver)
        missing = []
        for b in load_data()['container_toolkit']:
            if v < parse_version(b['fixed']):
                note = ''
                if b.get('cdi_only_below') and v < parse_version(b['cdi_only_below']):
                    note = ' (CDI mode only at this version)'
                missing.append('Bulletin %s: %s, fixed in %s%s' % (b['id'], ', '.join(b['cves']), b['fixed'], note))
        if missing:
            return fail('Version %s is missing %d fix%s' % (ver, len(missing), '' if len(missing) == 1 else 'es'),
                        missing + ['NVIDIA does not say which of these reach Jetson\'s default CSV mode; upgrade anyway.'],
                        version=ver)
        return ok('Version %s.' % ver)

    def manual(self, h, f):
        return ('# Upgrade from NVIDIA\'s container toolkit repository:\n'
                '# https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/latest/install-guide.html\n'
                'sudo apt update && sudo apt install --only-upgrade nvidia-container-toolkit nvidia-container-toolkit-base '
                'libnvidia-container-tools libnvidia-container1\nsudo systemctl restart docker   # restarts containers')


@register
class ClonedIdentity(JetsonCheck):
    id = 'machine-identity'
    title = 'Machine identity'
    category = 'Jetson'
    severity = 'info'
    profile = 'recommended'
    jetson_only = False
    why = ('Machines flashed from one cloned disk image share the same machine-id and SSH host keys. NVIDIA bulletin '
           '5797 (CVE-2026-24148) concerns devices sharing a machine ID, and shared host keys let one machine '
           'impersonate another. Compare these values across your fleet: they must all differ.')

    def audit(self, h):
        mid = (h.read('/etc/machine-id') or '').strip()
        keys = []
        for p in h.glob('/etc/ssh/ssh_host_*_key.pub'):
            parts = (h.read(p) or '').split()
            if len(parts) >= 2:
                try:
                    fp = base64.b64encode(hashlib.sha256(base64.b64decode(parts[1])).digest()).decode().rstrip('=')
                    keys.append('%s SHA256:%s' % (parts[0], fp))
                except ValueError:
                    pass
        d = ['machine-id %s' % (mid or 'missing')] + keys
        host = (h.read('/etc/hostname') or '').strip()
        if host == 'tegra-ubuntu':
            d.append('Hostname is still the default "tegra-ubuntu".')
        return info('machine-id %s…, %d SSH host key%s' % (mid[:8], len(keys), '' if len(keys) == 1 else 's'), d)

    def manual(self, h, f):
        return ('# Only if this disk was cloned from another machine:\n'
                'sudo rm /etc/machine-id && sudo systemd-machine-id-setup\n'
                'sudo rm /etc/ssh/ssh_host_* && sudo dpkg-reconfigure openssh-server')
