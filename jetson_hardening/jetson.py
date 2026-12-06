# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""Which Jetson this is, and its JetPack / Jetson Linux (L4T) release."""

import json
import os
import re

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'l4t.json')

SOCS = {'tegra210': 'Tegra X1 (T210)', 'tegra186': 'Tegra X2 (T186)', 'tegra194': 'Xavier (T194)',
        'tegra234': 'Orin (T234)', 'tegra264': 'Thor (T264)'}

MODULES = [
    ('p3767-0000', 'Jetson Orin NX 16GB'), ('p3767-0001', 'Jetson Orin NX 8GB'),
    ('p3767-0003', 'Jetson Orin Nano 8GB'), ('p3767-0004', 'Jetson Orin Nano 4GB'),
    ('p3767-0005', 'Jetson Orin Nano Developer Kit'),
    ('p3701-0000', 'Jetson AGX Orin'), ('p3701-0004', 'Jetson AGX Orin 32GB'),
    ('p3701-0005', 'Jetson AGX Orin 64GB'), ('p3701-0008', 'Jetson AGX Orin Industrial'),
    ('p3834-0008', 'Jetson T5000 (AGX Thor)'), ('p3834-0000', 'Jetson T4000 (Thor)'),
    ('p3668-0000', 'Jetson Xavier NX'), ('p3668-0001', 'Jetson Xavier NX'), ('p3668-0003', 'Jetson Xavier NX 16GB'),
    ('p2888-0001', 'Jetson AGX Xavier 16GB'), ('p2888-0004', 'Jetson AGX Xavier 32GB'),
    ('p2888-0005', 'Jetson AGX Xavier 64GB'), ('p2888-0008', 'Jetson AGX Xavier Industrial'),
    ('p3448-0000', 'Jetson Nano 4GB'), ('p3448-0002', 'Jetson Nano 4GB (eMMC)'), ('p3448-0003', 'Jetson Nano 2GB'),
    ('p3310', 'Jetson TX2'), ('p3489-0888', 'Jetson TX2 4GB'), ('p3489', 'Jetson TX2i'),
    ('p3636', 'Jetson TX2 NX'), ('p2180', 'Jetson TX1'),
]


def load_data():
    with open(DATA) as f:
        return json.load(f)


def parse_version(s):
    m = re.match(r'^\s*(\d+)\.(\d+)(?:\.(\d+))?', s or '')
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def vstr(v):
    return '%d.%d.%d' % v if v else '?'


def l4t_version(h):
    """(major, minor, patch) of Jetson Linux, from the nvidia-l4t-core package or /etc/nv_tegra_release."""
    pv = h.packages().get('nvidia-l4t-core')
    v = parse_version(pv) if pv else None
    if v:
        return v, 'nvidia-l4t-core %s' % pv
    rel = h.read('/etc/nv_tegra_release') or ''
    m = re.search(r'#\s*R(\d+)\s*\(release\),\s*REVISION:\s*(\d+)(?:\.(\d+))?', rel)
    if m:
        return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)), '/etc/nv_tegra_release'
    return None, None


def device_info(h):
    def compute():
        model = (h.read('/proc/device-tree/model') or h.read('/sys/firmware/devicetree/base/model') or '').strip('\0 \n')
        compat = (h.read('/proc/device-tree/compatible') or h.read('/sys/firmware/devicetree/base/compatible') or '')
        compat = [c for c in compat.split('\0') if c]
        soc = next((c.split(',', 1)[1] for c in compat if c.split(',')[-1] in SOCS), None)
        module = None
        joined = ' '.join(compat).lower()
        for part, name in MODULES:
            if part in joined:
                module = name
                break
        ver, src = l4t_version(h)
        osr = h.os_release()
        data = load_data()
        branch = data['branches'].get(str(ver[0])) if ver else None
        jetpack = None
        if ver:
            key = vstr(ver)
            jetpack = data.get('jetpack', {}).get(key) or data.get('jetpack', {}).get('%d.%d' % ver[:2])
        is_jetson = bool(soc or ver or 'jetson' in model.lower() or h.exists('/etc/nv_tegra_release'))
        name = model or module or ('NVIDIA Jetson' if is_jetson else (osr.get('PRETTY_NAME') or 'Linux machine'))
        if model and 'super' in model.lower() and module and 'Super' not in module:
            module += ' (Super)'
        return {
            'is_jetson': is_jetson, 'model': model, 'module': module, 'soc': SOCS.get(soc or '', soc),
            'name': name.replace('NVIDIA ', '') if name else name, 'compatible': compat,
            'l4t': vstr(ver) if ver else None, 'l4t_source': src, 'jetpack': jetpack,
            'branch': branch and branch.get('name'), 'ubuntu': osr.get('VERSION_ID'),
            'os': osr.get('PRETTY_NAME'), 'hostname': (h.read('/etc/hostname') or '').strip() or None,
            'kernel': (h.state().get('kernel_release') if h.mode == 'demo' else (os.uname().release if h.live else None)),
        }
    return h.cached('device_info', compute)
