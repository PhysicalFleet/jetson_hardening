#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Print the README's table of checks, grouped by category, from the check registry."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from jetson_hardening import engine  # noqa: F401,E402
from jetson_hardening.core import REGISTRY, PROFILE_LABELS  # noqa: E402

ORDER = ['Accounts', 'Remote access', 'Network', 'Physical access', 'Jetson', 'Kernel', 'Updates', 'System', 'Docker']
print('| Area | Check | Profile | Fix | CIS |')
print('|---|---|---|---|---|')
for cat in ORDER:
    rows = [c for c in REGISTRY if c.category == cat]
    for i, c in enumerate(rows):
        fix = 'one click + undo' if c.has_auto_fix() else ('report' if c.severity == 'info' else 'exact steps')
        print('| %s | %s `%s` | %s | %s | %s |' % ('**%s**' % cat if i == 0 else '', c.ok_title or c.title, c.id,
                                                PROFILE_LABELS[c.profile], fix, c.cis or ''))
