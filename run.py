#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""
Jetson Hardening, straight from a git clone: no install, Python 3 standard library only.

    sudo python3 run.py              # web UI on http://localhost:9393 (prints a link with an access token)
    sudo python3 run.py audit        # report and score in the terminal
    sudo python3 run.py fix <check>  # fix one check, with a preview and an undo
    sudo python3 run.py undo last    # undo the last change
    python3 run.py demo              # try it on a made-up Jetson, on any computer
"""

import os
import sys

if sys.version_info < (3, 6):
    sys.exit('jetson_hardening needs Python 3.6 or newer.')

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from jetson_hardening.cli import main  # noqa: E402

if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print()
        sys.exit(130)
