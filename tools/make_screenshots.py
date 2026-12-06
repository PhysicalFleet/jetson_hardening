#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""Make the README screenshots and GIF from the demo, with headless Chrome and ffmpeg.

    python3 tools/make_screenshots.py [--chrome PATH]

Starts `run.py demo` on a spare port, drives it through its own API, and saves docs/*.png and docs/demo.gif.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = os.path.join(ROOT, 'docs')
PORT = 9494
BASE = 'http://127.0.0.1:%d' % PORT
CHROME = '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome'


def api(path, body=None, csrf=None):
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode() if body is not None else None,
                                 headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def shot(chrome, profile, url, out, w=1280, h=860, scale=2, wait=4000, tries=3):
    for i in range(tries):
        try:
            return _shot(chrome, profile, url, out, w, h, scale, wait if i == 0 else 2000)
        except subprocess.TimeoutExpired:
            print('   (chrome timed out, retrying)')
    raise RuntimeError('screenshot failed: ' + url)


def _shot(chrome, profile, url, out, w, h, scale, wait):
    profile = tempfile.mkdtemp(prefix='p', dir=profile)  # a fresh profile each time (Chrome locks it)
    subprocess.run([chrome, '--headless=new', '--disable-gpu', '--hide-scrollbars', '--no-first-run',
                    '--no-default-browser-check', '--user-data-dir=' + profile, '--window-size=%d,%d' % (w, h),
                    '--force-device-scale-factor=%s' % scale, '--virtual-time-budget=%d' % wait,
                    '--screenshot=' + out, url], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   timeout=40)
    print('  ', os.path.relpath(out, ROOT))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--chrome', default=CHROME)
    args = ap.parse_args()
    os.makedirs(DOCS, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix='jh_shots_')
    frames = os.path.join(tmp, 'frames')
    os.makedirs(frames)
    server = subprocess.Popen([sys.executable, os.path.join(ROOT, 'run.py'), 'demo', '--port', str(PORT)],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                html = urllib.request.urlopen(BASE + '/', timeout=2).read().decode()
                break
            except OSError:
                time.sleep(0.2)
        csrf = ''  # the demo needs no access token
        prof = os.path.join(tmp, 'chrome')
        os.makedirs(prof)
        n = [0]

        def frame(url, **kw):
            n[0] += 1
            p = os.path.join(frames, '%02d.png' % n[0])
            shot(args.chrome, prof, url, p, scale=1, **kw)
            return p

        light = '?still=1&theme=light'
        print('screenshots:')
        shot(args.chrome, prof, BASE + '/' + light, os.path.join(DOCS, 'overview.png'), h=1500)
        frame(BASE + '/' + light)
        frame(BASE + '/' + light + '&open=default-password&q=default-password')
        shot(args.chrome, prof, BASE + '/' + light + '&open=ssh-password-auth&q=ssh-password-auth', os.path.join(DOCS, 'fix-preview.png'), h=1250)
        frame(BASE + '/' + light + '&open=ssh-password-auth&q=ssh-password-auth')
        shot(args.chrome, prof, BASE + '/' + light + '&modal=safe', os.path.join(DOCS, 'fix-safe.png'), h=980)
        frame(BASE + '/' + light + '&modal=safe')
        api('/api/fix-safe', {'profile': 'recommended'}, csrf)
        frame(BASE + '/' + light)
        api('/api/apply', {'check': 'ssh-password-auth'}, csrf)
        shot(args.chrome, prof, BASE + '/' + light, os.path.join(DOCS, 'keep-or-undo.png'), h=860)
        frame(BASE + '/' + light)
        hist = api('/api/history')['history']
        api('/api/keep', {'id': [x for x in hist if x['status'] == 'pending'][0]['id']}, csrf)
        api('/api/apply', {'check': 'gui-autologin'}, csrf)
        frame(BASE + '/' + light)
        shot(args.chrome, prof, BASE + '/' + light + '&tab=history', os.path.join(DOCS, 'history.png'), h=1000)
        frame(BASE + '/' + light + '&tab=history')
        api('/api/demo/fixture', {'id': 'hardened-agx-orin'}, csrf)
        shot(args.chrome, prof, BASE + '/?still=1&theme=dark', os.path.join(DOCS, 'dark.png'), h=1100)
        frame(BASE + '/?still=1&theme=dark')

        if shutil.which('ffmpeg'):
            print('gif:')
            lst = os.path.join(tmp, 'list.txt')
            files = sorted(os.listdir(frames))
            durations = {1: 2.6, 2: 2.6, 3: 3.0, 4: 2.8, 5: 2.4, 6: 3.0, 7: 2.0, 8: 2.6, 9: 2.8}
            with open(lst, 'w') as f:
                for i, name in enumerate(files, 1):
                    f.write("file '%s'\nduration %.1f\n" % (os.path.join(frames, name), durations.get(i, 2.4)))
                f.write("file '%s'\n" % os.path.join(frames, files[-1]))
            pal = os.path.join(tmp, 'pal.png')
            vf = 'fps=10,scale=1000:-1:flags=lanczos'
            subprocess.run(['ffmpeg', '-y', '-loglevel', 'error', '-f', 'concat', '-safe', '0', '-i', lst,
                            '-vf', vf + ',palettegen=max_colors=128:stats_mode=diff', pal], check=True)
            subprocess.run(['ffmpeg', '-y', '-loglevel', 'error', '-f', 'concat', '-safe', '0', '-i', lst, '-i', pal,
                            '-lavfi', vf + ' [x]; [x][1:v] paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle',
                            os.path.join(DOCS, 'demo.gif')], check=True)
            print('   docs/demo.gif (%d KB)' % (os.path.getsize(os.path.join(DOCS, 'demo.gif')) // 1024))
    finally:
        server.terminate()
        server.wait(10)
        shutil.rmtree(tmp, True)


if __name__ == '__main__':
    main()
