# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""Helpers shared by checks: sshd config, SSH sessions and keys, password hashes."""

import ctypes
import ctypes.util
import glob
import hashlib
import hmac
import os
import re
import threading

# -- sshd ------------------------------------------------------------------------

SSHD_DEFAULTS = {
    'permitrootlogin': 'prohibit-password',
    'passwordauthentication': 'yes',
    'kbdinteractiveauthentication': 'yes',
    'challengeresponseauthentication': 'yes',
    'permitemptypasswords': 'no',
    'pubkeyauthentication': 'yes',
    'maxauthtries': '6',
    'x11forwarding': 'no',
    'logingracetime': '120',
    'clientaliveinterval': '0',
    'clientalivecountmax': '3',
    'usepam': 'no',
    'authorizedkeysfile': '.ssh/authorized_keys .ssh/authorized_keys2',
    'port': '22',
}


def sshd_files(h):
    """Config files in the order sshd reads them, with the line where each is included."""
    order = []

    def walk(path, depth=0):
        if depth > 8 or not h.exists(path):
            return
        order.append(path)
        in_match = False
        for line in (h.read(path) or '').splitlines():
            s = line.strip()
            if not s or s.startswith('#'):
                continue
            kw = s.split(None, 1)[0].lower()
            if kw == 'match':
                in_match = True
            if kw == 'include' and not in_match and len(s.split(None, 1)) > 1:
                for pat in s.split(None, 1)[1].split():
                    if not pat.startswith('/'):
                        pat = '/etc/ssh/' + pat
                    for f in h.glob(pat):
                        walk(f, depth + 1)
    walk('/etc/ssh/sshd_config')
    return order


def sshd_config(h):
    """Effective global sshd settings: {keyword: (value, source)} with first-value-wins."""
    def load():
        eff = {}

        def walk(path, depth=0):
            if depth > 8:
                return
            text = h.read(path)
            if text is None:
                return
            in_match = False
            for n, line in enumerate(text.splitlines(), 1):
                s = line.strip()
                if not s or s.startswith('#'):
                    continue
                parts = re.split(r'\s*=\s*|\s+', s, maxsplit=1)
                kw = parts[0].lower()
                val = parts[1].strip() if len(parts) > 1 else ''
                if kw == 'match':
                    in_match = True
                    continue
                if in_match:
                    continue
                if kw == 'include':
                    for pat in val.split():
                        if not pat.startswith('/'):
                            pat = '/etc/ssh/' + pat
                        for f in h.glob(pat):
                            walk(f, depth + 1)
                    continue
                if kw == 'port':
                    eff.setdefault('ports', []).append(val)
                if kw not in eff:
                    eff[kw] = (val.strip('"').lower() if kw != 'authorizedkeysfile' else val, '%s:%d' % (path, n))
        walk('/etc/ssh/sshd_config')
        # sshd -T is the ground truth when we can run it (handles every corner case).
        if h.live and h.which('sshd') and os.geteuid() == 0:
            rc, out, _ = h.run(['sshd', '-T'])
            if rc == 0:
                truth = {}
                for line in out.splitlines():
                    p = line.split(None, 1)
                    if len(p) == 2:
                        truth.setdefault(p[0].lower(), p[1].strip())
                for k, v in truth.items():
                    src = eff.get(k, (None, 'default'))[1]
                    eff[k] = (v if k == 'authorizedkeysfile' else v.lower(), src)
                eff['_sshd_t'] = (True, '')
        return eff
    return h.cached('sshd_config', load)


def sshd_get(h, key):
    eff = sshd_config(h)
    if key in eff:
        v = eff[key][0]
        if key == 'permitrootlogin' and v == 'without-password':
            v = 'prohibit-password'
        return v, eff[key][1]
    return SSHD_DEFAULTS.get(key), 'default'


def ssh_server(h):
    """True if an SSH server is installed or running."""
    if 'openssh-server' in h.packages():
        return True
    for u in ('ssh.service', 'sshd.service', 'ssh.socket'):
        if h.unit(u)['exists']:
            return True
    return h.exists('/usr/sbin/sshd')


def ssh_unit(h):
    for u in ('ssh.service', 'sshd.service'):
        if h.unit(u)['exists']:
            return u
    return 'ssh.service'


def ssh_dropin_target(h, keys):
    """Where our sshd settings win: a drop-in read before everything else, or the top of sshd_config.

    sshd keeps the first value it reads. Ubuntu 22.04+ includes sshd_config.d/*.conf at the very top of
    sshd_config, so a drop-in named 00-... wins. On older releases (or edited configs) we put a marked block
    at the top of sshd_config itself.
    """
    text = h.read('/etc/ssh/sshd_config') or ''
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith('#'):
            continue
        kw = s.split(None, 1)[0].lower()
        if kw == 'include' and 'sshd_config.d/' in s:
            return '/etc/ssh/sshd_config.d/00-jetson-hardening.conf', 'bottom'
        if kw in keys or kw == 'match':
            break
    return '/etc/ssh/sshd_config', 'top'


SESSION_RE = re.compile(r'^sshd(?:-session)?: ([a-z_][a-z0-9_.-]*)(?:@\S+| \[priv\]| \[accepted\]| \[net\])?\s*$')


def ssh_sessions(h):
    """Users logged in over SSH right now (from sshd process titles)."""
    users = set()
    for p in h.processes():
        m = SESSION_RE.match(p.get('cmdline', '').strip())
        if m and m.group(1) != 'sshd':
            users.add(m.group(1))
    return sorted(users)


def authorized_keys(h, user):
    """Number of usable keys in a user's authorized_keys files (best effort).

    Keys sshd would ignore are not counted: with StrictModes (the default), a home, .ssh folder or key file that
    others can write makes sshd refuse the keys; and PubkeyAuthentication no turns keys off entirely.
    """
    akf, _ = sshd_get(h, 'authorizedkeysfile')
    if sshd_get(h, 'pubkeyauthentication')[0] == 'no':
        return 0
    strict = sshd_get(h, 'strictmodes')[0] != 'no'
    n = 0
    for pat in (akf or SSHD_DEFAULTS['authorizedkeysfile']).split():
        if pat.lower() == 'none':
            continue
        pat = pat.replace('%h', user['home']).replace('%u', user['name']).replace('%%', '%')
        if not pat.startswith('/'):
            pat = user['home'].rstrip('/') + '/' + pat
        if strict and any((h.lstat(p) is not None and h.lstat(p).st_mode & 0o022)
                          for p in (pat, os.path.dirname(pat), user['home'])):
            continue
        text = h.read(pat) or ''
        for line in text.splitlines():
            s = line.strip()
            if s and not s.startswith('#') and re.search(r'(ssh-(ed25519|rsa|dss)|ecdsa-sha2-|sk-ssh-|sk-ecdsa-)', s):
                n += 1
    return n


def sudo_users(h):
    """Login accounts that can become root with sudo (group sudo/admin/wheel or a sudoers user line)."""
    users = {u['name']: u for u in h.login_users()}
    names = set()
    for g in ('sudo', 'admin', 'wheel'):
        names.update(m for m in h.group_members(g) if m in users)
    for path, line in sudoers_lines(h):
        tok = line.split()[0]
        if tok in users and not tok.startswith(('%', 'Defaults')):
            names.add(tok)
    return [users[n] for n in sorted(names) if n != 'root']


def sudoers_lines(h):
    files = ['/etc/sudoers'] + ['/etc/sudoers.d/' + f for f in h.listdir('/etc/sudoers.d')
                                if not f.endswith('~') and '.' not in f]
    out = []
    for p in files:
        text = h.read(p)
        if text is None:
            continue
        cont = ''
        for line in text.splitlines():
            s = line.strip()
            if s.endswith('\\'):
                cont += s[:-1] + ' '
                continue
            s = cont + s
            cont = ''
            if not s or (s.startswith('#') and not s.startswith(('#include', '#includedir'))):
                continue
            out.append((p, s))
    return out


def access_paths(h):
    """Facts used to make sure an SSH change can't lock anybody out."""
    sudoers = sudo_users(h)
    with_keys = [u['name'] for u in sudoers if authorized_keys(h, u) > 0]
    root = next((u for u in h.passwd() if u['uid'] == 0), None)
    root_keys = authorized_keys(h, root) if root else 0
    return {'sudo_users': [u['name'] for u in sudoers], 'sudo_users_with_keys': with_keys,
            'root_keys': root_keys, 'sessions': ssh_sessions(h)}


# -- password hashes ---------------------------------------------------------------

_crypt_lock = threading.Lock()
_libcrypt = None


def _load_libcrypt():
    global _libcrypt
    if _libcrypt is None:
        _libcrypt = False
        for name in (ctypes.util.find_library('crypt'), 'libcrypt.so.1', 'libcrypt.so.2'):
            if not name:
                continue
            try:
                lib = ctypes.CDLL(name)
                lib.crypt.restype = ctypes.c_char_p
                lib.crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
                _libcrypt = lib
                break
            except OSError:
                continue
    return _libcrypt or None


_verify_memo = {}


def verify_password(password, hashed):
    """True/False, or None if this hash type can't be checked here."""
    key = (password, hashed)
    if key not in _verify_memo:
        if len(_verify_memo) > 4096:
            _verify_memo.clear()
        _verify_memo[key] = _verify_password(password, hashed)
    return _verify_memo[key]


def _verify_password(password, hashed):
    if not hashed or hashed[0] in '!*' or not hashed.startswith('$'):
        return False if hashed and hashed[0] in '!*' else None
    lib = _load_libcrypt() if os.uname().sysname == 'Linux' else None
    if lib is not None:
        with _crypt_lock:
            out = lib.crypt(password.encode(), hashed.encode())
        if out and not out.startswith(b'*'):
            return hmac.compare_digest(out.decode(), hashed)
    if hashed.startswith(('$6$', '$5$')):
        return hmac.compare_digest(sha_crypt(password, hashed), hashed)
    return None


_B64 = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
_PERM512 = [(0, 21, 42), (22, 43, 1), (44, 2, 23), (3, 24, 45), (25, 46, 4), (47, 5, 26), (6, 27, 48),
            (28, 49, 7), (50, 8, 29), (9, 30, 51), (31, 52, 10), (53, 11, 32), (12, 33, 54), (34, 55, 13),
            (56, 14, 35), (15, 36, 57), (37, 58, 16), (59, 17, 38), (18, 39, 60), (40, 61, 19), (62, 20, 41)]
_PERM256 = [(0, 10, 20), (21, 1, 11), (12, 22, 2), (3, 13, 23), (24, 4, 14), (15, 25, 5), (6, 16, 26),
            (27, 7, 17), (18, 28, 8), (9, 19, 29)]


def _b64(b2, b1, b0, n):
    w = (b2 << 16) | (b1 << 8) | b0
    out = ''
    for _ in range(n):
        out += _B64[w & 0x3f]
        w >>= 6
    return out


def sha_crypt(password, setting):
    """SHA-256/512 crypt (glibc "$5$" / "$6$"), for systems without libcrypt."""
    kind = setting[1]
    H = hashlib.sha512 if kind == '6' else hashlib.sha256
    size = 64 if kind == '6' else 32
    rest = setting[3:]
    rounds, custom = 5000, False
    if rest.startswith('rounds='):
        r, rest = rest[7:].split('$', 1)
        rounds, custom = max(1000, min(999999999, int(r))), True
    salt = rest.split('$', 1)[0][:16].encode()
    p = password.encode()
    b = H(p + salt + p).digest()
    a = H(p + salt)
    n = len(p)
    while n > size:
        a.update(b)
        n -= size
    a.update(b[:n])
    i = len(p)
    while i:
        a.update(b if i & 1 else p)
        i >>= 1
    a = a.digest()
    dp = H(p * len(p)).digest()
    pp = (dp * (len(p) // size + 1))[:len(p)]
    ds = H(salt * (16 + a[0])).digest()
    ss = (ds * (len(salt) // size + 1))[:len(salt)]
    c = a
    for r in range(rounds):
        x = H()
        x.update(pp if r & 1 else c)
        if r % 3:
            x.update(ss)
        if r % 7:
            x.update(pp)
        x.update(c if r & 1 else pp)
        c = x.digest()
    if kind == '6':
        enc = ''.join(_b64(c[i], c[j], c[k], 4) for i, j, k in _PERM512) + _b64(0, 0, c[63], 2)
    else:
        enc = ''.join(_b64(c[i], c[j], c[k], 4) for i, j, k in _PERM256) + _b64(0, c[31], c[30], 3)
    head = '$%s$' % kind + ('rounds=%d$' % rounds if custom else '')
    return head + salt.decode() + '$' + enc


def world_writable_scan(h, roots=('/etc', '/usr', '/opt', '/var/lib', '/boot', '/lib', '/srv'),
                        limit=200, max_entries=400000):
    """World-writable regular files and non-sticky directories under system paths (bounded)."""
    found, seen = [], 0
    skip = ('/proc', '/sys', '/dev', '/run', '/tmp', '/var/tmp', '/snap')
    for top in roots:
        base = h.path(top)
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            rel = '/' + os.path.relpath(dirpath, h.root) if h.root != '/' else dirpath
            if rel.startswith(skip):
                dirnames[:] = []
                continue
            for name in dirnames + filenames:
                seen += 1
                full = os.path.join(dirpath, name)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                mode = st.st_mode
                if not mode & 0o002:
                    continue
                import stat as _s
                if _s.S_ISLNK(mode) or _s.S_ISSOCK(mode) or _s.S_ISCHR(mode) or _s.S_ISBLK(mode) or _s.S_ISFIFO(mode):
                    continue
                if _s.S_ISDIR(mode) and mode & 0o1000:
                    continue  # sticky directories (like /tmp) are fine
                p = os.path.join(rel, name)
                found.append((p, mode & 0o7777, 'dir' if _s.S_ISDIR(mode) else 'file'))
                if len(found) >= limit:
                    return found, True
            if seen > max_entries:
                return found, True
    return found, False


def glob_real(pattern):
    return glob.glob(pattern)
