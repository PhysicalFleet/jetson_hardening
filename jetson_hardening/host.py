# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""The machine being audited.

A Host is either the live system (root "/"), an offline root filesystem
(``--root /mnt/rootfs``, read-only) or a demo fixture (a temporary copy of a
fixture tree plus a JSON state that stands in for systemd, processes and
sockets). Checks and fixes only talk to the system through this class, which
is what makes the demo and the tests exercise the same code as a real Jetson.
"""

import glob as _glob
import json
import os
import pwd
import grp
import re
import shutil
import stat
import subprocess
import tempfile


class Host:
    """Access to one machine's files, commands and runtime state."""

    def __init__(self, root='/', mode='live', state_path=None):
        assert mode in ('live', 'offline', 'demo')
        self.root = os.path.abspath(root)
        self.mode = mode
        self.state_path = state_path
        self._state = None
        if mode == 'demo':
            with open(state_path) as f:
                self._state = json.load(f)
        self._cache = {}

    # -- general -----------------------------------------------------------
    @property
    def live(self):
        return self.mode == 'live'

    @property
    def runtime(self):
        """True when processes, sockets and services can be inspected."""
        return self.mode in ('live', 'demo')

    @property
    def can_change(self):
        if self.mode == 'demo':
            return True
        return self.mode == 'live' and os.geteuid() == 0

    def is_root_user(self):
        return self.mode == 'demo' or os.geteuid() == 0

    def invalidate(self):
        self._cache.clear()

    def cached(self, key, fn):
        if key not in self._cache:
            self._cache[key] = fn()
        return self._cache[key]

    def path(self, p):
        if self.root == '/':
            return p
        return os.path.join(self.root, p.lstrip('/'))

    # -- files -------------------------------------------------------------
    def read(self, p, default=None, limit=4 * 1024 * 1024):
        data = self.read_bytes(p, limit)
        return data.decode('utf-8', 'replace') if data is not None else default

    def read_bytes(self, p, limit=16 * 1024 * 1024):
        """Read a regular file. Never blocks on a FIFO a user planted, never reads devices, and reads in
        small chunks (procfs refuses one huge read: ENOMEM on /proc/sys with a 4 MB count)."""
        real = self.path(p)
        if self.mode == 'offline' and not os.path.realpath(real).startswith(os.path.realpath(self.root).rstrip('/') + '/'):
            return None  # an absolute symlink inside an image must not read this machine's files
        try:
            fd = os.open(real, os.O_RDONLY | os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0))
        except OSError:
            return None
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            chunks, total = [], 0
            while total < limit:
                c = os.read(fd, min(65536, limit - total))
                if not c:
                    break
                chunks.append(c)
                total += len(c)
            return b''.join(chunks)
        except OSError:
            return None
        finally:
            os.close(fd)

    def exists(self, p):
        return os.path.lexists(self.path(p))

    def isdir(self, p):
        return os.path.isdir(self.path(p))

    def listdir(self, p):
        try:
            return sorted(os.listdir(self.path(p)))
        except OSError:
            return []

    def glob(self, pattern):
        out = _glob.glob(self.path(pattern))
        if self.root != '/':
            out = ['/' + os.path.relpath(x, self.root) for x in out]
        return sorted(out)

    def lstat(self, p):
        try:
            return os.lstat(self.path(p))
        except OSError:
            return None

    def readlink(self, p):
        try:
            return os.readlink(self.path(p))
        except OSError:
            return None

    def write(self, p, data, mode=None, uid=None, gid=None):
        """Atomically replace a file, keeping its mode and owner by default."""
        if not self.can_change:
            raise PermissionError('this host is read-only')
        real = self.path(p)
        d = os.path.dirname(real)
        os.makedirs(d, exist_ok=True)
        old = self.lstat(p)
        if old is not None and stat.S_ISLNK(old.st_mode):
            raise OSError('refusing to replace symlink %s' % p)
        if mode is None:
            mode = stat.S_IMODE(old.st_mode) if old else 0o644
        if uid is None:
            uid = old.st_uid if old else 0
        if gid is None:
            gid = old.st_gid if old else 0
        if isinstance(data, str):
            data = data.encode()
        fd, tmp = tempfile.mkstemp(prefix='.jh-', dir=d)
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, mode)
            if self.mode == 'live':
                os.chown(tmp, uid, gid)
            os.replace(tmp, real)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def remove(self, p):
        if not self.can_change:
            raise PermissionError('this host is read-only')
        try:
            os.unlink(self.path(p))
        except FileNotFoundError:
            pass

    def chmod(self, p, mode, expect_uid=None, expect_ino=None):
        """Change a mode without following symlinks and without a check-then-use race: open the path with
        O_NOFOLLOW and fchmod the open file. Returns the (dev, ino) that was changed."""
        if not self.can_change:
            raise PermissionError('this host is read-only')
        flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0)
        fd = os.open(self.path(p), flags)
        try:
            st = os.fstat(fd)
            if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
                raise OSError('refusing to chmod %s: not a regular file or folder' % p)
            if expect_uid is not None and self.mode == 'live' and st.st_uid != expect_uid:
                raise OSError('refusing to chmod %s: owner changed' % p)
            if expect_ino is not None and (st.st_dev, st.st_ino) != tuple(expect_ino):
                raise OSError('refusing to chmod %s: it was replaced since the fix' % p)
            os.fchmod(fd, mode)
            return (st.st_dev, st.st_ino)
        finally:
            os.close(fd)

    # -- commands ----------------------------------------------------------
    def which(self, name):
        if self.mode == 'demo':
            return '/usr/bin/' + name if name in self._state.get('commands_present', DEFAULT_DEMO_COMMANDS) else None
        for d in ('/usr/sbin', '/usr/bin', '/sbin', '/bin', '/usr/local/sbin', '/usr/local/bin'):
            p = os.path.join(d, name)
            if os.access(self.path(p), os.X_OK):
                return p
        return None

    def run(self, argv, timeout=60, input=None):
        """Run a command. Returns (returncode, stdout, stderr). Never uses a shell."""
        if self.mode == 'demo':
            return FakeRunner(self).run(list(argv))
        if self.mode == 'offline':
            return 127, '', 'offline image: commands are not run'
        env = dict(os.environ, LC_ALL='C', LANG='C', DEBIAN_FRONTEND='noninteractive')
        try:
            p = subprocess.run(list(argv), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
                               input=input, env=env, universal_newlines=True, errors='replace')
            return p.returncode, p.stdout, p.stderr
        except FileNotFoundError:
            return 127, '', '%s: not found' % argv[0]
        except subprocess.TimeoutExpired:
            return 124, '', '%s: timed out after %ss' % (argv[0], timeout)

    # -- demo state --------------------------------------------------------
    def state(self):
        return self._state

    def save_state(self):
        if self.mode == 'demo':
            with open(self.state_path, 'w') as f:
                json.dump(self._state, f, indent=1, sort_keys=True)

    # -- sysctl ------------------------------------------------------------
    def sysctl(self, key):
        """Runtime value of a sysctl, or None if unknown."""
        if self.mode == 'offline':
            return None
        v = self.read('/proc/sys/' + key.replace('.', '/'))
        return v.strip() if v is not None else None

    def sysctl_configured(self):
        """Values set by sysctl.d files, in the order systemd-sysctl applies them."""
        def load():
            files = {}
            for d in ('/usr/lib/sysctl.d', '/lib/sysctl.d', '/run/sysctl.d', '/etc/sysctl.d'):
                for f in self.listdir(d):
                    if f.endswith('.conf'):
                        files[f] = d + '/' + f  # later dirs override same file name
            ordered = [files[k] for k in sorted(files)]
            ordered.append('/etc/sysctl.conf')
            values = {}
            for path in ordered:
                for line in (self.read(path) or '').splitlines():
                    line = line.strip()
                    if not line or line[0] in '#;' or '=' not in line:
                        continue
                    k, v = line.split('=', 1)
                    k = k.strip().lstrip('-').replace('/', '.')
                    values[k] = (v.strip(), path)
            return values
        return self.cached('sysctl_configured', load)

    # -- systemd -----------------------------------------------------------
    def unit(self, name):
        """{'exists', 'enabled', 'active'} for a unit. enabled is the UnitFileState."""
        if self.mode == 'demo':
            u = self._state.get('units', {}).get(name)
            if u is None:
                return {'exists': False, 'enabled': 'not-found', 'active': 'inactive'}
            return {'exists': True, 'enabled': u.get('enabled', 'disabled'), 'active': u.get('active', 'inactive')}
        if self.mode == 'offline':
            return self._unit_offline(name)
        units = self.cached('units', self._load_units)
        if name not in units:
            rc, out, _ = self.run(['systemctl', 'show', name, '-p', 'Id,LoadState,ActiveState,UnitFileState'])
            units[name] = _parse_show(out).get(name) or {'exists': False, 'enabled': 'not-found', 'active': 'inactive'}
        return units[name]

    def _load_units(self):
        units = {}
        rc, out, _ = self.run(['systemctl', 'list-unit-files', '--no-legend', '--no-pager', '--type=service,socket,target'])
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 2:
                units[parts[0]] = {'exists': True, 'enabled': parts[1], 'active': 'inactive'}
        rc, out, _ = self.run(['systemctl', 'list-units', '--all', '--no-legend', '--no-pager', '--plain',
                               '--type=service,socket,target'])
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 4:
                u = units.setdefault(parts[0], {'exists': parts[1] != 'not-found', 'enabled': 'static', 'active': 'inactive'})
                u['active'] = parts[2]
        return units

    def _unit_offline(self, name):
        masked = self.readlink('/etc/systemd/system/' + name) == '/dev/null'
        found = any(self.exists(d + '/' + name) for d in ('/etc/systemd/system', '/lib/systemd/system', '/usr/lib/systemd/system'))
        if masked:
            return {'exists': True, 'enabled': 'masked', 'active': 'unknown'}
        if not found:
            return {'exists': False, 'enabled': 'not-found', 'active': 'unknown'}
        wants = self.glob('/etc/systemd/system/*.wants/' + name)
        return {'exists': True, 'enabled': 'enabled' if wants else 'disabled', 'active': 'unknown'}

    def default_target(self):
        if self.mode == 'demo':
            return self._state.get('default_target', 'graphical.target')
        link = self.readlink('/etc/systemd/system/default.target')
        if link:
            return os.path.basename(link)
        if self.mode == 'live':
            rc, out, _ = self.run(['systemctl', 'get-default'])
            if rc == 0:
                return out.strip()
        return 'graphical.target'

    # -- processes and sockets -------------------------------------------------
    def processes(self):
        if self.mode == 'demo':
            return self._state.get('processes', [])
        if self.mode == 'offline':
            return []
        return self.cached('processes', _live_processes)

    def sockets(self):
        """Listening TCP sockets and bound UDP sockets, with their process."""
        if self.mode == 'demo':
            return self._state.get('sockets', [])
        if self.mode == 'offline':
            return []
        return self.cached('sockets', lambda: _live_sockets(self.processes()))

    def clients(self, ports):
        """Remote addresses with an established TCP connection to one of these local ports."""
        ports = {int(p) for p in ports}
        if self.mode == 'demo':
            return sorted({c['remote'] for c in self._state.get('connections', []) if c['port'] in ports})
        if self.mode == 'offline':
            return []
        out = set()
        for proto in ('tcp', 'tcp6'):
            for line in (self.read('/proc/net/' + proto) or '').splitlines()[1:]:
                f = line.split()
                if len(f) < 4 or f[3] != '01':
                    continue
                lport = int(f[1].split(':')[1], 16)
                if lport in ports:
                    out.add(_hex_ip(f[2].split(':')[0]))
        return sorted(out)

    def interfaces(self):
        """{name: [ipv4 addresses]} for up interfaces."""
        if self.mode == 'demo':
            return self._state.get('interfaces', {})
        if self.mode == 'offline':
            return {}
        def load():
            out = {}
            rc, text, _ = self.run(['ip', '-o', '-4', 'addr', 'show'])
            for line in text.splitlines():
                m = re.match(r'\d+:\s+(\S+)\s+inet\s+([\d.]+)/', line)
                if m:
                    out.setdefault(m.group(1), []).append(m.group(2))
            for name in self.listdir('/sys/class/net'):
                out.setdefault(name, [])
            return out
        return self.cached('interfaces', load)

    def default_route_iface(self):
        if self.mode == 'demo':
            return self._state.get('default_route')
        for line in (self.read('/proc/net/route') or '').splitlines()[1:]:
            f = line.split()
            if len(f) > 2 and f[1] == '00000000':
                return f[0]
        return None

    # -- packages and users ----------------------------------------------------
    def packages(self):
        """{name: version} of installed dpkg packages."""
        def load():
            pkgs = {}
            text = self.read('/var/lib/dpkg/status') or ''
            for block in text.split('\n\n'):
                name = ver = st = None
                for line in block.splitlines():
                    if line.startswith('Package: '):
                        name = line[9:].strip()
                    elif line.startswith('Version: '):
                        ver = line[9:].strip()
                    elif line.startswith('Status: '):
                        st = line[8:].strip()
                if name and st and st.endswith(' installed'):
                    pkgs[name] = ver or ''
            return pkgs
        return self.cached('packages', load)

    def passwd(self):
        def load():
            users = []
            for line in (self.read('/etc/passwd') or '').splitlines():
                f = line.split(':')
                if len(f) >= 7 and not line.startswith('#'):
                    try:
                        users.append({'name': f[0], 'uid': int(f[2]), 'gid': int(f[3]), 'home': f[5], 'shell': f[6]})
                    except ValueError:
                        pass
            return users
        return self.cached('passwd', load)

    def shadow(self):
        """{user: hash} or None when /etc/shadow can't be read (not root)."""
        def load():
            text = self.read('/etc/shadow')
            if text is None:
                return None
            out = {}
            for line in text.splitlines():
                f = line.split(':')
                if len(f) >= 2:
                    out[f[0]] = f[1]
            return out
        return self.cached('shadow', load)

    def groups(self):
        def load():
            out = {}
            for line in (self.read('/etc/group') or '').splitlines():
                f = line.split(':')
                if len(f) >= 4:
                    out[f[0]] = {'gid': f[2], 'members': [m for m in f[3].split(',') if m]}
            return out
        return self.cached('groups', load)

    def group_members(self, group):
        g = self.groups().get(group)
        if not g:
            return []
        members = set(g['members'])
        for u in self.passwd():
            if str(u['gid']) == g['gid']:
                members.add(u['name'])
        return sorted(members)

    def login_users(self):
        """Human accounts: UID >= 1000 (or root) with a real login shell."""
        out = []
        for u in self.passwd():
            if (u['uid'] >= 1000 and u['uid'] < 60000) or u['uid'] == 0:
                if not u['shell'].endswith(('nologin', 'false', 'sync')):
                    out.append(u)
        return out

    def os_release(self):
        def load():
            d = {}
            for line in (self.read('/etc/os-release') or self.read('/usr/lib/os-release') or '').splitlines():
                if '=' in line:
                    k, v = line.split('=', 1)
                    d[k] = v.strip().strip('"')
            return d
        return self.cached('os_release', load)


DEFAULT_DEMO_COMMANDS = ['systemctl', 'sysctl', 'ufw', 'sshd', 'visudo', 'passwd', 'gpasswd', 'apt-get',
                         'nmcli', 'ip', 'dpkg', 'usermod', 'chage', 'docker', 'auditctl', 'augenrules']


def _parse_show(text):
    out, cur = {}, {}
    for line in text.splitlines() + ['']:
        if not line.strip():
            if cur.get('Id'):
                out[cur['Id']] = {'exists': cur.get('LoadState') not in ('not-found', None),
                                  'enabled': cur.get('UnitFileState') or ('not-found' if cur.get('LoadState') == 'not-found' else 'static'),
                                  'active': cur.get('ActiveState', 'inactive')}
            cur = {}
            continue
        if '=' in line:
            k, v = line.split('=', 1)
            cur[k] = v
    return out


def _live_processes():
    procs = []
    for pid in os.listdir('/proc'):
        if not pid.isdigit():
            continue
        base = '/proc/' + pid
        try:
            with open(base + '/cmdline', 'rb') as f:
                cmd = f.read(8192).replace(b'\0', b' ').decode('utf-8', 'replace').strip()
            with open(base + '/comm') as f:
                comm = f.read().strip()
            uid = os.stat(base).st_uid
            unit = None
            try:
                with open(base + '/cgroup') as f:
                    for line in f:
                        path = line.strip().split(':', 2)[-1]
                        parts = path.split('/')
                        # Only units in system.slice are created by root. A user's own units (user.slice) can have
                        # any name, even "ssh.service", so they are never used to decide what to stop.
                        if len(parts) > 2 and parts[1] == 'system.slice' and parts[2].endswith('.service'):
                            unit = parts[2]
                        elif not unit and any(x.endswith('.scope') for x in parts):
                            unit = next(x for x in reversed(parts) if x.endswith('.scope'))
                        if unit:
                            break
            except OSError:
                pass
            procs.append({'pid': int(pid), 'comm': comm, 'cmdline': cmd, 'uid': uid, 'unit': unit})
        except (OSError, ValueError):
            continue
    return procs


def _hex_ip(h):
    if len(h) == 8:
        b = bytes.fromhex(h)[::-1]
        return '.'.join(str(x) for x in b)
    # IPv6: four little-endian 32-bit words
    words = [bytes.fromhex(h[i:i + 8])[::-1] for i in range(0, 32, 8)]
    raw = b''.join(words)
    if raw[:12] == b'\0' * 10 + b'\xff\xff':
        return '.'.join(str(x) for x in raw[12:])
    import ipaddress
    return str(ipaddress.IPv6Address(raw))


def _live_sockets(procs):
    inode_pid = {}
    for p in procs:
        fd_dir = '/proc/%d/fd' % p['pid']
        try:
            for fd in os.listdir(fd_dir):
                try:
                    link = os.readlink(fd_dir + '/' + fd)
                except OSError:
                    continue
                if link.startswith('socket:['):
                    inode_pid[link[8:-1]] = p
        except OSError:
            continue
    out = []
    for proto in ('tcp', 'tcp6', 'udp', 'udp6'):
        try:
            with open('/proc/net/' + proto) as f:
                lines = f.read().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            f = line.split()
            if len(f) < 10:
                continue
            ip_hex, port_hex = f[1].split(':')
            st = f[3]
            if proto.startswith('tcp') and st != '0A':  # LISTEN
                continue
            if proto.startswith('udp') and st != '07':  # unconnected
                continue
            p = inode_pid.get(f[9])
            out.append({'proto': proto[:3], 'ip': _hex_ip(ip_hex), 'port': int(port_hex, 16),
                        'pid': p['pid'] if p else None, 'process': p['comm'] if p else None,
                        'cmdline': p['cmdline'] if p else '', 'unit': p['unit'] if p else None})
    return out


class FakeRunner:
    """Simulates the few commands fixes use, against a demo fixture."""

    def __init__(self, host):
        self.h = host
        self.s = host.state()

    def run(self, argv):
        name = os.path.basename(argv[0])
        fn = getattr(self, 'cmd_' + name.replace('-', '_'), None)
        canned = self.s.get('command_output', {}).get(' '.join(argv))
        if canned is not None:
            return canned.get('rc', 0), canned.get('out', ''), canned.get('err', '')
        if fn is None:
            return 0, '', ''
        try:
            r = fn(argv[1:])
        finally:
            self.h.save_state()
            self.h.invalidate()
        return r if r is not None else (0, '', '')

    def _unit(self, name):
        if '.' not in name:
            name += '.service'
        return name, self.s.setdefault('units', {}).get(name)

    def cmd_systemctl(self, a):
        a = [x for x in a if x not in ('--quiet', '-q', '--no-block', '--no-pager')]
        now = '--now' in a
        a = [x for x in a if x != '--now']
        verb, args = a[0], a[1:]
        if verb == 'set-default':
            self.s['default_target'] = args[0]
            return
        if verb == 'daemon-reload':
            return
        for n in args:
            name, u = self._unit(n)
            if u is None:
                return 5, '', 'Unit %s not found.' % name
            if verb == 'enable':
                u['enabled'] = 'enabled'
                if now:
                    u['active'] = 'active'
            elif verb == 'disable':
                u['enabled'] = 'disabled'
                if now:
                    u['active'] = 'inactive'
            elif verb == 'mask':
                u['enabled'] = 'masked'
                if now:
                    u['active'] = 'inactive'
            elif verb == 'unmask':
                u['enabled'] = 'disabled'
            elif verb in ('start', 'restart', 'reload', 'try-reload-or-restart', 'reload-or-restart'):
                if u.get('enabled') == 'masked':
                    return 1, '', 'Unit %s is masked.' % name
                u['active'] = 'active'
            elif verb == 'stop':
                u['active'] = 'inactive'
            elif verb == 'is-active':
                return (0 if u.get('active') == 'active' else 3), u.get('active', 'inactive') + '\n', ''
        self._sync_sockets()

    def _sync_sockets(self):
        """Hide sockets of stopped services, bring back those of started ones."""
        hidden = self.s.setdefault('hidden_sockets', [])
        socks = self.s.setdefault('sockets', [])
        units = self.s.get('units', {})
        keep = []
        for sk in socks:
            u = units.get(sk.get('unit') or '')
            if u is not None and u.get('active') != 'active':
                hidden.append(sk)
            else:
                keep.append(sk)
        back = []
        for sk in hidden:
            u = units.get(sk.get('unit') or '')
            if u is not None and u.get('active') == 'active':
                keep.append(sk)
            else:
                back.append(sk)
        self.s['sockets'] = keep
        self.s['hidden_sockets'] = back

    def cmd_sysctl(self, a):
        for x in a:
            if '=' in x:
                k, v = x.split('=', 1)
                p = '/proc/sys/' + k.strip().replace('.', '/')
                self.h.write(p, v.strip() + '\n')

    def cmd_sshd(self, a):
        return 0, '', ''

    def cmd_visudo(self, a):
        return 0, 'parsed OK\n', ''

    def _edit_shadow(self, user, fn):
        text = self.h.read('/etc/shadow') or ''
        lines = []
        for line in text.splitlines():
            f = line.split(':')
            if f[0] == user:
                f[1] = fn(f[1])
                line = ':'.join(f)
            lines.append(line)
        self.h.write('/etc/shadow', '\n'.join(lines) + '\n')

    def cmd_passwd(self, a):
        if a[0] == '-l':
            self._edit_shadow(a[1], lambda h: h if h.startswith('!') else '!' + h)
        elif a[0] == '-u':
            self._edit_shadow(a[1], lambda h: h[1:] if h.startswith('!') else h)

    def _edit_group(self, group, fn):
        text = self.h.read('/etc/group') or ''
        lines = []
        for line in text.splitlines():
            f = line.split(':')
            if len(f) >= 4 and f[0] == group:
                members = [m for m in f[3].split(',') if m]
                f[3] = ','.join(fn(members))
                line = ':'.join(f)
            lines.append(line)
        self.h.write('/etc/group', '\n'.join(lines) + '\n')

    def cmd_gpasswd(self, a):
        flag, user, group = a[0], a[1], a[2]
        if flag == '-d':
            self._edit_group(group, lambda m: [x for x in m if x != user])
        elif flag == '-a':
            self._edit_group(group, lambda m: m if user in m else m + [user])

    def cmd_ufw(self, a):
        a = [x for x in a if x != '--force']
        conf = self.h.read('/etc/ufw/ufw.conf') or 'ENABLED=no\n'
        if a == ['enable']:
            self.h.write('/etc/ufw/ufw.conf', re.sub(r'ENABLED=\w+', 'ENABLED=yes', conf))
            self.s.setdefault('units', {}).setdefault('ufw.service', {})['active'] = 'active'
        elif a == ['disable']:
            self.h.write('/etc/ufw/ufw.conf', re.sub(r'ENABLED=\w+', 'ENABLED=no', conf))
        elif a[:1] == ['default']:
            policy, direction = a[1], (a[2] if len(a) > 2 else 'incoming')
            key = {'incoming': 'DEFAULT_INPUT_POLICY', 'outgoing': 'DEFAULT_OUTPUT_POLICY'}[direction]
            text = self.h.read('/etc/default/ufw') or ''
            val = {'deny': 'DROP', 'allow': 'ACCEPT', 'reject': 'REJECT'}[policy]
            text = re.sub(r'%s="?\w+"?' % key, '%s="%s"' % (key, val), text)
            self.h.write('/etc/default/ufw', text)
        elif a[:1] in (['allow'], ['limit']):
            text = self.h.read('/etc/ufw/user.rules') or ''
            rule = '### tuple ### %s %s\n' % (a[0], ' '.join(a[1:]))
            if rule not in text:
                text = text.replace('### END RULES ###', rule + '### END RULES ###') if '### END RULES ###' in text else text + rule
            self.h.write('/etc/ufw/user.rules', text)
        elif a[:1] == ['reload']:
            pass
        elif a[:1] == ['status']:
            enabled = 'ENABLED=yes' in conf
            return 0, 'Status: %s\n' % ('active' if enabled else 'inactive'), ''

    def cmd_apt_get(self, a):
        if 'install' in a or 'remove' in a or 'purge' in a:
            remove = 'install' not in a
            pkgs = [x for x in a if not x.startswith('-') and x not in ('install', 'remove', 'purge')]
            text = self.h.read('/var/lib/dpkg/status') or ''
            for p in pkgs:
                if remove:
                    text = re.sub(r'Package: %s\n(?:.+\n)*\n?' % re.escape(p), '', text)
                    self.s.get('units', {}).pop(p + '.service', None)
                elif 'Package: %s\n' % p not in text:
                    text += '\nPackage: %s\nStatus: install ok installed\nVersion: 1.0-demo\n\n' % p
                    svc = DEMO_PACKAGE_UNITS.get(p)
                    if svc:
                        self.s.setdefault('units', {})[svc] = {'enabled': 'enabled', 'active': 'active'}
            self.h.write('/var/lib/dpkg/status', text.strip('\n') + '\n')
        return 0, '', ''

    def cmd_nmcli(self, a):
        if a[:2] == ['radio', 'wifi']:
            self.s['wifi_radio'] = a[2] if len(a) > 2 else self.s.get('wifi_radio', 'on')
            if len(a) == 2:
                return 0, self.s.get('wifi_radio', 'on') + '\n', ''

    def cmd_augenrules(self, a):
        return 0, '', ''


DEMO_PACKAGE_UNITS = {'ufw': 'ufw.service', 'auditd': 'auditd.service',
                      'unattended-upgrades': 'unattended-upgrades.service', 'chrony': 'chrony.service'}


def materialize_fixture(spec_path, dest):
    """Build a demo root from a fixture JSON (with "extends") into dest. Returns state path."""
    spec = load_fixture(spec_path)
    root = os.path.join(dest, 'root')
    os.makedirs(root, exist_ok=True)
    for path, content in spec.get('files', {}).items():
        if content is None:
            continue
        real = os.path.join(root, path.lstrip('/'))
        os.makedirs(os.path.dirname(real), exist_ok=True)
        if isinstance(content, dict):
            if content.get('dir'):
                os.makedirs(real, exist_ok=True)
                os.chmod(real, int(content.get('mode', '755'), 8))
                continue
            if 'symlink' in content:
                os.symlink(content['symlink'], real)
                continue
            data = content.get('text', '')
            mode = int(content.get('mode', '644'), 8)
        else:
            data, mode = content, 0o644
        with open(real, 'w') as f:
            f.write(data)
        os.chmod(real, mode)
    for d in spec.get('dirs', []):
        os.makedirs(os.path.join(root, d.lstrip('/')), exist_ok=True)
    state = spec.get('state', {})
    age = state.get('apt_lists_age_days')
    stamp = os.path.join(root, 'var/lib/apt/periodic/update-success-stamp')
    if age is not None and os.path.exists(stamp):
        import time as _t
        t = _t.time() - age * 86400
        os.utime(stamp, (t, t))
    state['fixture'] = spec.get('name')
    state['title'] = spec.get('title')
    state_path = os.path.join(dest, 'state.json')
    with open(state_path, 'w') as f:
        json.dump(state, f, indent=1, sort_keys=True)
    return root, state_path


def load_fixture(spec_path):
    with open(spec_path) as f:
        spec = json.load(f)
    base = spec.get('extends')
    if base:
        parent = load_fixture(os.path.join(os.path.dirname(spec_path), base + '.json'))
        files = dict(parent.get('files', {}))
        files.update(spec.get('files', {}))
        state = json.loads(json.dumps(parent.get('state', {})))
        for k, v in spec.get('state', {}).items():
            if k == 'units' and isinstance(v, dict):
                state.setdefault('units', {}).update(v)
                state['units'] = {k2: v2 for k2, v2 in state['units'].items() if v2 is not None}
            else:
                state[k] = v
        merged = dict(parent)
        merged.update(spec)
        merged['files'] = files
        merged['state'] = state
        merged['dirs'] = parent.get('dirs', []) + spec.get('dirs', [])
        return merged
    return spec


def user_info(name):
    try:
        return pwd.getpwnam(name)
    except KeyError:
        return None


def group_id(name):
    try:
        return grp.getgrnam(name).gr_gid
    except KeyError:
        return None


def copytree(src, dst):
    shutil.copytree(src, dst, symlinks=True)
