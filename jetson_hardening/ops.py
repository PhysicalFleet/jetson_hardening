# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""Reversible changes.

Every fix is a list of small operations. Each operation records exactly what
was there before it ran, so it can be undone later, and undo refuses to
overwrite anything that changed since (unless forced). Originals are kept in
``/var/lib/jetson_hardening/backups/<change id>/``.
"""

import base64
import contextlib
import difflib
import hashlib
import json
import os
import re
import time

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

STATE_DIR = '/var/lib/jetson_hardening'
BLOCK_BEGIN = '# >>> jetson_hardening: %s'
BLOCK_END = '# <<< jetson_hardening: %s'
BLOCK_NOTE = '# Added by jetson_hardening. Undo with: sudo python3 run.py undo %s'


class OpError(Exception):
    pass


def sha(data):
    if data is None:
        return None
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


def diff(path, old, new):
    old_l = (old or '').splitlines(keepends=True)
    new_l = (new or '').splitlines(keepends=True)
    return ''.join(difflib.unified_diff(old_l, new_l, 'a' + path if old is not None else '/dev/null',
                                        'b' + path if new is not None else '/dev/null', n=2))


def missing_dirs(h, path):
    """Parent directories of path that don't exist yet, outermost first."""
    out = []
    d = os.path.dirname(path)
    while d and d != '/' and not h.exists(d):
        out.insert(0, d)
        d = os.path.dirname(d)
    return out


def remove_dirs(h, dirs):
    for d in reversed(dirs or []):
        try:
            os.rmdir(h.path(d))
        except OSError:
            pass


# -- operations ---------------------------------------------------------------

class Op:
    type = 'op'

    def preview(self, h):
        raise NotImplementedError

    def apply(self, h, change):
        """Do it and return a JSON-able record for undo."""
        raise NotImplementedError

    @staticmethod
    def undo_conflict(h, rec):
        """A string describing why undo would overwrite something, or None."""
        return None

    @staticmethod
    def undo(h, rec, force=False):
        raise NotImplementedError


class WriteFile(Op):
    """Replace a file's content (or create it). new=None deletes the file."""
    type = 'write'

    def __init__(self, path, new, mode=None, base=False):
        # base: the content this change was computed from (None = file absent). If the file differs when the
        # change is applied, it is refused instead of overwriting someone else's edit.
        self.path, self.new, self.mode, self.base = path, new, mode, base

    def preview(self, h):
        return {'kind': 'file', 'path': self.path, 'diff': diff(self.path, h.read(self.path), self.new)}

    def apply(self, h, change):
        old = h.read_bytes(self.path)
        if self.base is not False and sha(old) != sha(self.base):
            raise OpError('%s changed after the preview. Nothing was changed; please review the fix again.' % self.path)
        st = h.lstat(self.path)
        rec = {'type': self.type, 'path': self.path, 'existed': old is not None,
               'old_sha': sha(old), 'new_sha': sha(self.new),
               'mode': (st.st_mode & 0o7777) if st else None,
               'uid': st.st_uid if st else None, 'gid': st.st_gid if st else None}
        if old is not None:
            rec['backup'] = change.save_backup(h, self.path, old)
        rec['made_dirs'] = missing_dirs(h, self.path)
        if self.new is None:
            h.remove(self.path)
        else:
            h.write(self.path, self.new, mode=self.mode)
        return rec

    @staticmethod
    def undo_conflict(h, rec):
        cur = h.read_bytes(rec['path'])
        if sha(cur) not in (rec['new_sha'], rec['old_sha']):
            return '%s was changed after this fix' % rec['path']
        return None

    @staticmethod
    def undo(h, rec, force=False):
        if rec['existed']:
            data = base64.b64decode(Change.load_backup(h, rec['backup']))
            h.write(rec['path'], data, mode=rec['mode'], uid=rec['uid'], gid=rec['gid'])
        else:
            h.remove(rec['path'])
            remove_dirs(h, rec.get('made_dirs'))


class Block(Op):
    """Add a marked block to a config file (top or bottom). Undo removes only that block."""
    type = 'block'

    def __init__(self, path, marker, text, position='bottom', mode=0o644):
        self.path, self.marker, self.text, self.position, self.mode = path, marker, text, position, mode

    def render(self, change_id='<id>'):
        body = self.text if self.text.endswith('\n') else self.text + '\n'
        return '%s\n%s\n%s%s\n' % (BLOCK_BEGIN % self.marker, BLOCK_NOTE % change_id, body, BLOCK_END % self.marker)

    def new_content(self, old, change_id='<id>'):
        base = remove_block(old or '', self.marker)
        block = self.render(change_id)
        if self.position == 'top':
            return block + base
        if base and not base.endswith('\n'):
            base += '\n'
        return base + block

    def preview(self, h):
        old = h.read(self.path)
        return {'kind': 'file', 'path': self.path, 'diff': diff(self.path, old, self.new_content(old))}

    def apply(self, h, change):
        old = h.read(self.path)
        st = h.lstat(self.path)
        new = self.new_content(old, change.id)
        prev_block = extract_block(old or '', self.marker)
        made = missing_dirs(h, self.path)
        h.write(self.path, new, mode=(st.st_mode & 0o7777) if st else self.mode)
        return {'type': self.type, 'path': self.path, 'marker': self.marker, 'existed': old is not None, 'made_dirs': made,
                'prev_block': prev_block, 'position': self.position, 'block_sha': sha(extract_block(new, self.marker))}

    @staticmethod
    def undo_conflict(h, rec):
        cur = h.read(rec['path'])
        if cur is None:
            return None
        blk = extract_block(cur, rec['marker'])
        if blk is not None and sha(blk) != rec['block_sha']:
            return 'the jetson_hardening block in %s was edited after this fix' % rec['path']
        return None

    @staticmethod
    def undo(h, rec, force=False):
        cur = h.read(rec['path'])
        if cur is None:
            return
        new = remove_block(cur, rec['marker'])
        if rec.get('prev_block'):
            new = (rec['prev_block'] + new) if rec.get('position') == 'top' else (new + rec['prev_block'])
        if not rec['existed'] and not new.strip():
            h.remove(rec['path'])
            remove_dirs(h, rec.get('made_dirs'))
        else:
            h.write(rec['path'], new)


def _block_re(marker):
    return re.compile(r'^%s\n.*?^%s\n?' % (re.escape(BLOCK_BEGIN % marker), re.escape(BLOCK_END % marker)),
                      re.M | re.S)


def remove_block(text, marker):
    return _block_re(marker).sub('', text)


def extract_block(text, marker):
    m = _block_re(marker).search(text)
    return m.group(0) if m else None


class Chmod(Op):
    """Remove permission bits (never adds any, never sets setuid/setgid), race-free (see Host.chmod)."""
    type = 'chmod'

    def __init__(self, path, mask, owner=None):
        # mask: the bits that may stay. The new mode is old & mask, so this can only ever remove bits.
        self.path, self.mode, self.owner = path, mask, owner

    def preview(self, h):
        st = h.lstat(self.path)
        old = oct(st.st_mode & 0o7777)[2:] if st else '?'
        return {'kind': 'command', 'argv': ['chmod', oct(self.mode)[2:], self.path],
                'note': 'mode %s -> %s' % (old, oct(self.mode)[2:])}

    def apply(self, h, change):
        st = h.lstat(self.path)
        if st is None:
            raise OpError('%s is missing' % self.path)
        old = st.st_mode & 0o7777
        new = old & self.mode  # only ever removes bits
        ident = h.chmod(self.path, new, expect_uid=self.owner)
        return {'type': self.type, 'path': self.path, 'old': old, 'new': new, 'ident': list(ident)}

    @staticmethod
    def undo_conflict(h, rec):
        st = h.lstat(rec['path'])
        if st is None:
            return '%s no longer exists' % rec['path']
        if st.st_mode & 0o7777 not in (rec['new'], rec['old']):
            return 'the mode of %s was changed after this fix' % rec['path']
        return None

    @staticmethod
    def undo(h, rec, force=False):
        if h.lstat(rec['path']) is not None:
            # Only the very same file gets its old mode back, so a swapped-in file can't inherit it.
            h.chmod(rec['path'], rec['old'], expect_ino=rec.get('ident'))


class Unit(Op):
    """Change a systemd unit: enable/disable/mask (with --now) or start/stop."""
    type = 'unit'

    def __init__(self, name, action):
        assert action in ('enable', 'disable', 'mask', 'start', 'stop')
        self.name, self.action = name, action

    def argv(self):
        if self.action in ('start', 'stop'):
            return ['systemctl', self.action, self.name]
        return ['systemctl', self.action, '--now', self.name]

    def preview(self, h):
        u = h.unit(self.name)
        return {'kind': 'command', 'argv': self.argv(),
                'note': 'now %s / %s' % (u['enabled'], u['active'])}

    def prepare(self, h):
        """Remember the state before any operation of this fix runs (stopping one unit can stop another)."""
        self._before = dict(h.unit(self.name))

    def apply(self, h, change):
        u = getattr(self, '_before', None) or h.unit(self.name)
        rec = {'type': self.type, 'name': self.name, 'action': self.action,
               'old_enabled': u['enabled'], 'old_active': u['active']}
        if self.action == 'enable' and u['enabled'] == 'masked':
            _run(h, ['systemctl', 'unmask', self.name])
        try:
            _run(h, self.argv())
        except OpError:
            # Put it back right here: this operation never makes it into the records the rollback walks.
            try:
                Unit.undo(h, rec, force=True)
            except Exception:
                pass
            if h.live:
                h.run(['systemctl', 'reset-failed', self.name])
            raise
        return rec

    @staticmethod
    def undo(h, rec, force=False):
        name, en, act = rec['name'], rec['old_enabled'], rec['old_active']
        cur = h.unit(name)
        if cur['enabled'] == 'masked' and en != 'masked':
            _run(h, ['systemctl', 'unmask', name])
        if en == 'enabled' and rec['action'] in ('disable', 'mask'):
            _run(h, ['systemctl', 'enable', name])
        elif en in ('disabled', 'not-found') and rec['action'] == 'enable':
            _run(h, ['systemctl', 'disable', name], ok_fail=True)
        elif en == 'masked' and rec['action'] != 'mask':
            _run(h, ['systemctl', 'mask', name])
        h.invalidate()
        now = h.unit(name)['active']
        if act == 'active' and now != 'active':
            _run(h, ['systemctl', 'start', name])
        elif act != 'active' and (now != 'inactive' or h.live):
            # Stop it even if it doesn't look active yet: a service can still be starting ("activating") and
            # come up a moment later. Stopping a stopped service is harmless.
            _run(h, ['systemctl', 'stop', name], ok_fail=not h.unit(name)['exists'])
        if h.live and act != 'failed':
            h.run(['systemctl', 'reset-failed', name])  # don't leave a "failed" mark from a fix that was undone
            h.invalidate()


class DefaultTarget(Op):
    type = 'default_target'

    def __init__(self, target):
        self.target = target

    def preview(self, h):
        return {'kind': 'command', 'argv': ['systemctl', 'set-default', self.target],
                'note': 'now %s; takes effect at the next boot' % h.default_target()}

    def apply(self, h, change):
        old = h.default_target()
        _run(h, ['systemctl', 'set-default', self.target])
        return {'type': self.type, 'old': old, 'new': self.target}

    @staticmethod
    def undo(h, rec, force=False):
        _run(h, ['systemctl', 'set-default', rec['old']])


class Sysctl(Op):
    """Set a kernel parameter now (persistence is a Block in /etc/sysctl.d)."""
    type = 'sysctl'

    def __init__(self, key, value):
        self.key, self.value = key, str(value)

    def preview(self, h):
        return {'kind': 'command', 'argv': ['sysctl', '-w', '%s=%s' % (self.key, self.value)],
                'note': 'now %s' % h.sysctl(self.key)}

    def apply(self, h, change):
        old = h.sysctl(self.key)
        if old is None:
            return {'type': self.type, 'key': self.key, 'old': None, 'new': self.value, 'skipped': True}
        _run(h, ['sysctl', '-w', '%s=%s' % (self.key, self.value)])
        return {'type': self.type, 'key': self.key, 'old': old, 'new': self.value}

    @staticmethod
    def undo(h, rec, force=False):
        if rec.get('old') is not None and not rec.get('skipped'):
            _run(h, ['sysctl', '-w', '%s=%s' % (rec['key'], rec['old'])], ok_fail=True)


class Command(Op):
    """A command with an explicit inverse (for example passwd -l / passwd -u)."""
    type = 'command'

    def __init__(self, argv, undo_argv, note=''):
        self.argv, self.undo_argv, self.note = list(argv), list(undo_argv) if undo_argv else None, note

    def preview(self, h):
        return {'kind': 'command', 'argv': self.argv, 'note': self.note,
                'undo': self.undo_argv}

    def apply(self, h, change):
        _run(h, self.argv)
        return {'type': self.type, 'argv': self.argv, 'undo_argv': self.undo_argv}

    @staticmethod
    def undo(h, rec, force=False):
        if rec.get('undo_argv'):
            _run(h, rec['undo_argv'])


class AptInstall(Op):
    """Install packages that are missing. Undo purges exactly what this step installed (the packages and the
    dependencies apt pulled in with them), nothing else."""
    type = 'apt'

    def __init__(self, packages):
        self.packages = list(packages)

    def missing(self, h):
        have = h.packages()
        return [p for p in self.packages if p not in have]

    def preview(self, h):
        miss = self.missing(h)
        return {'kind': 'command', 'argv': ['apt-get', 'install', '-y', '--no-install-recommends', '--no-remove'] + miss,
                'note': 'needs internet access' if miss else 'already installed'}

    def apply(self, h, change):
        miss = self.missing(h)
        added = []
        users_before = {u['name'] for u in h.passwd()}
        groups_before = set(h.groups())
        if miss:
            before = set(h.packages())
            # --no-remove: never let an install remove another package (e.g. chrony for systemd-timesyncd)
            rc, out, err = h.run(['apt-get', 'install', '-y', '--no-install-recommends', '--no-remove'] + miss,
                                 timeout=900)
            h.invalidate()
            added = sorted(set(h.packages()) - before)
            if rc != 0:
                if added:
                    h.run(['apt-get', 'purge', '-y'] + added, timeout=900)
                    h.invalidate()
                raise OpError('apt-get install %s failed: %s' % (' '.join(miss), (err or out).strip()[-500:]))
        # System accounts the packages created (Debian keeps them after a purge; undo removes them).
        new_users = sorted(u['name'] for u in h.passwd() if u['name'] not in users_before and 0 < u['uid'] < 1000)
        new_groups = sorted(g for g, v in h.groups().items() if g not in groups_before and v['gid'].isdigit()
                            and 0 < int(v['gid']) < 1000)
        return {'type': self.type, 'installed': miss, 'added': added, 'users': new_users, 'groups': new_groups}

    @staticmethod
    def undo(h, rec, force=False):
        pk = rec.get('added') or rec.get('installed') or []
        h.invalidate()
        pk = [p for p in pk if p in h.packages()]
        if pk:
            _run(h, ['apt-get', 'purge', '-y'] + pk, timeout=900)
        h.invalidate()
        for u in rec.get('users', []):
            if any(x['name'] == u for x in h.passwd()):
                h.run(['userdel', u])
        h.invalidate()
        for g in rec.get('groups', []):
            if g in h.groups():
                h.run(['groupdel', g])
        h.invalidate()


class SysctlKeep(Op):
    """Remember kernel settings that a following command changes on its own (ufw loads /etc/ufw/sysctl.conf),
    and put them back on undo."""
    type = 'sysctl_keep'

    def __init__(self, keys):
        self.keys = list(keys)

    def preview(self, h):
        return {'kind': 'note', 'text': 'Remember %d kernel network settings that ufw also sets, for undo' % len(self.keys)}

    def prepare(self, h):
        self._before = {k: h.sysctl(k) for k in self.keys}

    def apply(self, h, change):
        vals = getattr(self, '_before', None) or {k: h.sysctl(k) for k in self.keys}
        return {'type': self.type, 'values': {k: v for k, v in vals.items() if v is not None}}

    @staticmethod
    def undo(h, rec, force=False):
        for k, v in rec['values'].items():
            if h.sysctl(k) != v:
                _run(h, ['sysctl', '-w', '%s=%s' % (k, v)], ok_fail=True)


def ufw_sysctl_keys(h):
    keys = []
    for line in (h.read('/etc/ufw/sysctl.conf') or '').splitlines():
        line = line.strip()
        if line and not line.startswith('#') and '=' in line:
            keys.append(line.split('=', 1)[0].strip().replace('/', '.'))
    return keys


class ReplaceLine(Op):
    """Replace one exact line (for example a sudoers or /etc/shadow entry). Undo puts the old line back."""
    type = 'line'

    def __init__(self, path, old, new, hide=False):
        self.path, self.old, self.new, self.hide = path, old, new, hide

    def _swap(self, text, a, b):
        lines = text.split('\n')
        for i, line in enumerate(lines):
            if line == a:
                lines[i] = b
                return '\n'.join(lines)
        return None

    def preview(self, h):
        if self.hide:
            return {'kind': 'note', 'text': 'Edit %s: %s' % (self.path, self.hide)}
        cur = h.read(self.path) or ''
        return {'kind': 'file', 'path': self.path, 'diff': diff(self.path, cur, self._swap(cur, self.old, self.new) or cur)}

    def apply(self, h, change):
        cur = h.read(self.path)
        new = self._swap(cur or '', self.old, self.new)
        if new is None:
            raise OpError('the expected line is no longer in %s' % self.path)
        h.write(self.path, new)
        return {'type': self.type, 'path': self.path, 'old': self.old, 'new': self.new}

    @staticmethod
    def undo_conflict(h, rec):
        cur = (h.read(rec['path']) or '').split('\n')
        if rec['new'] not in cur and rec['old'] not in cur:
            return 'the changed line in %s was edited after this fix' % rec['path']
        return None

    @staticmethod
    def undo(h, rec, force=False):
        cur = h.read(rec['path']) or ''
        lines = cur.split('\n')
        for i, line in enumerate(lines):
            if line == rec['new']:
                lines[i] = rec['old']
                h.write(rec['path'], '\n'.join(lines))
                return


class Snapshot(Op):
    """Keep copies of files that the following commands will change; undo puts them back."""
    type = 'snapshot'

    def __init__(self, paths):
        self.paths = list(paths)

    def preview(self, h):
        return {'kind': 'note', 'text': 'Back up ' + ', '.join(self.paths)}

    def apply(self, h, change):
        files = []
        for p in self.paths:
            data = h.read_bytes(p)
            st = h.lstat(p)
            files.append({'path': p, 'existed': data is not None,
                          'backup': change.save_backup(h, p, data) if data is not None else None,
                          'mode': (st.st_mode & 0o7777) if st else None,
                          'uid': st.st_uid if st else None, 'gid': st.st_gid if st else None})
        return {'type': self.type, 'files': files}

    @staticmethod
    def undo_conflict(h, rec):
        for f in rec['files']:
            if 'after_sha' in f and sha(h.read_bytes(f['path'])) != f['after_sha']:
                return '%s was changed after this fix' % f['path']
        return None

    @staticmethod
    def undo(h, rec, force=False):
        for f in rec['files']:
            if f['existed']:
                data = base64.b64decode(Change.load_backup(h, f['backup']))
                h.write(f['path'], data, mode=f['mode'], uid=f['uid'], gid=f['gid'])
            else:
                h.remove(f['path'])


class UfwState(Op):
    """Remembers whether ufw was on. Placed first, so on undo it runs last: off again, or reload."""
    type = 'ufw_state'

    def preview(self, h):
        return {'kind': 'note', 'text': 'Remember the current firewall state for undo'}

    def apply(self, h, change):
        return {'type': self.type, 'was_enabled': ufw_enabled(h)}

    @staticmethod
    def undo(h, rec, force=False):
        if h.which('ufw') is None:
            return
        if rec['was_enabled']:
            _run(h, ['ufw', 'reload'], ok_fail=True)
        else:
            _run(h, ['ufw', '--force', 'disable'], ok_fail=True)


def ufw_enabled(h):
    if h.live and h.which('ufw'):
        rc, out, _ = h.run(['ufw', 'status'])
        if rc == 0:
            return 'Status: active' in out
    return 'ENABLED=yes' in (h.read('/etc/ufw/ufw.conf') or '')


OPS = {c.type: c for c in (WriteFile, Block, Chmod, Unit, DefaultTarget, Sysctl, Command, AptInstall,
                             ReplaceLine, Snapshot, UfwState, SysctlKeep)}


def _ignore_sighup():
    try:
        import signal
        return signal.signal(signal.SIGHUP, signal.SIG_IGN)  # a dropped SSH session must not stop a change half way
    except (ValueError, AttributeError, OSError):
        return None  # not the main thread (web UI): the server process does not get the terminal's SIGHUP anyway


def _restore_sighup(old):
    if old is not None:
        try:
            import signal
            signal.signal(signal.SIGHUP, old)
        except (ValueError, OSError):
            pass


def _run(h, argv, ok_fail=False, timeout=120):
    rc, out, err = h.run(argv, timeout=timeout)
    h.invalidate()
    if rc != 0 and not ok_fail:
        raise OpError('`%s` failed (%s): %s' % (' '.join(argv), rc, (err or out).strip()[-400:]))
    return out


# -- changes and the journal --------------------------------------------------

class Change:
    def __init__(self, id, check, title):
        self.id, self.check, self.title = id, check, title
        self.records = []
        self.dir = None

    def save_backup(self, h, path, data):
        name = '%d-%s' % (len(self.records), os.path.basename(path) or 'file')
        rel = os.path.join('backups', self.id, name)
        full = h.path(os.path.join(STATE_DIR, rel))
        os.makedirs(os.path.dirname(full), mode=0o700, exist_ok=True)
        with open(full, 'wb') as f:
            f.write(base64.b64encode(data))
        os.chmod(full, 0o600)
        return rel

    @staticmethod
    def load_backup(h, rel):
        with open(h.path(os.path.join(STATE_DIR, rel)), 'rb') as f:
            return f.read()


class Journal:
    """The list of changes made on this machine, stored next to the backups."""

    def __init__(self, h):
        self.h = h
        self.dir = h.path(STATE_DIR)
        self.file = os.path.join(self.dir, 'journal.json')

    @contextlib.contextmanager
    def lock(self):
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        with open(os.path.join(self.dir, 'journal.lock'), 'a') as f:
            if fcntl:
                fcntl.flock(f, fcntl.LOCK_EX)
            try:
                yield
            finally:
                if fcntl:
                    fcntl.flock(f, fcntl.LOCK_UN)

    def load(self):
        try:
            with open(self.file) as f:
                return json.load(f)
        except (OSError, ValueError):
            return []

    def save(self, entries):
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        tmp = self.file + '.tmp'
        with open(tmp, 'w') as f:
            json.dump(entries, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.file)

    def get(self, change_id):
        for e in self.load():
            if e['id'] == change_id:
                return e
        return None

    def update(self, change_id, **fields):
        with self.lock():
            entries = self.load()
            for e in entries:
                if e['id'] == change_id:
                    e.update(fields)
            self.save(entries)

    def new_id(self, check_id):
        base = time.strftime('%Y%m%d-%H%M%S') + '-' + check_id
        existing = {e['id'] for e in self.load()}
        n, cid = 1, base
        while cid in existing:
            n += 1
            cid = '%s-%d' % (base, n)
        return cid

    # -- apply and undo -------------------------------------------------------
    def apply(self, plan, by='cli', confirm_seconds=None, on_start=None):
        """Apply a FixPlan. On any error, everything done so far is undone.

        With confirm_seconds, the change ends up "pending": it is undone after that many seconds unless keep()
        is called. on_start(change_id) runs before the first operation, so a revert guard is already watching
        if this process dies half way.
        """
        h = self.h
        if not h.can_change:
            raise OpError('Changes need root. Run with sudo.')
        with self.lock():
            change = Change(self.new_id(plan.check_id), plan.check_id, plan.title)
            entry = {'id': change.id, 'check': plan.check_id, 'title': plan.title, 'summary': plan.summary,
                     'applied_at': time.time(), 'by': by, 'status': 'applying', 'records': [],
                     'after': plan.after, 'risk': plan.risk}
            if confirm_seconds:
                entry['confirm_seconds'] = confirm_seconds
            entries = self.load()
            entries.append(entry)
            self.save(entries)
        if on_start:
            on_start(change.id)
        old_hup = _ignore_sighup()
        try:
            h.invalidate()
            for op in plan.ops:
                if hasattr(op, 'prepare'):
                    op.prepare(h)
            for op in plan.ops:
                rec = op.apply(h, change)
                change.records.append(rec)
                h.invalidate()
                self.update(change.id, records=change.records)
            for argv in plan.validate:
                rc, out, err = h.run(argv)
                if rc != 0:
                    raise OpError('Check `%s` failed after the change, so it was rolled back: %s'
                                  % (' '.join(argv), (err or out).strip()[-400:]))
            for argv in plan.after:
                _run(h, argv, ok_fail=argv[:2] == ['systemctl', 'try-reload-or-restart'])
            for rec in change.records:
                if rec['type'] == 'snapshot':
                    for f in rec['files']:
                        f['after_sha'] = sha(h.read_bytes(f['path']))
        except Exception as e:
            self._rollback(change.records, plan.after)
            if h.live:  # package removal during the rollback can mark a unit failed again: clear it last
                for op in plan.ops:
                    if isinstance(op, Unit):
                        h.run(['systemctl', 'reset-failed', op.name])
            self.update(change.id, status='failed', error=str(e), records=change.records)
            h.invalidate()
            raise OpError(str(e))
        finally:
            _restore_sighup(old_hup)
        status = 'pending' if confirm_seconds else 'applied'
        fields = {'status': status, 'records': change.records}
        if confirm_seconds:
            fields['confirm_deadline'] = time.time() + confirm_seconds
        self.update(change.id, **fields)
        h.invalidate()
        return self.get(change.id)

    def _rollback(self, records, after):
        for rec in reversed(records):
            try:
                OPS[rec['type']].undo(self.h, rec, force=True)
            except Exception:
                pass
        for argv in after:
            self.h.run(argv)
        self._reset_failed(records)
        self.h.invalidate()

    def _reset_failed(self, records):
        if self.h.live:
            for rec in records:
                if rec.get('type') == 'unit':
                    self.h.run(['systemctl', 'reset-failed', rec['name']])

    def conflicts(self, entry):
        out = []
        for rec in entry.get('records', []):
            c = OPS[rec['type']].undo_conflict(self.h, rec)
            if c:
                out.append(c)
        return out

    def undo(self, change_id, force=False, status='undone'):
        h = self.h
        if not h.can_change:
            raise OpError('Undo needs root. Run with sudo.')
        with self.lock():
            entry = self.get(change_id)
            if entry is None:
                raise OpError('No change with id %s' % change_id)
            if entry['status'] not in ('applied', 'pending', 'kept', 'applying'):
                raise OpError('Change %s is already %s' % (change_id, entry['status']))
            conflicts = self.conflicts(entry)
            if conflicts and not force:
                later = self._later_on_same_files(entry)
                if later:
                    raise OpError('Undo "%s" first: it changed the same file after this one (%s).' % (
                        later[0]['title'], later[0]['id']))
                raise OpError('Not undone, because something changed since: %s. '
                              'Use --force to restore the original anyway.' % '; '.join(conflicts))
            errors = []
            for rec in reversed(entry['records']):
                try:
                    OPS[rec['type']].undo(h, rec, force=force)
                except Exception as e:
                    errors.append(str(e))
                h.invalidate()
            self._reset_failed(entry['records'])
            for argv in entry.get('after', []):
                rc, out, err = h.run(argv)
                if rc == 127:
                    continue  # the program was removed by the undo itself (e.g. augenrules with auditd)
                if rc != 0 and argv[:2] != ['systemctl', 'try-reload-or-restart']:
                    errors.append('`%s`: %s' % (' '.join(argv), (err or out).strip()[-200:]))
            entries = self.load()
            for e in entries:
                if e['id'] == change_id:
                    e['status'] = status
                    e['undone_at'] = time.time()
                    if errors:
                        e['undo_errors'] = errors
            self.save(entries)
        h.invalidate()
        if errors:
            raise OpError('Undone with problems: ' + '; '.join(errors))
        return self.get(change_id)

    def _later_on_same_files(self, entry):
        def paths(e):
            out = set()
            for r in e.get('records', []):
                if 'path' in r:
                    out.add(r['path'])
                for f in r.get('files', []):
                    out.add(f['path'])
            return out
        mine = paths(entry)
        return [e for e in self.load() if e['applied_at'] > entry['applied_at'] and e['id'] != entry['id']
                and e['status'] in ('applied', 'pending', 'kept') and paths(e) & mine]

    def keep(self, change_id):
        """Confirm a pending change. Refused once its deadline passed (the guard is undoing it)."""
        with self.lock():
            entries = self.load()
            for e in entries:
                if e['id'] == change_id and e['status'] == 'pending' and time.time() < e.get('confirm_deadline', 0):
                    e['status'] = 'kept'
                    e['kept_at'] = time.time()
                    self.save(entries)
                    break
        return self.get(change_id)

    def active(self):
        return [e for e in self.load() if e['status'] in ('applied', 'pending', 'kept')]

    def unconfirmed(self):
        return [e for e in self.load() if e['status'] in ('pending', 'applying') and e.get('confirm_seconds')]
