# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""The local web UI.

Security model (this server can change the system, so it is strict by default):
- On a real machine every API request needs the access token printed in the terminal, in an X-JH-Token header.
  The printed link carries it in the URL fragment (#t=...), which browsers never send to any server; the page
  keeps it in sessionStorage. There is no cookie, so other servers on this host (another port, a Jupyter
  server) never receive it, and other local users or web pages can't act without it.
- Requests whose Host header is not this machine (DNS rebinding) are refused, and so are cross-origin POSTs.
- Strict Content-Security-Policy: no inline scripts, no third-party anything.
- The server exits after 60 idle minutes on a real machine.
"""

import hmac
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import urlparse, parse_qs

from . import __version__
from .engine import Engine, local_addresses
from .ops import OpError
from . import report

WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'web')
IDLE_EXIT = 60 * 60
MAX_BODY = 64 * 1024


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, app):
        self.app = app
        if ':' in addr[0]:
            self.address_family = socket.AF_INET6
        super().__init__(addr, handler)

    def handle_error(self, request, client_address):
        if isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            return  # a browser closing a connection is not an error
        super().handle_error(request, client_address)


class App:
    def __init__(self, host, args):
        self.h = host
        self.engine = Engine(host)
        self.lock = threading.Lock()
        self.token = secrets.token_urlsafe(24)
        self.need_token = host.mode != 'demo' or os.environ.get('JH_REQUIRE_TOKEN') == '1'
        self.port = args.port
        self.last_seen = time.time()
        self.fixture = getattr(args, 'fixture', None)
        self.args = args
        self.allowed_hosts = {'localhost', '127.0.0.1', '[::1]', socket.gethostname().lower(),
                              socket.gethostname().lower() + '.local'}
        for a in local_addresses():
            self.allowed_hosts.add(a)

    def host_ok(self, host_header):
        if not host_header:
            return False
        name = host_header.strip().lower()
        if name.startswith('['):
            name = name.split(']')[0] + ']'
        else:
            name = name.rsplit(':', 1)[0] if name.count(':') == 1 else name
        if name in self.allowed_hosts:
            return True
        try:
            ipaddress.ip_address(name.strip('[]'))
            return True  # a literal IP can't be rebound
        except ValueError:
            return False


class Handler(BaseHTTPRequestHandler):
    server_version = 'jetson_hardening/' + __version__
    protocol_version = 'HTTP/1.1'
    timeout = 30  # slow or idle connections are dropped

    def log_message(self, fmt, *a):
        pass

    @property
    def app(self):
        return self.server.app

    # -- helpers ---------------------------------------------------------------
    def _headers(self, code, ctype, length, extra=None):
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(length))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Cross-Origin-Opener-Policy', 'same-origin')
        self.send_header('Content-Security-Policy',
                         "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                         "connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()

    def send_json(self, obj, code=200):
        data = json.dumps(obj, default=str).encode()
        self._headers(code, 'application/json; charset=utf-8', len(data))
        self.wfile.write(data)

    def send_text(self, text, code=200, ctype='text/plain; charset=utf-8', extra=None):
        data = text.encode() if isinstance(text, str) else text
        self._headers(code, ctype, len(data), extra)
        if self.command != 'HEAD':
            self.wfile.write(data)

    def client_ip(self):
        ip = self.client_address[0]
        if ip.startswith('::ffff:'):
            ip = ip[7:]
        return ip

    def is_loopback(self):
        try:
            return ipaddress.ip_address(self.client_ip()).is_loopback
        except ValueError:
            return False

    def authed(self):
        if not self.app.need_token:
            return True
        given = (self.headers.get('X-JH-Token') or '').encode('utf-8', 'replace')
        ok = hmac.compare_digest(given, self.app.token.encode())
        if ok:
            self.app.last_seen = time.time()
        return ok

    def ui_context(self):
        ctx = {'ui_port': self.app.port}
        if not self.is_loopback():
            ctx['ui_clients'] = [self.client_ip()]
        return ctx

    # -- GET ---------------------------------------------------------------------
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        if not self.app.host_ok(self.headers.get('Host')):
            return self.send_text('Unknown host name. Open this tool by its IP address or localhost.', 403)
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path.startswith('/static/'):
            return self.static(u.path[len('/static/'):])
        if u.path in ('/', '/index.html'):
            return self.index()  # the page holds no secret; every API call needs the token
        if not u.path.startswith('/api/'):
            return self.send_text('Not found', 404)
        if not self.authed():
            time.sleep(0.2)
            return self.send_json({'error': 'Open the link printed in the terminal (it ends in #t=...).'}, 401)
        if u.path == '/api/audit':
            prof = (q.get('profile') or ['recommended'])[0]
            with self.app.lock:
                rep = self.app.engine.audit(profile=prof, ui_context=self.ui_context())
            rep['demo'] = self.demo_info()
            return self.send_json(rep)
        if u.path == '/api/history':
            return self.send_json({'history': self.app.engine.history(), 'now': time.time()})
        if u.path == '/api/safe-plans':
            prof = (q.get('profile') or ['recommended'])[0]
            with self.app.lock:
                plans = [p.preview(self.app.h) for p in self.app.engine.safe_plans(prof)]
            return self.send_json({'plans': plans})
        if u.path == '/api/report':
            fmt = (q.get('format') or ['md'])[0]
            prof = (q.get('profile') or ['recommended'])[0]
            with self.app.lock:
                rep = self.app.engine.audit(profile=prof)
            if fmt == 'json':
                body, ctype, ext = report.as_json(rep), 'application/json', 'json'
            elif fmt == 'sarif':
                body, ctype, ext = report.sarif(rep, prof), 'application/sarif+json', 'sarif'
            else:
                body, ctype, ext = report.markdown(rep, prof), 'text/markdown; charset=utf-8', 'md'
            return self.send_text(body, ctype=ctype, extra={
                'Content-Disposition': 'attachment; filename="jetson-hardening-report.%s"' % ext})
        return self.send_text('Not found', 404)

    def demo_info(self):
        if self.app.h.mode != 'demo':
            return None
        from .cli import fixture_names, FIXTURES
        items = []
        for n in fixture_names():
            try:
                with open(os.path.join(FIXTURES, n + '.json')) as f:
                    spec = json.load(f)
                items.append({'id': n, 'title': spec.get('title', n), 'description': spec.get('description', '')})
            except (OSError, ValueError):
                pass
        return {'fixture': self.app.fixture, 'fixtures': items}

    def static(self, name):
        if not re.match(r'^[a-z0-9_.-]+$', name) or name.startswith('.'):
            return self.send_text('Not found', 404)
        path = os.path.join(WEB, name)
        if not os.path.isfile(path):
            return self.send_text('Not found', 404)
        with open(path, 'rb') as f:
            data = f.read()
        ctype = mimetypes.guess_type(name)[0] or 'application/octet-stream'
        if ctype.startswith('text/') or ctype in ('application/javascript', 'image/svg+xml'):
            ctype += '; charset=utf-8'
        self.send_text(data, ctype=ctype)

    def index(self):
        with open(os.path.join(WEB, 'index.html'), encoding='utf-8') as f:
            html = f.read()
        html = html.replace('{{NEED_TOKEN}}', '1' if self.app.need_token else '0').replace('{{VERSION}}', __version__)
        self.send_text(html, ctype='text/html; charset=utf-8')

    # -- POST ---------------------------------------------------------------------
    def do_POST(self):
        if not self.app.host_ok(self.headers.get('Host')):
            return self.send_json({'error': 'Unknown host name.'}, 403)
        if not self.authed():
            time.sleep(0.2)
            return self.send_json({'error': 'Open the link printed in the terminal (it ends in #t=...).'}, 401)
        origin = self.headers.get('Origin')
        if origin and not self.app.host_ok(urlparse(origin).netloc):
            return self.send_json({'error': 'Cross-origin request refused.'}, 403)
        try:
            n = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            n = -1
        if n < 0 or n > MAX_BODY:
            return self.send_json({'error': 'Request too large.'}, 413)
        try:
            body = json.loads(self.rfile.read(n) or b'{}')
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return self.send_json({'error': 'Bad JSON.'}, 400)
        u = urlparse(self.path)
        eng = self.app.engine
        try:
            if u.path == '/api/plan':
                opts = self._options(body)
                with self.app.lock:
                    p = eng.plan(str(body.get('check', '')), opts)
                return self.send_json({'plan': p.preview(self.app.h)})
            if not self.app.h.can_change:
                return self.send_json({'error': 'Read-only: start the tool with sudo to make changes.'}, 403)
            if u.path == '/api/apply':
                opts = self._options(body)
                with self.app.lock:
                    entry = eng.apply(str(body.get('check', '')), opts, by='ui')
                return self.send_json({'change': entry, 'now': time.time()})
            if u.path == '/api/fix-safe':
                prof = body.get('profile', 'recommended')
                only = set(str(x) for x in (body.get('checks') or []))
                with self.app.lock:
                    done, errors = eng.apply_safe(prof, by='ui', only=only or None)
                return self.send_json({'done': done, 'errors': errors})
            if u.path == '/api/undo':
                with self.app.lock:
                    e = eng.undo(str(body.get('id', '')), force=bool(body.get('force')))
                return self.send_json({'change': e})
            if u.path == '/api/keep':
                with self.app.lock:
                    e = eng.keep(str(body.get('id', '')))
                return self.send_json({'change': e})
            if u.path == '/api/demo/fixture' and self.app.h.mode == 'demo':
                return self._switch_fixture(str(body.get('id', '')))
        except OpError as e:
            return self.send_json({'error': str(e)}, 409)
        except Exception as e:  # never leave the UI without an answer
            return self.send_json({'error': 'Unexpected error: %s' % e}, 500)
        return self.send_json({'error': 'Not found'}, 404)

    def _options(self, body):
        opts = {}
        allow = body.get('allow')
        if isinstance(allow, list):
            opts['allow'] = [str(a) for a in allow][:50]
        opts.update(self.ui_context())
        return opts

    def _switch_fixture(self, name):
        from .cli import demo_host, fixture_names
        if name not in fixture_names():
            return self.send_json({'error': 'Unknown demo machine.'}, 400)
        with self.app.lock:
            self.app.h = demo_host(name)
            self.app.engine = Engine(self.app.h)
            self.app.fixture = name
        return self.send_json({'ok': True})


def serve(h, args):
    app = App(h, args)
    bind = args.host or ('127.0.0.1' if (h.mode == 'demo' or args.local) else '0.0.0.0')
    if args.local:
        bind = '127.0.0.1'
    httpd = None
    for port in range(args.port, args.port + 10):
        try:
            httpd = Server((bind, port), Handler, app)
            app.port = port
            break
        except OSError:
            continue
    if httpd is None:
        sys.exit('Ports %d-%d are busy. Pick another with --port.' % (args.port, args.port + 9))
    q = ('/#t=' + app.token) if app.need_token else '/'
    print('Jetson Hardening %s' % __version__)
    if h.mode == 'demo':
        print('Demo machine: %s (nothing on this computer is read or changed)' % app.fixture)
    print()
    print('  Open:  http://localhost:%d%s' % (app.port, q))
    if bind in ('0.0.0.0', '::'):
        for a in local_addresses():
            print('         http://%s:%d%s' % (a, app.port, q))
    if app.need_token:
        print()
        print('  The link carries an access token (new every time the tool starts). This page can change the')
        print('  system, so keep the link private.')
        if bind not in ('127.0.0.1', '::1'):
            print('  On a network you don\'t trust, use --local and: ssh -L %d:localhost:%d <user>@<this machine>' % (app.port, app.port))
    print('  Ctrl+C to stop.')
    sys.stdout.flush()

    stop = threading.Event()

    def idle_watch():
        while not stop.wait(30):
            if h.mode == 'live' and time.time() - app.last_seen > IDLE_EXIT:
                pending = [e for e in app.engine.journal.load() if e['status'] == 'pending']
                if not pending:
                    print('\nNo activity for 60 minutes: stopping the web UI. Run it again any time.')
                    httpd.shutdown()
                    return
    threading.Thread(target=idle_watch, daemon=True).start()
    try:
        httpd.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        httpd.server_close()
        _cleanup_ui_rules(app)
    return 0


def _cleanup_ui_rules(app):
    """Remove firewall rules that only existed so the browser could keep talking to this UI."""
    h = app.h
    if h.mode != 'live' or not h.which('ufw') or os.geteuid() != 0:
        return
    rc, out, _ = h.run(['ufw', 'status', 'numbered'])
    nums = [int(m.group(1)) for m in re.finditer(r'^\[\s*(\d+)\].*# jetson_hardening UI', out, re.M)]
    for n in sorted(nums, reverse=True):
        h.run(['ufw', '--force', 'delete', str(n)])
