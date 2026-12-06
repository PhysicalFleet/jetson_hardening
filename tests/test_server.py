# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PhysicalFleet
"""The web UI's access rules: token, session cookie, CSRF header, Host header, read-only paths."""

import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from jetson_hardening.cli import FIXTURES  # noqa: E402
from jetson_hardening.host import Host, materialize_fixture  # noqa: E402
from jetson_hardening import server  # noqa: E402


class Args:
    port = 0
    fixture = 'robot-kit'


class TestServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix='jh_srv_')
        root, state = materialize_fixture(os.path.join(FIXTURES, 'robot-kit.json'), cls.tmp)
        h = Host(root, mode='demo', state_path=state)
        cls.app = server.App(h, Args())
        cls.app.need_token = True  # behave like a real machine
        cls.httpd = server.Server(('127.0.0.1', 0), server.Handler, cls.app)
        cls.port = cls.httpd.server_address[1]
        cls.app.port = cls.port
        cls.t = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.t.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        shutil.rmtree(cls.tmp, True)

    def req(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=30)
        h = {'Host': 'localhost:%d' % self.port}
        h.update(headers or {})
        data = json.dumps(body).encode() if body is not None else None
        if data is not None:
            h['Content-Type'] = 'application/json'
        c.request(method, path, body=data, headers=h)
        r = c.getresponse()
        out = r.status, dict(r.getheaders()), r.read()
        c.close()
        return out

    def tok(self, **extra):
        h = {'X-JH-Token': self.app.token}
        h.update(extra)
        return h

    def test_no_token_no_access(self):
        st, _, body = self.req('GET', '/')
        self.assertEqual(st, 200)  # the page itself holds no secret
        self.assertNotIn(self.app.token.encode(), body)
        st, _, _ = self.req('GET', '/api/audit')
        self.assertEqual(st, 401)
        st, _, _ = self.req('POST', '/api/apply', {'check': 'kernel-dmesg'})
        self.assertEqual(st, 401)
        st, _, _ = self.req('GET', '/api/report?format=md')
        self.assertEqual(st, 401)

    def test_wrong_token_and_no_cookie(self):
        st, hd, _ = self.req('GET', '/api/audit', headers={'X-JH-Token': 'nope'})
        self.assertEqual(st, 401)
        st, hd, _ = self.req('GET', '/api/audit', headers={'X-JH-Token': 'n\u00e9pe'.encode('utf-8').decode('latin-1')})
        self.assertEqual(st, 401)
        st, hd, _ = self.req('GET', '/', headers=self.tok())
        self.assertNotIn('Set-Cookie', hd)

    def test_csp(self):
        st, hd, body = self.req('GET', '/')
        self.assertIn("script-src 'self'", hd['Content-Security-Policy'])
        self.assertIn('no-referrer', hd['Referrer-Policy'])

    def test_token_header_works(self):
        st, _, body = self.req('POST', '/api/plan', {'check': 'kernel-dmesg'}, self.tok())
        self.assertEqual(st, 200, body)
        self.assertIn('plan', json.loads(body))

    def test_cross_origin_refused(self):
        st, _, _ = self.req('POST', '/api/plan', {'check': 'kernel-dmesg'}, self.tok(Origin='http://evil.example'))
        self.assertEqual(st, 403)

    def test_dns_rebinding_host_refused(self):
        st, _, _ = self.req('GET', '/api/audit', headers=self.tok(Host='evil.example:%d' % self.port))
        self.assertEqual(st, 403)
        st, _, _ = self.req('GET', '/static/app.js', headers={'Host': 'attacker.test'})
        self.assertEqual(st, 403)

    def test_negative_content_length(self):
        c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=10)
        c.putrequest('POST', '/api/plan', skip_host=True)
        c.putheader('Host', 'localhost')
        c.putheader('X-JH-Token', self.app.token)
        c.putheader('Content-Length', '-5')
        c.endheaders()
        self.assertEqual(c.getresponse().status, 413)

    def test_static_no_traversal(self):
        for p in ('/static/../server.py', '/static/..%2fserver.py', '/static/.hidden', '/static/%2e%2e/x'):
            st, _, _ = self.req('GET', p)
            self.assertEqual(st, 404, p)
        st, hd, _ = self.req('GET', '/static/app.js')
        self.assertEqual(st, 200)

    def test_audit_apply_undo_roundtrip(self):
        hdr = self.tok()
        st, _, body = self.req('GET', '/api/audit', headers=hdr)
        self.assertEqual(st, 200)
        rep = json.loads(body)
        self.assertGreater(len(rep['results']), 50)
        st, _, body = self.req('POST', '/api/apply', {'check': 'kernel-dmesg'}, hdr)
        self.assertEqual(st, 200, body)
        cid = json.loads(body)['change']['id']
        st, _, body = self.req('POST', '/api/undo', {'id': cid}, hdr)
        self.assertEqual(st, 200, body)
        self.assertEqual(json.loads(body)['change']['status'], 'undone')

    def test_unknown_check_and_bad_json(self):
        hdr = self.tok()
        st, _, body = self.req('POST', '/api/apply', {'check': '../../etc/passwd'}, hdr)
        self.assertEqual(st, 409)
        c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=10)
        c.request('POST', '/api/apply', body=b'{not json', headers=dict(hdr, Host='localhost'))
        self.assertEqual(c.getresponse().status, 400)


if __name__ == '__main__':
    unittest.main()
