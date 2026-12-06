/* Jetson Hardening web UI. SPDX-License-Identifier: MIT. Copyright (c) 2026 PhysicalFleet.
   Plain JavaScript, no build step, no third-party code. Every piece of text from the server is added with
   textContent (never innerHTML), because it can contain command lines and file contents. */
(function () {
  'use strict';

  // The access token arrives in the link's fragment (#t=...), which is never sent to a server. Keep it for this
  // tab only and remove it from the address bar.
  var NEED_TOKEN = document.querySelector('meta[name="need-token"]').content === '1';
  var TOKEN = '';
  (function () {
    var m = /(?:^#|&)t=([A-Za-z0-9_-]+)/.exec(location.hash || '');
    try {
      if (m) sessionStorage.setItem('jh.token', m[1]);
      TOKEN = sessionStorage.getItem('jh.token') || '';
    } catch (e) { TOKEN = m ? m[1] : ''; }
    if (m && history.replaceState) history.replaceState(null, '', location.pathname + location.search);
  })();
  window.addEventListener('hashchange', function () {
    if (/(?:^#|&)t=[A-Za-z0-9_-]+/.test(location.hash)) location.reload();  // a pasted access link
  });
  var SEV = ['critical', 'high', 'medium', 'low', 'info'];
  var SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
  var RISK_LABEL = { safe: 'Safe fix', caution: 'Check first', access: 'Auto-undo', manual: 'By hand', blocked: 'Blocked' };
  var STATUS_LABEL = { applied: 'Applied', kept: 'Kept', pending: 'Waiting for you', undone: 'Undone',
    reverted: 'Undone automatically', failed: 'Failed', applying: 'Applying' };

  var S = {
    report: null, profile: load('profile') || 'recommended', tab: 'issues', open: {}, q: '',
    busy: {}, pending: null, modal: null, toasts: [], options: {}, error: null
  };

  // -- tiny DOM helper --------------------------------------------------------
  function el(tag, attrs) {
    var n = document.createElement(tag);
    if (attrs) {
      for (var k in attrs) {
        var v = attrs[k];
        if (v === null || v === undefined || v === false) continue;
        if (k === 'class') n.className = v;
        else if (k === 'text') n.textContent = v;
        else if (k.slice(0, 2) === 'on') n.addEventListener(k.slice(2), v);
        else n.setAttribute(k, v === true ? '' : v);
      }
    }
    for (var i = 2; i < arguments.length; i++) add(n, arguments[i]);
    return n;
  }
  function add(n, c) {
    if (c === null || c === undefined || c === false) return;
    if (Array.isArray(c)) { c.forEach(function (x) { add(n, x); }); return; }
    n.appendChild(typeof c === 'string' || typeof c === 'number' ? document.createTextNode(String(c)) : c);
  }
  var ICONS = {
    shield: 'M12 2.5 4 5.6v6.1c0 4.7 3.3 8.9 8 9.8 4.7-.9 8-5.1 8-9.8V5.6L12 2.5Z',
    check: 'M5 12.5l4.2 4.2L19 7',
    chev: 'M6 9l6 6 6-6',
    sun: 'M12 4V2m0 20v-2m8-8h2M2 12h2m13.7-5.7 1.4-1.4M4.9 19.1l1.4-1.4m0-11.4L4.9 4.9m14.2 14.2-1.4-1.4M16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0Z',
    moon: 'M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5Z',
    down: 'M12 4v11m0 0-4.5-4.5M12 15l4.5-4.5M5 20h14',
    undo: 'M9 14 4 9l5-5M4 9h10.5a5.5 5.5 0 0 1 0 11H11',
    warn: 'M12 9v4m0 3.5v.01M10.3 3.9 2.4 18a2 2 0 0 0 1.7 3h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z',
    stop: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18ZM5.6 5.6l12.8 12.8',
    copy: 'M9 9h10v10H9zM5 15V5h10',
    gh: 'M9 19c-4.3 1.4-4.3-2.5-6-3m12 5v-3.5c0-1 .1-1.4-.5-2 2.8-.3 5.5-1.4 5.5-6a4.6 4.6 0 0 0-1.3-3.2 4.2 4.2 0 0 0-.1-3.2s-1.1-.3-3.5 1.3a12.3 12.3 0 0 0-6.2 0C6.5 2.8 5.4 3.1 5.4 3.1a4.2 4.2 0 0 0-.1 3.2A4.6 4.6 0 0 0 4 9.5c0 4.6 2.7 5.7 5.5 6-.6.6-.6 1.2-.5 2V21',
    bolt: 'M13 2 4 14h7l-1 8 9-12h-7l1-8Z',
    info: 'M12 16v-5m0-3v.01M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18Z'
  };
  function icon(name, cls) {
    var ns = 'http://www.w3.org/2000/svg';
    var s = document.createElementNS(ns, 'svg');
    s.setAttribute('viewBox', '0 0 24 24'); s.setAttribute('fill', 'none'); s.setAttribute('stroke', 'currentColor');
    s.setAttribute('stroke-width', '1.9'); s.setAttribute('stroke-linecap', 'round'); s.setAttribute('stroke-linejoin', 'round');
    s.setAttribute('aria-hidden', 'true');
    if (cls) s.setAttribute('class', cls);
    var p = document.createElementNS(ns, 'path'); p.setAttribute('d', ICONS[name]); s.appendChild(p);
    return s;
  }
  function load(k) { try { return localStorage.getItem('jh.' + k); } catch (e) { return null; } }
  function save(k, v) { try { localStorage.setItem('jh.' + k, v); } catch (e) { /* private mode */ } }

  // -- API --------------------------------------------------------------------
  function api(method, path, body) {
    var opt = { method: method, headers: { 'X-JH-Token': TOKEN }, credentials: 'omit' };
    if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
    return fetch(path, opt).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (r.status === 401) { S.locked = true; render(); }
        if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status));
        return j;
      });
    });
  }
  function download(fmt) {
    fetch('/api/report?format=' + fmt + '&profile=' + encodeURIComponent(S.profile), { headers: { 'X-JH-Token': TOKEN }, credentials: 'omit' })
      .then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.blob(); })
      .then(function (b) {
        var a = el('a', { href: URL.createObjectURL(b), download: 'jetson-hardening-report.' + fmt });
        document.body.appendChild(a); a.click(); setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
      }).catch(function (e) { toast(e.message, { err: true }); });
  }
  function refresh(quiet) {
    if (!quiet) S.loading = true;
    return api('GET', '/api/audit?profile=' + encodeURIComponent(S.profile)).then(function (rep) {
      S.report = rep; S.loading = false; S.error = null;
      var p = (rep.history || []).filter(function (h) { return h.status === 'pending'; })[0];
      if (p) startPending(p);
      render();
    }).catch(function (e) { S.loading = false; S.error = e.message; render(); });
  }

  // -- actions ----------------------------------------------------------------
  function toast(text, opts) {
    var t = { id: Math.random(), text: text, err: opts && opts.err, action: opts && opts.action };
    S.toasts.push(t); renderToasts();
    setTimeout(function () { S.toasts = S.toasts.filter(function (x) { return x !== t; }); renderToasts(); }, opts && opts.err ? 9000 : 6000);
  }
  function applyFix(r) {
    S.busy[r.id] = true; render();
    var body = { check: r.id };
    if (r.options) body.allow = selectedOptions(r);
    api('POST', '/api/apply', body).then(function (res) {
      S.busy[r.id] = false;
      var ch = res.change;
      if (ch.status === 'pending') { startPending(ch, res.now); }
      else toast('Fixed: ' + ch.title, { action: { label: 'Undo', fn: function () { undo(ch.id); } } });
      S.open[r.id] = false;
      return refresh(true);
    }).catch(function (e) { S.busy[r.id] = false; toast(e.message, { err: true }); render(); });
  }
  function selectedOptions(r) {
    var sel = S.options[r.id];
    if (!sel) { sel = {}; (r.options || []).forEach(function (o) { sel[o.id] = !!o.default; }); S.options[r.id] = sel; }
    return Object.keys(sel).filter(function (k) { return sel[k]; });
  }
  function undo(id, force) {
    api('POST', '/api/undo', { id: id, force: !!force }).then(function (res) {
      toast('Undone: ' + res.change.title);
      return refresh(true);
    }).catch(function (e) {
      if (/--force/.test(e.message) && !force) {
        if (window.confirm(e.message.replace('Use --force to restore the original anyway.', '') + '\n\nRestore the original anyway?')) undo(id, true);
      } else toast(e.message, { err: true });
    });
  }
  function openSafe() {
    S.modal = { kind: 'safe', loading: true, plans: [], pick: {}, more: {} }; render();
    api('GET', '/api/safe-plans?profile=' + S.profile).then(function (res) {
      S.modal.loading = false; S.modal.plans = res.plans;
      res.plans.forEach(function (p) { S.modal.pick[p.check] = true; });
      render();
    }).catch(function (e) { S.modal = null; toast(e.message, { err: true }); render(); });
  }
  function applySafe() {
    var checks = Object.keys(S.modal.pick).filter(function (k) { return S.modal.pick[k]; });
    S.modal.applying = true; render();
    api('POST', '/api/fix-safe', { profile: S.profile, checks: checks }).then(function (res) {
      S.modal = null;
      toast('Applied ' + res.done.length + ' change' + (res.done.length === 1 ? '' : 's') + '. Each one can be undone in History.');
      res.errors.forEach(function (e) { toast(e.check + ': ' + e.error, { err: true }); });
      return refresh(true);
    }).catch(function (e) { S.modal.applying = false; toast(e.message, { err: true }); render(); });
  }

  // pending (auto-undo) changes
  var pendingTimer = null;
  function startPending(ch, serverNow) {
    var skew = serverNow ? (Date.now() / 1000 - serverNow) : 0;
    var total = serverNow ? ch.confirm_deadline - serverNow : 90;
    S.pending = { id: ch.id, title: ch.title, check: ch.check, deadline: ch.confirm_deadline + skew, total: Math.max(total, 5) };
    if (!pendingTimer) pendingTimer = setInterval(tickPending, 1000);
    render();
  }
  function tickPending() {
    if (!S.pending) { clearInterval(pendingTimer); pendingTimer = null; return; }
    var left = Math.round(S.pending.deadline - Date.now() / 1000);
    if (left <= 0 || (left % 3 === 0)) {
      api('GET', '/api/history').then(function (res) {
        var e = res.history.filter(function (h) { return S.pending && h.id === S.pending.id; })[0];
        if (e && e.status !== 'pending') {
          var was = S.pending; S.pending = null;
          if (e.status === 'reverted') toast('No confirmation, so "' + was.title + '" was undone. Nothing changed.');
          refresh(true);
        }
      }).catch(function () { /* the change may have cut this browser off; the server undoes it on its own */ });
    }
    renderPending();
  }
  function keepPending() {
    var id = S.pending.id;
    api('POST', '/api/keep', { id: id }).then(function () {
      S.pending = null; toast('Kept. You can still undo it from History.'); refresh(true);
    }).catch(function (e) { toast(e.message, { err: true }); });
  }
  function revertPending() {
    var id = S.pending.id;
    S.pending = null;
    api('POST', '/api/undo', { id: id, force: true }).then(function () { toast('Undone.'); refresh(true); })
      .catch(function (e) { toast(e.message, { err: true }); refresh(true); });
  }

  // -- views ------------------------------------------------------------------
  var root = document.getElementById('app');

  function render() {
    var scrollY = window.scrollY;
    root.textContent = '';
    root.appendChild(topBar());
    var main = el('main', { class: 'wrap' });
    if (S.locked || (NEED_TOKEN && !TOKEN)) {
      main.appendChild(el('div', { class: 'card', style: 'max-width:560px;margin:12vh auto 0;padding:28px' },
        el('h1', { style: 'margin:0 0 8px;font-size:22px', text: 'Open the link from the terminal' }),
        el('p', { style: 'color:var(--ink-2);margin:0 0 12px', text: 'This page can change your system, so it needs the access link.' }),
        el('p', { style: 'color:var(--ink-2);margin:0' }, 'When you started ', el('code', { text: 'run.py' }),
          ', it printed an address ending in ', el('code', { text: '#t=…' }), '. Open that one. It changes every time the tool starts.')));
    } else if (S.error && !S.report) {
      main.appendChild(el('div', { class: 'empty', style: 'margin-top:40px' }, el('b', { text: 'Could not load the audit' }), S.error));
    } else if (!S.report) {
      main.appendChild(el('div', { class: 'skeleton' }));
    } else {
      var rep = S.report;
      if (rep.demo) main.appendChild(demoStrip(rep));
      if (!rep.can_change && rep.mode === 'live') main.appendChild(el('div', { class: 'readonly' },
        'Read-only: some checks need root and fixes are off. Start it with ', el('code', { text: 'sudo python3 run.py' }), '.'));
      main.appendChild(hero(rep));
      main.appendChild(tabs(rep));
      if (S.tab === 'issues') main.appendChild(issues(rep));
      else if (S.tab === 'passed') main.appendChild(passed(rep));
      else main.appendChild(history(rep));
      main.appendChild(fleet());
      main.appendChild(el('footer', null,
        el('span', null, 'jetson_hardening ', rep.version, ' · MIT · checked ', rep.results.length, ' things in ', rep.elapsed, ' s'),
        el('span', null, 'Nothing leaves this machine. Every change is backed up in /var/lib/jetson_hardening.')));
    }
    root.appendChild(main);
    if (S.modal && S.modal.kind === 'safe') root.appendChild(safeModal());
    root.appendChild(el('div', { id: 'pending' }));
    root.appendChild(el('div', { class: 'toasts', id: 'toasts' }));
    renderPending(); renderToasts();
    window.scrollTo(0, scrollY);
    animateRing();
  }

  function topBar() {
    var dark = document.documentElement.getAttribute('data-theme') === 'dark' ||
      (!document.documentElement.getAttribute('data-theme') && window.matchMedia('(prefers-color-scheme: dark)').matches);
    return el('header', { class: 'top' }, el('div', { class: 'wrap' },
      el('div', { class: 'brand' },
        el('div', { class: 'mark' }, logo()),
        'Jetson Hardening', el('small', { text: 'by PhysicalFleet' })),
      el('div', { class: 'spacer' }),
      S.report ? el('button', { class: 'iconbtn', title: 'Download a Markdown report', onclick: function () { download('md'); } },
        icon('down'), el('span', { text: 'Report' })) : null,
      el('a', { class: 'iconbtn', href: 'https://github.com/PhysicalFleet/jetson_hardening', target: '_blank', rel: 'noopener noreferrer', title: 'GitHub' },
        icon('gh'), el('span', { text: 'GitHub' })),
      el('button', { class: 'iconbtn', title: 'Light or dark', 'aria-label': 'Toggle light or dark theme', onclick: function () {
        var next = dark ? 'light' : 'dark';
        document.documentElement.setAttribute('data-theme', next); save('theme', next); render();
      } }, icon(dark ? 'sun' : 'moon'))));
  }
  function logo() {
    var ns = 'http://www.w3.org/2000/svg';
    var s = document.createElementNS(ns, 'svg'); s.setAttribute('viewBox', '0 0 24 24'); s.setAttribute('aria-hidden', 'true');
    var p = document.createElementNS(ns, 'path'); p.setAttribute('d', ICONS.shield); p.setAttribute('fill', '#cdf45a'); s.appendChild(p);
    var c = document.createElementNS(ns, 'path'); c.setAttribute('d', 'M8.3 12.2l2.6 2.6 4.9-5.2'); c.setAttribute('fill', 'none');
    c.setAttribute('stroke', '#16140f'); c.setAttribute('stroke-width', '2.2'); c.setAttribute('stroke-linecap', 'round'); c.setAttribute('stroke-linejoin', 'round');
    s.appendChild(c);
    return s;
  }

  function demoStrip(rep) {
    var sel = el('select', { 'aria-label': 'Demo machine', onchange: function (e) {
      api('POST', '/api/demo/fixture', { id: e.target.value }).then(function () { S.open = {}; S.pending = null; refresh(); })
        .catch(function (er) { toast(er.message, { err: true }); });
    } });
    rep.demo.fixtures.forEach(function (f) {
      var o = el('option', { value: f.id, text: f.title }); if (f.id === rep.demo.fixture) o.selected = true; sel.appendChild(o);
    });
    var cur = rep.demo.fixtures.filter(function (f) { return f.id === rep.demo.fixture; })[0];
    return el('div', { class: 'demo' }, el('span', { class: 'pill-demo', text: 'Demo' }),
      el('span', null, 'A made-up Jetson. Fixes and undo really run, on a throwaway copy. Machine: '), sel,
      cur ? el('span', { style: 'flex-basis:100%;color:var(--muted)', text: cur.description }) : null);
  }

  var lastScore = null;
  function hero(rep) {
    var sc = rep.scores[S.profile];
    var color = sc.score >= 80 ? 'var(--good)' : (sc.score >= 50 ? 'var(--med)' : 'var(--crit)');
    var grade = sc.score >= 90 ? ['Hardened', 'grade-high'] : sc.score >= 80 ? ['Good', 'grade-high'] :
      sc.score >= 50 ? ['Needs work', 'grade-mid'] : ['At risk', 'grade-low'];
    var R = 88, C = 2 * Math.PI * R;
    var ns = 'http://www.w3.org/2000/svg';
    var svg = document.createElementNS(ns, 'svg'); svg.setAttribute('viewBox', '0 0 200 200');
    var t = document.createElementNS(ns, 'circle');
    [['cx', 100], ['cy', 100], ['r', R], ['fill', 'none'], ['stroke-width', 14], ['class', 'track']].forEach(function (a) { t.setAttribute(a[0], a[1]); });
    var b = document.createElementNS(ns, 'circle');
    [['cx', 100], ['cy', 100], ['r', R], ['fill', 'none'], ['stroke-width', 14], ['class', 'bar'], ['stroke', color],
      ['stroke-dasharray', C], ['stroke-dashoffset', C * (1 - (lastScore === null ? 0 : lastScore) / 100)]].forEach(function (a) { b.setAttribute(a[0], a[1]); });
    b.setAttribute('data-target', C * (1 - sc.score / 100));
    svg.appendChild(t); svg.appendChild(b);
    var num = el('b', { 'data-score': sc.score, text: lastScore === null ? '0' : String(lastScore) });
    var d = rep.device;
    var facts = [];
    if (d.module && (!d.name || d.name.indexOf(d.module) < 0)) facts.push(el('span', { class: 'fact' }, el('b', { text: d.module })));
    if (d.jetpack) facts.push(el('span', { class: 'fact' }, 'JetPack ', el('b', { text: d.jetpack })));
    if (d.l4t) facts.push(el('span', { class: 'fact' }, 'L4T ', el('b', { text: d.l4t })));
    if (d.ubuntu) facts.push(el('span', { class: 'fact' }, 'Ubuntu ', el('b', { text: d.ubuntu })));
    if (d.kernel) facts.push(el('span', { class: 'fact' }, 'Kernel ', el('b', { text: d.kernel })));
    if (d.hostname) facts.push(el('span', { class: 'fact' }, el('b', { text: d.hostname })));

    var seg = el('div', { class: 'seg', role: 'tablist', 'aria-label': 'Profile' });
    rep.profiles.forEach(function (p) {
      seg.appendChild(el('button', { class: p.id === S.profile ? 'on' : '', role: 'tab', 'aria-selected': p.id === S.profile ? 'true' : 'false',
        onclick: function () { S.profile = p.id; save('profile', p.id); refresh(true); } },
        p.label, el('small', { text: String(rep.scores[p.id].score) })));
    });
    var help = rep.profiles.filter(function (p) { return p.id === S.profile; })[0].help;
    var counts = el('div', { class: 'counts' });
    var issues = visible(rep).filter(function (r) { return r.status === 'fail' && r.severity !== 'info'; });
    SEV.slice(0, 4).forEach(function (s) {
      var n = issues.filter(function (r) { return r.severity === s; }).length;
      if (n) counts.appendChild(el('span', null, el('i', { class: 'dot s-' + s }), n + ' ' + SEV_LABEL[s].toLowerCase()));
    });
    if (!issues.length) counts.appendChild(el('span', null, el('i', { class: 'dot s-pass' }), 'No issues in this profile'));
    var safeN = issues.filter(function (r) { return r.fixable && r.risk === 'safe' && !r.blocked; }).length;
    var can = rep.can_change;
    return el('section', { class: 'hero' },
      el('div', { class: 'ring', role: 'img', 'aria-label': 'Score ' + sc.score + ' out of 100' }, svg,
        el('div', { class: 'num' }, num, el('span', { text: 'out of 100' }), el('em', { class: grade[1], text: grade[0] }))),
      el('div', { class: 'dev' },
        el('h1', { text: d.name || 'This machine' }),
        el('div', { class: 'facts' }, facts),
        seg, el('p', { class: 'phelp', text: help }),
        counts,
        el('div', { class: 'actions' },
          safeN && can ? el('button', { class: 'btn primary', onclick: openSafe }, icon('bolt'),
            'Fix ' + safeN + ' safe issue' + (safeN === 1 ? '' : 's')) : null,
          !safeN && issues.length ? el('span', { class: 'phelp', style: 'margin:0', text: 'The remaining fixes need a look first. Open one below.' }) : null,
          el('button', { class: 'btn', onclick: function () { download('md'); } }, icon('down'), 'Report'))));
  }
  function animateRing() {
    var b = root.querySelector('.ring .bar'), n = root.querySelector('.ring .num b');
    if (!b) return;
    requestAnimationFrame(function () { requestAnimationFrame(function () { b.setAttribute('stroke-dashoffset', b.getAttribute('data-target')); }); });
    var to = +n.getAttribute('data-score'), from = lastScore === null ? 0 : lastScore, t0 = performance.now(), dur = 900;
    lastScore = to;
    if (from === to || S.still) { n.textContent = String(to); b.style.transition = S.still ? 'none' : ''; if (S.still) b.setAttribute('stroke-dashoffset', b.getAttribute('data-target')); return; }
    (function step(now) {
      var k = Math.min(1, (now - t0) / dur); k = 1 - Math.pow(1 - k, 3);
      n.textContent = String(Math.round(from + (to - from) * k));
      if (k < 1) requestAnimationFrame(step);
    })(t0);
  }

  function visible(rep) {
    var order = { essentials: 0, recommended: 1, strict: 2 };
    return rep.results.filter(function (r) { return order[r.profile] <= order[S.profile]; });
  }
  function matches(r) {
    if (!S.q) return true;
    var q = S.q.toLowerCase();
    return (r.title + ' ' + r.ok_title + ' ' + r.id + ' ' + r.summary + ' ' + r.category + ' ' + (r.cis || '')).toLowerCase().indexOf(q) >= 0;
  }

  function tabs(rep) {
    var vis = visible(rep);
    var nIssues = vis.filter(function (r) { return r.status === 'fail' && r.severity !== 'info'; }).length;
    var nPass = vis.filter(function (r) { return r.status === 'pass' || r.status === 'na' || r.status === 'info'; }).length;
    var nHist = (rep.history || []).length;
    function tab(id, label, n) {
      return el('button', { class: S.tab === id ? 'on' : '', onclick: function () { S.tab = id; render(); } }, label, el('small', { text: String(n) }));
    }
    var search = el('input', { class: 'search', type: 'search', placeholder: 'Filter checks', value: S.q, 'aria-label': 'Filter checks',
      oninput: function (e) { S.q = e.target.value; var pos = e.target.selectionStart; render();
        var s = root.querySelector('.search'); s.focus(); s.setSelectionRange(pos, pos); } });
    return el('div', { class: 'tabs' }, tab('issues', 'Issues', nIssues), tab('passed', 'Passed', nPass), tab('history', 'History', nHist),
      el('span', { class: 'grow' }), S.tab !== 'history' ? search : null);
  }

  function issues(rep) {
    var wrap = el('div');
    var rows = visible(rep).filter(function (r) { return (r.status === 'fail' && r.severity !== 'info') || r.status === 'unknown' || r.status === 'error'; }).filter(matches);
    var any = false;
    SEV.slice(0, 4).forEach(function (s) {
      var g = rows.filter(function (r) { return r.status === 'fail' && r.severity === s; });
      if (!g.length) return;
      any = true;
      wrap.appendChild(el('div', { class: 'group' }, el('i', { class: 'dot s-' + s }), SEV_LABEL[s], el('small', { text: '· ' + g.length })));
      wrap.appendChild(el('div', { class: 'list' }, g.map(finding)));
    });
    var unk = rows.filter(function (r) { return r.status === 'unknown' || r.status === 'error'; });
    if (unk.length) {
      wrap.appendChild(el('div', { class: 'group' }, el('i', { class: 'dot s-info' }), 'Not checked', el('small', { text: '· ' + unk.length })));
      wrap.appendChild(el('div', { class: 'list' }, unk.map(finding)));
    }
    if (!any && !unk.length) {
      var e = el('div', { class: 'empty' }, icon('check'), el('b', { text: S.q ? 'No matching issues' : 'Nothing to fix in this profile' }),
        S.q ? 'Try another word.' : (S.profile !== 'strict' ? 'Try the Strict profile for machines in public places.' : 'This Jetson is as hardened as this tool can make it.'));
      wrap.appendChild(e);
    }
    return wrap;
  }

  function riskOf(r) {
    if (r.status !== 'fail') return null;
    if (!r.fixable) return 'manual';
    if (r.blocked) return 'blocked';
    return r.risk;
  }

  function finding(r) {
    var open = !!S.open[r.id];
    var risk = riskOf(r);
    var item = el('div', { class: 'item' + (open ? ' open' : ''), id: 'c-' + r.id });
    item.appendChild(el('button', { class: 'row', 'aria-expanded': open ? 'true' : 'false', onclick: function () { S.open[r.id] = !open; render(); } },
      el('i', { class: 'dot s-' + (r.status === 'fail' ? r.severity : 'info') }),
      el('div', null, el('div', { class: 't', text: r.status === 'fail' ? r.title : r.ok_title }), el('div', { class: 'sub', text: r.summary })),
      risk ? el('span', { class: 'badge b-' + risk, text: RISK_LABEL[risk] }) : el('span'),
      icon('chev', 'chev')));
    if (open) item.appendChild(details(r));
    return item;
  }

  function details(r) {
    var b = el('div', { class: 'body' });
    if (r.details && r.details.length) b.appendChild(el('div', { class: 'sec' }, el('h4', { text: 'What we found' }), el('pre', { class: 'evidence', text: r.details.join('\n') })));
    if (r.why) b.appendChild(el('div', { class: 'sec' }, el('h4', { text: 'Why it matters' }), el('p', { text: r.why })));
    if (r.plan) b.appendChild(planView(r));
    if (r.manual && (!r.plan || r.status === 'fail' && !r.fixable)) {
      b.appendChild(el('div', { class: 'sec' }, el('h4', { text: r.plan ? 'Or by hand' : 'How to fix it' }), manualView(r.manual)));
    }
    var meta = el('div', { class: 'meta' }, el('span', { class: 'tag mono', text: r.id }), el('span', { class: 'tag', text: r.category }),
      el('span', { class: 'tag', text: cap(r.profile) }));
    if (r.cis) meta.appendChild(el('span', { class: 'tag', text: 'CIS ' + r.cis }));
    (r.refs || []).forEach(function (x) { meta.appendChild(el('a', { href: x.url, target: '_blank', rel: 'noopener noreferrer', text: x.label })); });
    b.appendChild(meta);
    return b;
  }
  function sentence(s) { return s ? s.charAt(0).toUpperCase() + s.slice(1) : s; }
  function cap(s) { return s.charAt(0).toUpperCase() + s.slice(1); }

  function planView(r) {
    var p = r.plan;
    var box = el('div', { class: 'plan' });
    var applyBtn = null;
    if (r.status === 'fail' && S.report.can_change) {
      var blocked = p.blockers && p.blockers.length;
      applyBtn = el('button', { class: 'btn ' + (p.risk === 'safe' ? 'lime' : 'primary'), disabled: blocked || S.busy[r.id] || !!S.pending,
        onclick: function () { applyFix(r); } }, S.busy[r.id] ? el('span', { class: 'spin' }) : null,
        p.risk === 'access' ? 'Apply with auto-undo' : 'Apply fix');
    }
    box.appendChild(el('div', { class: 'head' }, el('div', null, el('b', { text: p.title }), el('span', { text: p.summary })), applyBtn));
    var steps = el('div', { class: 'steps' });
    (p.blockers || []).forEach(function (t) { steps.appendChild(el('div', { class: 'callout block' }, icon('stop'), el('span', { text: t }))); });
    (p.warnings || []).forEach(function (t) { steps.appendChild(el('div', { class: 'callout warn' }, icon('warn'), el('span', { text: t }))); });
    steps.appendChild(el('div', { class: 'callout risk' }, icon('info'), el('span', null, el('b', { text: RISK_LABEL[p.risk] + '. ' }), sentence(p.risk_label.replace(/^[^:]+: /, '')) + (p.risk_note ? ' ' + p.risk_note : ''))));
    if (r.options && r.options.length) {
      var opts = el('div', { class: 'opts' }, el('div', { class: 'lbl', style: 'font-size:12.5px;color:var(--muted)', text: 'Keep these open to other machines:' }));
      selectedOptions(r);
      r.options.forEach(function (o) {
        var cb = el('input', { type: 'checkbox', onchange: function (e) {
          S.options[r.id][o.id] = e.target.checked;
          api('POST', '/api/plan', { check: r.id, allow: selectedOptions(r) }).then(function (res) { r.plan = res.plan; render(); });
        } });
        cb.checked = !!S.options[r.id][o.id];
        opts.appendChild(el('label', null, cb, o.label));
      });
      steps.appendChild(opts);
    }
    stepsView(p.steps).forEach(function (s) { steps.appendChild(s); });
    box.appendChild(steps);
    return box;
  }

  function stepsView(list) {
    return list.map(function (s) {
      if (s.kind === 'file') {
        var d = el('div', { class: 'diff' });
        s.diff.split('\n').forEach(function (line) {
          if (!line) return;
          var c = line.charAt(0) === '+' && line.slice(0, 3) !== '+++' ? 'a' : line.charAt(0) === '-' && line.slice(0, 3) !== '---' ? 'd' : (line.slice(0, 2) === '@@' || line.slice(0, 3) === '---' || line.slice(0, 3) === '+++') ? 'h' : '';
          d.appendChild(el('div', { class: c, text: line }));
        });
        return el('div', { class: 'step' }, el('div', { class: 'lbl' }, 'Edit ', el('code', { text: s.path })), d);
      }
      if (s.kind === 'command') {
        return el('div', { class: 'step' }, el('code', { class: 'cmd' }, s.argv.join(' '), s.note ? el('i', { text: '   # ' + s.note }) : null));
      }
      return el('div', { class: 'step' }, el('div', { class: 'lbl', text: s.text }));
    });
  }

  function manualView(text) {
    var lines = text.split('\n');
    var box = el('div', { class: 'steps', style: 'padding:0' });
    var cmds = [];
    lines.forEach(function (l) {
      if (!l.trim()) return;
      if (l.charAt(0) === '#') box.appendChild(el('div', { class: 'lbl', style: 'font-size:13px;color:var(--ink-2)' }, linkify(l.replace(/^#\s?/, ''))));
      else { cmds.push(l); box.appendChild(el('code', { class: 'cmd', text: l })); }
    });
    if (cmds.length) box.appendChild(el('div', { class: 'foot-actions' }, el('button', { class: 'btn small', onclick: function (e) { copy(cmds.join('\n'), e.currentTarget); } }, icon('copy'), 'Copy commands')));
    return box;
  }
  function linkify(t) {
    var out = [], re = /https?:\/\/[^\s)]+/g, last = 0, m;
    while ((m = re.exec(t))) { out.push(t.slice(last, m.index)); out.push(el('a', { href: m[0], target: '_blank', rel: 'noopener noreferrer', text: m[0] })); last = m.index + m[0].length; }
    out.push(t.slice(last));
    return out;
  }
  function copy(text, btn) {
    function done() { var o = btn.lastChild.textContent; btn.lastChild.textContent = 'Copied'; setTimeout(function () { btn.lastChild.textContent = o; }, 1400); }
    if (navigator.clipboard && window.isSecureContext) { navigator.clipboard.writeText(text).then(done); return; }
    var ta = el('textarea', { style: 'position:fixed;opacity:0' }); ta.value = text; document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); done(); } catch (e) { /* ignore */ }
    document.body.removeChild(ta);
  }

  function passed(rep) {
    var rows = visible(rep).filter(function (r) { return r.status === 'pass' || r.status === 'na' || r.status === 'info'; }).filter(matches);
    if (!rows.length) return el('div', { class: 'empty' }, el('b', { text: 'Nothing here yet' }));
    var order = { pass: 0, info: 1, na: 2 };
    rows.sort(function (a, b) { return order[a.status] - order[b.status]; });
    return el('div', { class: 'card', style: 'margin-top:14px' }, rows.map(function (r) {
      var row = el('div', { class: 'passrow' }, r.status === 'pass' ? icon('check') : (r.status === 'info' ? icon('info') : el('span', { class: 'na', text: '–' })),
        el('div', null, el('div', { style: 'font-weight:560', text: r.status === 'info' ? r.title : r.ok_title }),
          el('div', { style: 'color:var(--muted);font-size:12.5px', text: r.summary || '' })),
        el('small', { text: r.status === 'na' ? 'not applicable' : (r.cis ? 'CIS ' + r.cis : r.category) }));
      return row;
    }));
  }

  function ago(t) {
    var s = Math.max(0, Date.now() / 1000 - t);
    if (s < 60) return 'just now';
    if (s < 3600) return Math.floor(s / 60) + ' min ago';
    if (s < 86400) return Math.floor(s / 3600) + ' h ago';
    return new Date(t * 1000).toLocaleString();
  }
  function history(rep) {
    var h = rep.history || [];
    if (!h.length) return el('div', { class: 'empty' }, el('b', { text: 'No changes yet' }),
      'Every change you apply shows up here, with its backup and a one-click undo.');
    return el('div', { class: 'card', style: 'margin-top:14px' }, h.map(function (e) {
      var undoable = ['applied', 'kept', 'pending'].indexOf(e.status) >= 0 && rep.can_change;
      return el('div', { class: 'hist' }, el('span', { class: 'st ' + e.status, text: STATUS_LABEL[e.status] || e.status }),
        el('div', null, el('div', { class: 't', text: e.title }),
          el('div', { class: 'sub' }, ago(e.applied_at), ' · by ', e.by, ' · ', el('span', { class: 'mono', text: e.id }),
            e.error ? el('div', { style: 'color:var(--crit)', text: e.error }) : null)),
        undoable ? el('button', { class: 'btn small', onclick: function () { undo(e.id); } }, icon('undo'), 'Undo') : el('span'));
    }));
  }

  function fleet() {
    return el('section', { class: 'fleet' },
      el('div', null, el('h3', { text: 'Hardening one Jetson? PhysicalFleet keeps a whole fleet safe.' }),
        el('p', { text: 'Watchdogs catch anyone getting into a machine (USB, logins, shells, new ports), vulnerability fixes ship to every robot in one press, and a secure tunnel protects machines on networks you don\'t trust. Free for up to 3 machines.' })),
      el('a', { class: 'btn lime', href: 'https://physicalfleet.io/features/security?utm_source=jetson_hardening&utm_medium=tool', target: '_blank', rel: 'noopener' }, 'See PhysicalFleet Security'));
  }

  function safeModal() {
    var m = S.modal;
    var close = function () { if (!m.applying) { S.modal = null; render(); } };
    var content = el('div', { class: 'content' });
    if (m.loading) content.appendChild(el('div', { class: 'skeleton', style: 'height:160px;margin:0' }));
    m.plans.forEach(function (p) {
      var cb = el('input', { type: 'checkbox', onchange: function (e) { m.pick[p.check] = e.target.checked; render(); } });
      cb.checked = !!m.pick[p.check];
      var box = el('div', { class: 'pick' }, el('label', null, cb, el('div', null, el('b', { text: p.title }), el('span', { text: p.summary })),
        el('button', { class: 'more', onclick: function (e) { e.preventDefault(); m.more[p.check] = !m.more[p.check]; render(); } }, m.more[p.check] ? 'Hide' : 'Show changes')));
      if (m.more[p.check]) box.appendChild(el('div', { class: 'steps' }, stepsView(p.steps)));
      content.appendChild(box);
    });
    var n = Object.keys(m.pick).filter(function (k) { return m.pick[k]; }).length;
    return el('div', { class: 'scrim', onclick: function (e) { if (e.target === e.currentTarget) close(); } },
      el('div', { class: 'modal', role: 'dialog', 'aria-modal': 'true', 'aria-label': 'Fix safe issues' },
        el('header', null, el('h2', { text: 'Fix the safe issues' }),
          el('p', { text: 'These changes do not touch SSH, the firewall or your running apps. Each is backed up and can be undone on its own.' })),
        content,
        el('footer', null, el('span', { class: 'note', text: m.plans.length ? n + ' of ' + m.plans.length + ' selected' : '' }),
          el('button', { class: 'btn', onclick: close }, 'Cancel'),
          el('button', { class: 'btn primary', disabled: !n || m.applying || m.loading, onclick: applySafe },
            m.applying ? el('span', { class: 'spin' }) : icon('bolt'), 'Apply ' + n + ' change' + (n === 1 ? '' : 's')))));
  }

  var pendingNode = null;
  function renderPending() {
    var slot = document.getElementById('pending');
    if (!slot) return;
    var p = S.pending;
    if (!p) { slot.textContent = ''; pendingNode = null; return; }
    var left = Math.max(0, Math.round(p.deadline - Date.now() / 1000));
    var R = 52, C = 2 * Math.PI * R;
    if (pendingNode && pendingNode.id === p.id && slot.contains(pendingNode.root)) {
      pendingNode.num.textContent = String(left);
      pendingNode.bar.setAttribute('stroke-dashoffset', C * (1 - left / p.total));
      pendingNode.secs.textContent = String(left);
      return;
    }
    slot.textContent = '';
    var ns = 'http://www.w3.org/2000/svg';
    var svg = document.createElementNS(ns, 'svg'); svg.setAttribute('viewBox', '0 0 120 120');
    var bar = null;
    ['track', 'bar'].forEach(function (cls) {
      var c = document.createElementNS(ns, 'circle'); c.setAttribute('cx', 60); c.setAttribute('cy', 60); c.setAttribute('r', R);
      c.setAttribute('class', cls);
      if (cls === 'bar') { c.setAttribute('stroke-dasharray', C); c.setAttribute('stroke-dashoffset', C * (1 - left / p.total)); bar = c; }
      svg.appendChild(c);
    });
    var host = location.hostname || 'this-machine';
    var num = el('b', { text: String(left) });
    var secs = el('span', { text: String(left) });
    var rootNode = el('div', { class: 'scrim' + (pendingNode ? ' still' : '') }, el('div', { class: 'modal confirm', role: 'alertdialog', 'aria-modal': 'true', 'aria-label': 'Keep these settings?' },
      el('div', { class: 'content' },
        el('div', { class: 'countdown' }, svg, num),
        el('h2', { text: 'Keep these settings?' }),
        el('p', null, el('b', { text: p.title + '. ' }), 'Open a new terminal and log in again, keeping your current session open:'),
        el('code', { class: 'cmd', text: 'ssh <you>@' + host }),
        el('p', { style: 'color:var(--muted);font-size:13.5px' }, 'If it works, keep it. If you can\'t log in, or do nothing, everything goes back on its own in ', secs, ' s, even if this page loses its connection.')),
      el('footer', null,
        el('button', { class: 'btn', onclick: revertPending }, icon('undo'), 'Undo now'),
        el('button', { class: 'btn lime', onclick: keepPending }, icon('check'), 'It works, keep it'))));
    slot.appendChild(rootNode);
    pendingNode = { id: p.id, root: rootNode, num: num, bar: bar, secs: secs };
  }

  function renderToasts() {
    var slot = document.getElementById('toasts');
    if (!slot) return;
    slot.textContent = '';
    S.toasts.forEach(function (t) {
      slot.appendChild(el('div', { class: 'toast' + (t.err ? ' err' : ''), role: 'status' }, el('span', { text: t.text }),
        t.action ? el('button', { onclick: function () { S.toasts = S.toasts.filter(function (x) { return x !== t; }); renderToasts(); t.action.fn(); } }, t.action.label) : null));
    });
  }

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && S.modal && !S.modal.applying) { S.modal = null; render(); }
  });
  // Deep links: ?open=<check id>&tab=issues|passed|history&profile=<p>&modal=safe&theme=light|dark
  var params = {};
  location.search.slice(1).split('&').forEach(function (kv) {
    var i = kv.indexOf('='); if (i > 0) params[decodeURIComponent(kv.slice(0, i))] = decodeURIComponent(kv.slice(i + 1));
  });
  var theme = /^(light|dark)$/.test(params.theme || '') ? params.theme : load('theme');
  if (theme) document.documentElement.setAttribute('data-theme', theme);
  if (/^(essentials|recommended|strict)$/.test(params.profile || '')) S.profile = params.profile;
  if (/^(issues|passed|history)$/.test(params.tab || '')) S.tab = params.tab;
  if (/^[a-z0-9-]+$/.test(params.open || '')) S.open[params.open] = true;
  if (params.q && params.q.length < 80) S.q = params.q;
  if (params.still === '1') { S.still = true; document.documentElement.classList.add('still'); }
  render();
  (NEED_TOKEN && !TOKEN ? Promise.resolve() : refresh()).then(function () {
    if (params.modal === 'safe' && S.report && S.report.can_change) openSafe();
    if (params.open && !S.still) { var n = document.getElementById('c-' + params.open); if (n) { n.scrollIntoView({ block: 'start' }); window.scrollBy(0, -80); } }
  });
})();
