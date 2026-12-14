// The left navigation: a type-ahead search and folding sections.
//
// Search: typing shows matching pages from this person's own menu at once (so it offers only pages they may open),
// then, after a short pause, the data that matches from the same list APIs the pages use: devices (hostname, IP,
// user), people, external IP addresses and who held them before, cloud assets and vulnerabilities. Each API checks
// the permission and scope itself; a source is asked only when its page is in this person's menu. Nothing new is
// served, so search can't show anything its page wouldn't. Keys: "/" or Ctrl+K to search, arrows, Enter, Esc.
//
// Sections fold: the one holding the current page starts open, the rest keep how this person left them.
(() => {
  'use strict';
  const nav = document.getElementById('sidebar');
  const input = document.getElementById('nav-q');
  if (!nav || !input) return;
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const J = { headers: { Accept: 'application/json' } };

  // ── folding sections ────────────────────────────────────────────────────────
  const KEY = 'ctem-nav-folded';
  let folded = {};
  try { folded = JSON.parse(localStorage.getItem(KEY) || '{}') || {}; } catch (e) { folded = {}; }
  nav.querySelectorAll('.sidebar__section').forEach((sec, i) => {
    const label = sec.querySelector(':scope > .sidebar__label');
    if (!label || sec.id === 'nav-favs') return;
    const name = label.textContent.trim();
    const id = `nav-sec-${i}`;
    const body = document.createElement('div');
    body.className = 'sidebar__links';
    body.id = id;
    [...sec.children].filter(c => c !== label).forEach(c => body.appendChild(c));
    sec.appendChild(body);
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'sidebar__label sidebar__fold';
    btn.setAttribute('aria-controls', id);
    if (label.title) btn.title = label.title;
    btn.innerHTML = `<span>${esc(name)}</span><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg>`;
    label.replaceWith(btn);
    const hasActive = !!body.querySelector('.sidebar__link.active');
    const set = open => { btn.setAttribute('aria-expanded', String(open)); body.hidden = !open; };
    set(hasActive || !folded[name]);
    btn.addEventListener('click', () => {
      const open = btn.getAttribute('aria-expanded') !== 'true';
      set(open);
      if (open) delete folded[name]; else folded[name] = 1;
      try { localStorage.setItem(KEY, JSON.stringify(folded)); } catch (e) { /* private mode */ }
    });
  });

  // ── what can be searched ────────────────────────────────────────────────────
  const ALIAS = { '/attack-surface': 'external ip addresses eas attack surface', '/threat': 'alerts threats cyber',
    '/users': 'discovered users people directory accounts', '/hunt': 'threat hunt search', '/vulns': 'vulnerabilities findings cve',
    '/identity': 'identity risk itdr', '/devices': 'devices hosts computers servers', '/admin': 'settings users roles branding' };
  const pages = () => {
    const seen = new Set();
    return [...nav.querySelectorAll('a.sidebar__link[href]')].map(a => {
      const href = a.getAttribute('href');
      const text = [...a.childNodes].filter(n => n.nodeType === 3).map(n => n.textContent).join(' ').replace(/\s+/g, ' ').trim();
      const sec = a.closest('.sidebar__section');
      const area = sec ? (sec.querySelector('.sidebar__fold span, .sidebar__label') || {}).textContent || '' : '';
      return { href, text, area: area.trim(), hay: `${text} ${area} ${ALIAS[href.split('?')[0]] || ''}`.toLowerCase() };
    }).filter(p => p.text && !seen.has(p.href) && seen.add(p.href));
  };
  const has = path => !!nav.querySelector(`a.sidebar__link[href="${path}"]`);
  const isIp = q => /^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(q) || (/^[0-9a-f:]+(\/\d{1,3})?$/i.test(q) && q.includes(':'));
  const when = v => (v ? new Date(v).toLocaleDateString() : '');

  // Each module: its page (asked only when it is in this person's menu), its list API(s), its total, how a row reads
  // and links, and the page that lists every match. "e" is the search, URL-encoded.
  const total = (d, rows) => (typeof d.total === 'number' ? d.total : rows.length);
  const SOURCES = [
    { page: '/devices', name: 'Devices', urls: e => [`/api/v1/devices?q=${e}&limit=3`], rows: d => d.devices, all: e => `/devices?q=${e}`,
      row: d => ({ title: d.hostname, sub: [d.ip, d.os, d.user].filter(Boolean).join(' · '), href: `/devices/${encodeURIComponent(d.id)}` }) },
    { page: '/assets', name: 'Assets', urls: e => [`/api/v1/assets/records?view=all&q=${e}&limit=3`], rows: d => d.records, all: e => `/assets?q=${e}`,
      row: r => ({ title: r.hostname, sub: [r.user && r.user.name, r.status_label].filter(Boolean).join(' · '), href: `/assets?q=${encodeURIComponent(r.hostname || '')}` }) },
    { page: '/users', name: 'Discovered Users', urls: e => [`/api/v1/directory/users?q=${e}&limit=3`], rows: d => d.users, all: e => `/users?q=${e}`,
      row: u => ({ title: u.display_name || u.username, sub: [u.username, u.title].filter(Boolean).join(' · '), href: `/users?person=${encodeURIComponent(u.id)}` }) },
    { page: '/idv', name: 'Identity Verification', textOnly: true,
      urls: e => ['pending', 'approved', 'rejected'].map(t => `/api/v1/idv/requests?tab=${t}&q=${e}&limit=3`), rows: d => d.requests, all: e => `/idv?tab=approved&q=${e}`,
      row: r => ({ title: (r.person && r.person.name) || 'Verification', sub: [plain(r.state), when(r.completed_at || r.created_at)].filter(Boolean).join(' · '),
        href: `/idv?tab=${r.state === 'approved' ? 'approved' : r.state === 'rejected' ? 'rejected' : 'pending'}&q=${encodeURIComponent((r.person && r.person.upn) || '')}` }) },
    { page: '/threat', name: 'Cyber Threats', urls: e => [`/api/v1/threat/alerts?view=all&q=${e}&limit=3`], rows: d => d.alerts, all: e => `/threat?view=all&q=${e}`,
      row: a => ({ title: a.title || a.id, sub: [a.severity, a.hostname, a.detected_at && when(a.detected_at)].filter(Boolean).join(' · '),
        href: `/threat/alert?id=${encodeURIComponent(a.id)}` }) },
    { page: '/attack-surface', name: 'External IP addresses', urls: e => [`/api/v1/attack-surface?q=${e}&limit=3`], rows: d => d.items, all: e => `/attack-surface?q=${e}`,
      row: i => ({ title: i.address || i.hostname, sub: [i.name, i.isp].filter(Boolean).join(' · '), href: `/attack-surface?q=${encodeURIComponent(i.address || i.hostname || '')}` }) },
    { page: '/attack-surface', name: 'IP address history', ipOnly: true, urls: e => [`/api/v1/attack-surface/history?q=${e}&held=past&limit=3`], rows: d => d.items,
      all: e => `/attack-surface?history=1&q=${e}`,
      row: r => ({ title: r.address, sub: `${r.name || r.source} · ${when(r.assigned_from)} to ${when(r.assigned_to)}`, href: `/attack-surface?history=1&q=${encodeURIComponent(r.address)}` }) },
    { page: '/cloud', name: 'Cloud', urls: e => [`/api/v1/cloud?q=${e}&limit=3`], rows: d => d.items, all: e => `/cloud?q=${e}`,
      row: a => ({ title: a.name || a.resource_id, sub: [a.provider, a.account, (a.public_ips || [])[0]].filter(Boolean).join(' · '), href: `/cloud?q=${encodeURIComponent(a.name || a.resource_id || '')}` }) },
    { page: '/software', name: 'Software', textOnly: true, urls: e => [`/api/v1/software?q=${e}&limit=3`], rows: d => d.titles, all: e => `/software?q=${e}`,
      row: t => ({ title: t.title, sub: [t.vendor, t.assets != null && `${Number(t.assets).toLocaleString()} assets`].filter(Boolean).join(' · '), href: `/software?q=${encodeURIComponent(t.title || '')}` }) },
    { page: '/vulns', name: 'Vulnerabilities', textOnly: true, urls: e => [`/api/v1/vulns?q=${e}&limit=3`], rows: d => d.vulns, all: e => `/vulns?q=${e}`,
      row: v => ({ title: v.cve_id || v.title, sub: v.cve_id ? v.title : '', href: `/vulns/${encodeURIComponent(v.id)}` }) },
  ];
  const plain = v => String(v || '').replace(/_/g, ' ');

  // ── the results list ────────────────────────────────────────────────────────
  const box = document.createElement('div');
  box.id = 'nav-results';
  box.className = 'nav-results';
  box.setAttribute('role', 'listbox');
  box.setAttribute('aria-label', 'Search results');
  box.hidden = true;
  document.body.appendChild(box);
  input.setAttribute('aria-controls', 'nav-results');

  let groups = [], active = -1, seq = 0, timer = null, ctrl = null;
  const options = () => [...box.querySelectorAll('[role="option"]')];

  function place() {
    const r = input.getBoundingClientRect();
    const w = Math.min(560, window.innerWidth - 24);
    box.style.top = `${Math.round(r.bottom + 6)}px`;
    box.style.left = `${Math.round(Math.max(12, Math.min(r.left, window.innerWidth - w - 12)))}px`;
    box.style.width = `${w}px`;
    box.style.maxHeight = `${Math.max(200, window.innerHeight - r.bottom - 24)}px`;
  }
  function draw() {
    let n = 0;
    const opt = (href, inner, cls = 'nav-results__item') => `<a class="${cls}" role="option" id="nav-opt-${n++}" href="${esc(href)}" aria-selected="false" tabindex="-1">${inner}</a>`;
    const found = groups.filter(g => g.src && g.count > 0);
    const busy = groups.some(g => g.busy);
    const block = g => `<div class="nav-results__group" role="group" aria-label="${esc(g.name)}">
      <div class="nav-results__head"><span>${esc(g.name)}</span>${g.src ? `<span class="nav-results__count">${esc(g.count.toLocaleString())}</span>` : ''}</div>
      ${g.items.map(it => opt(it.href, `<span class="nav-results__title">${esc(it.title)}</span>${it.sub ? `<span class="nav-results__sub">${esc(it.sub)}</span>` : ''}`)).join('')}
      ${g.src && g.count > g.items.length ? opt(g.allHref, `See all ${esc(g.count.toLocaleString())} in ${esc(g.name)} <span aria-hidden="true">&rarr;</span>`, 'nav-results__item nav-results__all') : ''}
      </div>`;
    const pagesHtml = groups[0] && groups[0].items.length ? block(groups[0]) : '';   // a page first: Enter on "cyber" goes to Cyber Threats
    const strip = found.length ? `<div class="nav-results__mods" role="group" aria-label="Found in">${found.map(g =>
      opt(g.allHref, `<span>${esc(g.name)}</span><b>${esc(g.count.toLocaleString())}</b>`, 'nav-results__mod')).join('')}</div>` : '';
    const html = groups.slice(1).filter(g => g.items.length).map(block).join('');
    const status = busy ? `<div class="nav-results__status"><span class="nav-results__busy" aria-hidden="true"></span>Searching ${esc(groups.filter(g => g.busy).map(g => g.name).join(', '))}</div>` : '';
    box.innerHTML = (pagesHtml + strip + html + status) || '<div class="nav-results__note">Nothing found. Try a page, hostname, IP or MAC address, username, email, UPN, city or CVE.</div>';
    active = Math.min(active, n - 1);
    mark();
    open(true);
  }
  function mark() {
    options().forEach((o, i) => o.setAttribute('aria-selected', String(i === active)));
    const o = options()[active];
    if (o) { input.setAttribute('aria-activedescendant', o.id); o.scrollIntoView({ block: 'nearest' }); } else input.removeAttribute('aria-activedescendant');
  }
  function open(on) {
    box.hidden = !on;
    input.setAttribute('aria-expanded', String(on));
    if (on) place();
  }

  function search() {
    const q = input.value.trim();
    clearTimeout(timer);
    if (ctrl) ctrl.abort();
    if (!q) { open(false); groups = []; return; }
    const words = q.toLowerCase().split(/\s+/);
    const hits = pages().filter(p => words.every(w => p.hay.includes(w)))
      .sort((a, b) => (b.text.toLowerCase().startsWith(words[0]) - a.text.toLowerCase().startsWith(words[0])) || a.text.localeCompare(b.text))
      .slice(0, 6).map(p => ({ title: p.text, sub: p.area ? `Go to · ${p.area}` : 'Go to', href: p.href }));
    const ip = isIp(q);
    const ask = q.length >= 2 ? SOURCES.filter(s => has(s.page) && (!s.ipOnly || ip) && (!s.textOnly || !ip)) : [];
    groups = [{ name: 'Pages', items: hits }, ...ask.map(s => ({ name: s.name, items: [], count: 0, busy: true, src: s }))];
    active = hits.length ? 0 : -1;
    draw();
    if (!ask.length) return;
    const mine = ++seq;
    timer = setTimeout(() => {
      ctrl = new AbortController();
      const e = encodeURIComponent(q);
      const one = u => fetch(u, { ...J, signal: ctrl.signal }).then(r => (r.ok ? r.json() : null)).catch(() => null);
      ask.forEach((s, i) => {
        Promise.all(s.urls(e).map(one)).then(ds => {
          if (mine !== seq) return;
          const g = groups[i + 1];
          let rows = [], count = 0;
          ds.filter(Boolean).forEach(d => { const r = s.rows(d) || []; rows = rows.concat(r); count += total(d, r); });
          g.busy = false;
          g.count = count;
          g.allHref = s.all(e);
          g.items = rows.slice(0, 3).map(s.row).filter(x => x.title);
          if (active < 0 && g.items.length) active = 0;
          draw();
        });
      });
    }, 220);
  }

  input.addEventListener('input', search);
  input.addEventListener('focus', () => { if (input.value.trim()) search(); });
  input.addEventListener('keydown', e => {
    const opts = options();
    if (e.key === 'ArrowDown' && opts.length) { e.preventDefault(); active = (active + 1) % opts.length; mark(); }
    else if (e.key === 'ArrowUp' && opts.length) { e.preventDefault(); active = (active - 1 + opts.length) % opts.length; mark(); }
    else if (e.key === 'Enter') { const o = opts[active] || opts[0]; if (o) { e.preventDefault(); location.href = o.getAttribute('href'); } }
    else if (e.key === 'Escape') { if (!box.hidden) { e.preventDefault(); open(false); } else { input.value = ''; input.blur(); } }
  });
  box.addEventListener('mousedown', e => { if (e.target.closest('[role="option"]')) e.preventDefault(); });   // keep focus until the click lands
  document.addEventListener('click', e => { if (!box.hidden && !box.contains(e.target) && e.target !== input) open(false); });
  window.addEventListener('resize', () => { if (!box.hidden) place(); });
  nav.addEventListener('scroll', () => { if (!box.hidden) place(); }, { passive: true });
  document.addEventListener('keydown', e => {
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName || '') || document.activeElement?.isContentEditable;
    if ((e.key === '/' && !typing) || ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k')) {
      e.preventDefault();
      if (window.innerWidth <= 768 && document.getElementById('sidebar-toggle')?.getAttribute('aria-expanded') === 'false') document.getElementById('sidebar-toggle').click();
      input.focus();
      input.select();
    }
  });
})();
