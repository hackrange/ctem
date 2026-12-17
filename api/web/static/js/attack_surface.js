// Attack Surface: cards that filter, a table of every public address and internet-facing name with who it's
// registered to, and (for admins) adding ranges, removing them and marking shared addresses ours or not ours.
// Everything goes through esc(); changes go to the API, which checks the permission and audits them.
(() => {
  const $ = id => document.getElementById(id);
  const API = '/api/v1/attack-surface';
  const PROVIDER = { aws: 'AWS', azure: 'Azure', oci: 'OCI', gcp: 'GCP' };
  const SOURCE = { cloud: 'Cloud', range: 'Range added', office: 'Office', fortigate: 'FortiGate WAN link', site: 'Web site' };
  const TAG = { CS: "CrowdStrike: 3 or more people's devices there", ZS: "Zscaler: 3 or more people's real ISP address",
    FG: 'A FortiGate reported this address on a WAN link', AWS: 'AWS', AZ: 'Azure', OCI: 'Oracle Cloud', GCP: 'Google Cloud',
    Added: 'Inside a range an admin added', 'Web site': "A web site answers on it (the web scanner's external sites)" };
  const tags = i => (i.tags || []).map(t => `<span class="chip chip--info" title="${esc(TAG[t] || t)}">${esc(t)}</span>`).join(' ');
  const initial = new URLSearchParams(location.search);
  const LINK_CHIP = { Cellular: 'chip--medium', Satellite: 'chip--medium', Wired: 'chip--low' };
  const LINK_TIP = { Cellular: 'A mobile carrier: often a backup link', Satellite: 'A satellite provider such as Starlink',
    Wired: 'A wired ISP (cable, fiber, DSL or a dedicated circuit)' };
  let canManage = false;
  let table = null;

  async function send(url, method, body) {
    const r = await fetch(url, { method, credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: body ? JSON.stringify(body) : undefined });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) {
      const d = data.detail;
      throw new Error(Array.isArray(d) ? d.map(x => x.msg).join('; ') : (d || `Request failed (${r.status})`));
    }
    return data;
  }

  // The manifest ticket (tickets.css): the total torn off, then each source with its share of the total
  function cards(s) {
    const total = Number(s.total || 0);
    const share = v => (total ? Math.min(100, 100 * Number(v || 0) / total) : 0);
    const card = (key, cls, title, value, label, part) => `<div class="summary-card summary-card--${cls} stat-card--link" data-show="${key}" role="button" tabindex="0"
      aria-pressed="false" title="Show these"><p class="summary-card__eyebrow">${esc(title)}</p>`
      + (part ? `<span class="ticket-bar" style="--share:${share(value).toFixed(1)}%" data-pct="${Math.round(share(value))}%" aria-hidden="true"></span>` : '')
      + `<p class="summary-card__value">${Number(value || 0).toLocaleString()}</p><p class="summary-card__label">${esc(label)}</p></div>`;
    $('as-cards').innerHTML = [
      card('', 'info', 'External attack surface', s.total, 'public addresses and names'),
      card('cloud', 'info', 'Cloud', s.cloud, 'From the cloud connectors', true),
      card('fortigate', s.admin_on_wan ? 'high' : 'info', 'FortiGate WAN', s.wan_links,
        s.admin_on_wan ? `${s.admin_on_wan} allow admin access` : (s.fortigates_unanswered ? `${s.fortigates_unanswered} FortiGates didn't answer` : 'Live addresses only'), true),
      card('range', 'info', 'Added ranges', s.ranges, 'Offices, firewalls, data centers', true),
      card('office', 'info', 'Offices', s.offices, '3 or more people in the last 24 hours', true),
      card('open', s.internet_ports ? 'critical' : 'low', 'Open to the internet', s.internet_ports, 'A cloud firewall rule allows anyone'),
      card('site', 'info', 'Web sites', s.sites, 'Addresses the external sites answer on', true),
      card('not_ours', 'info', 'Marked not ours', s.not_ours, 'Hotels, carriers, proxies'),
      s.not_in_nodezero ? card('nodezero', 'high', 'Missing from NodeZero', s.not_in_nodezero, 'Exposed, but NodeZero is not testing it') : '',
    ].join('');
    markCard();
  }
  function markCard() {
    const v = $('as-hist') && $('as-hist').checked ? null : $('as-show').value;
    $('as-cards').querySelectorAll('[data-show]').forEach(c => c.setAttribute('aria-pressed', String(c.dataset.show === v)));
  }

  const what = i => {
    if (i.source === 'cloud') {
      return `<span class="chip chip--info">${esc(PROVIDER[i.provider] || i.provider || 'Cloud')}</span>
        <div class="text-sm text-muted nowrap">${esc(i.account || '')}</div><div class="text-sm text-muted">${esc(i.region || '')}</div>`;
    }
    if (i.source === 'fortigate') {
      return `<span class="chip chip--info">${esc(SOURCE.fortigate)}</span>
        <div class="text-sm text-muted">${esc(i.account ? `ADOM ${i.account}` : '')}</div><div class="text-sm text-muted">${esc(i.region || '')}</div>`
        + (i.seen ? `<div class="text-sm text-muted">reported ${esc(new Date(i.seen).toLocaleString())}</div>` : '');
    }
    if (i.source === 'site') {
      return `<span class="chip chip--info">${esc(SOURCE.site)}</span>`
        + (i.name ? `<div class="text-sm text-muted">${esc(i.name)}</div>` : '') + (i.account ? `<div class="text-sm text-muted">${esc(i.account)}</div>` : '')
        + (i.web_live ? '' : '<div class="text-sm text-muted">not answering the web scanner</div>');
    }
    return `<span class="chip chip--${i.source === 'office' ? 'medium' : 'info'}">${esc(SOURCE[i.source] || i.source)}</span>`;
  };

  const actions = i => {
    if (!canManage) return '';
    if (i.source === 'range') return `<button type="button" class="btn btn--ghost btn--sm" data-remove="${esc(i.ref)}">Remove</button>`;
    if (i.source === 'office') {
      return i.ours ? `<button type="button" class="btn btn--ghost btn--sm" data-ours="${esc(i.ref)}" data-value="false">Not ours</button>`
                    : `<button type="button" class="btn btn--ghost btn--sm" data-ours="${esc(i.ref)}" data-value="undo">Count it again</button>`;
    }
    return '';
  };

  function makeTable() {
    table = DataTable.create({
      mount: $('as-table'),
      endpoint: API,
      exportUrl: `${API}/export`,
      listKey: 'items',
      syncUrl: true,
      emptyText: 'Nothing here yet. Connect AWS, Azure or OCI under Integrations, or add your public ranges above.',
      params: () => ({ q: $('as-search').value.trim(), show: $('as-show').value, tag: $('as-tag').value,
        only: $('as-tag').value && $('as-only').checked ? 'true' : '', link: $('as-link').value }),
      onLoad: data => { if (data.summary) cards(data.summary); },
      columns: [
        { label: 'Address or name', render: i => (i.address ? `<div class="text-mono"><b>${esc(i.address)}</b></div>` : '')
            + ((i.sites || []).length ? (i.sites || []).slice(0, 5).map(h => `<div class="text-sm">${esc(h)}</div>`).join('')
              + (i.sites.length > 5 ? `<div class="text-sm text-muted">and ${esc(String(i.sites.length - 5))} more sites</div>` : '')
              : (i.hostname ? `<div class="text-sm">${esc(i.hostname)}</div>` : ''))
            + (i.cdn ? '<span class="chip chip--info" title="A CDN edge address: other customers\' sites share it, so NodeZero tests these sites by name">Behind a CDN</span>' : '') },
        { label: 'What it is', render: i => `<div>${esc(i.name || '--')}</div>` },
        { label: 'Where', render: what },
        { label: 'Sources', render: tags },
        { label: 'ISP', render: i => (i.isp
            ? `<div${i.asn ? ` title="AS${esc(String(i.asn))}"` : ''}>${esc(i.isp)}</div>` + (i.link ? `<span class="chip ${LINK_CHIP[i.link] || 'chip--info'}" title="${esc(LINK_TIP[i.link] || '')}">${esc(i.link)}</span>` : '')
            : `<span class="text-muted text-sm" title="The block is held independently, or its registry gives no ISP">${i.owner ? 'Not named' : '--'}</span>`) },
        { label: 'Registered to', render: i => (i.owner
            ? (i.owner !== i.isp ? `<div>${esc(i.owner)}</div>` : '') + `<div class="text-sm text-muted">${esc([i.netname, i.country].filter(Boolean).join(' · '))}</div>`
              + (i.block ? `<div class="text-sm text-muted text-mono">${esc(i.block)}</div>` : '')
            : '<span class="text-muted text-sm">Not looked up yet</span>') },
        { label: 'Open to the internet', render: i => (i.admin_access.length
            ? `<span class="chip chip--critical">Admin access</span><div class="text-sm text-mono">${esc(i.admin_access.join(' '))}</div>` : '')
            + (i.internet_ports.length
            ? `<span class="chip chip--critical">Open</span><div class="text-sm text-mono">${esc(i.internet_ports.join(' '))}</div>`
            : '')
            + (i.outside.length
            ? `<span class="chip chip--critical" title="Answered CTEM's outside check ${esc(i.outside_at ? new Date(i.outside_at).toLocaleString() : '')}">Answers from outside</span><div class="text-sm text-mono">${esc(i.outside.join(' '))}</div>` : '')
            + ((i.site_ports || []).length
            ? `<span class="chip chip--high" title="What the web scanner saw open on it">Web scan</span><div class="text-sm text-mono">${esc(i.site_ports.join(' '))}</div>` : '')
            + (i.shodan_ports.length
            ? `<span class="chip chip--high" title="What Shodan has seen ${esc(i.shodan_at ? new Date(i.shodan_at).toLocaleString() : '')}">Shodan</span><div class="text-sm text-mono">${esc(i.shodan_ports.join(' '))}</div>`
              + (i.shodan_vulns.length ? `<div class="text-sm" style="color:var(--severity-critical)">${esc(String(i.shodan_vulns.length))} CVE${i.shodan_vulns.length === 1 ? '' : 's'}: ${esc(i.shodan_vulns.slice(0, 5).join(' '))}${i.shodan_vulns.length > 5 ? ' ...' : ''}</div>` : '') : '')
            + (i.bgp && i.bgp.runs_bgp
            ? (i.bgp.bgp_blocked_here
              ? `<div class="text-sm text-muted" title="A local-in policy denies BGP from anywhere on this interface">BGP: blocked here by local-in</div>`
              : `<span class="chip chip--medium" title="This FortiGate runs BGP and no local-in policy stops it on this interface">BGP not limited</span>`)
              + `<div class="text-sm text-muted">${esc(String(i.bgp.neighbors.length))} neighbor${i.bgp.neighbors.length === 1 ? '' : 's'}${i.bgp.ranges.length ? `, ${esc(String(i.bgp.ranges.length))} dynamic range${i.bgp.ranges.length === 1 ? '' : 's'}` : ''}${i.bgp.neighbors.length ? `: <span class="text-mono">${esc(i.bgp.neighbors.slice(0, 4).join(' '))}${i.bgp.neighbors.length > 4 ? ' ...' : ''}</span>` : ''}</div>` : '')
            + ((i.admin_access.length || i.internet_ports.length || i.outside.length || i.shodan_ports.length || (i.site_ports || []).length) ? '' : '<span class="text-muted text-sm">None known</span>')
            + (i.nodezero === 'missing' ? '<div><span class="chip chip--high" title="Exposed and known to CTEM for over a day, but NodeZero\'s inventory doesn\'t list it, so NodeZero isn\'t testing it">Not in NodeZero</span></div>' : '') },
        { label: 'People', render: i => (i.people ? `${Number(i.people).toLocaleString()}<div class="text-sm text-muted">${i.devices
              ? `<button type="button" class="dt-link" style="background:none;border:0;padding:0;cursor:pointer" data-devices="${esc(i.key)}" title="Show the devices behind this address">${Number(i.devices).toLocaleString()} devices</button>`
              : '0 devices'}</div>`
            + (i.seen ? `<div class="text-sm text-muted">seen ${esc(new Date(i.seen).toLocaleString())}</div>` : '') : '--') },
        { label: '', render: actions },
      ],
    });
  }

  // Show historical: who held each address and when (api/core/surface_history.py), for attribution after it moves on
  let history = null;
  const atParam = () => {
    const v = $('as-at').value;   // local time from the picker, sent as UTC
    return v ? new Date(v).toISOString() : '';
  };
  const holder = r => {
    const d = [r.provider ? (PROVIDER[r.provider] || r.provider) : '', r.account, r.region, r.hostname].filter(Boolean).join(' · ');
    return `<span class="chip chip--${r.source === 'office' ? 'medium' : 'info'}">${esc(SOURCE[r.source] || r.source)}</span>`
      + `<div>${esc(r.name || '--')}</div>` + (d ? `<div class="text-sm text-muted">${esc(d)}</div>` : '');
  };
  const at = v => (v ? esc(new Date(v).toLocaleString()) : '');
  function makeHistory() {
    history = DataTable.create({
      mount: $('as-history'),
      endpoint: `${API}/history`,
      exportUrl: `${API}/history/export`,
      listKey: 'items',
      emptyText: 'No assignment periods match. History starts when this release first runs.',
      params: () => ({ q: $('as-search').value.trim(), held: $('as-held').value, at: atParam() }),
      columns: [
        { label: 'Address', render: r => `<div class="text-mono"><b>${esc(r.address)}</b></div>` },
        { label: 'Held by', render: holder },
        { label: 'Assigned from', render: r => at(r.assigned_from) },
        { label: 'Assigned to', render: r => (r.current ? '<span class="chip chip--low">Still ours</span>'
            + `<div class="text-sm text-muted">seen ${at(r.last_seen)}</div>` : at(r.assigned_to)) },
        { label: 'ISP', render: r => (r.isp ? `<div>${esc(r.isp)}</div>` : '') + (r.asn ? `<div class="text-sm text-muted">AS${esc(String(r.asn))}</div>` : '')
            + (r.link ? `<span class="chip chip--info">${esc(r.link)}</span>` : '') || '<span class="text-muted text-sm">--</span>' },
        { label: 'Registered to', render: r => (r.owner ? `<div>${esc(r.owner)}</div>` : '')
            + `<div class="text-sm text-muted">${esc([r.netname, r.country].filter(Boolean).join(' · '))}</div>` },
        { label: 'People', render: r => (r.people ? `${Number(r.people).toLocaleString()}${r.devices ? `<div class="text-sm text-muted">${Number(r.devices).toLocaleString()} devices</div>` : ''}` : '--') },
      ],
    });
  }
  function showHistory(on) {
    $('as-hist-filters').hidden = !on;
    $('as-history').hidden = !on;
    $('as-table').hidden = on;
    ['as-show', 'as-link', 'as-tag'].forEach(id => { $(id).hidden = on; });
    $('as-only').closest('label').hidden = on;
    $('as-search').placeholder = on ? 'Address or range, holder, ISP or account' : 'Address, hostname, name, account or ISP';
    if (on && !history) makeHistory(); else if (on) history.reload(); else if (table) table.reload();
  }
  $('as-hist').addEventListener('change', e => { showHistory(e.target.checked); markCard(); });
  $('as-held').addEventListener('change', () => history && history.reload());
  $('as-at').addEventListener('change', () => history && history.reload());

  let outsideLoaded = false;
  async function start() {
    try {
      const first = await send(`${API}?limit=1`, 'GET');
      canManage = !!first.can_manage;
      cards(first.summary || {});
    } catch (e) { /* the table still loads and says what went wrong */ }
    // Public ranges and the outside check stay folded away until an admin asks for them (the server still decides)
    $('as-edit').hidden = !canManage;
    $('as-edit').onclick = () => {
      const open = $('as-manage').hidden;
      $('as-manage').hidden = !open;
      $('as-outside').hidden = !open;
      if (window.NodeZeroSync) window.NodeZeroSync.toggle(open);
      if (window.WebSites) window.WebSites.toggle(open);
      $('as-edit').textContent = open ? 'Done editing' : 'Edit settings';
      $('as-edit').setAttribute('aria-expanded', String(open));
      if (open && !outsideLoaded) { outsideLoaded = true; loadOutside(); }
    };
    if (initial.get('q')) $('as-search').value = initial.get('q');
    if (initial.get('show')) $('as-show').value = initial.get('show');
    if (initial.get('tag')) $('as-tag').value = initial.get('tag');
    if (initial.get('only') === 'true') $('as-only').checked = true;
    if (initial.get('link')) $('as-link').value = initial.get('link');
    makeTable();
    if (initial.get('history') === '1') { $('as-hist').checked = true; showHistory(true); }
  }

  let timer;
  $('as-search').addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => { const t = $('as-hist').checked ? history : table; if (t) t.reload(); }, 300); });
  $('as-show').addEventListener('change', () => { markCard(); if (table) table.reload(); });
  $('as-tag').addEventListener('change', () => table && table.reload());
  $('as-link').addEventListener('change', () => table && table.reload());
  $('as-only').addEventListener('change', () => table && $('as-tag').value && table.reload());
  $('as-cards').addEventListener('click', e => {
    const c = e.target.closest('[data-show]');
    if (!c || !table) return;
    $('as-show').value = c.dataset.show;
    table.reload();
  });
  $('as-cards').addEventListener('keydown', e => { if (e.key === 'Enter') e.target.closest('[data-show]')?.click(); });

  async function loadOutside() {
    try {
      const c = await send(`${API}/outside-check`, 'GET');
      $('oc-enabled').checked = !!c.enabled;
      $('oc-tcp').value = c.tcp || '';
      $('oc-udp').value = c.udp || '';
      $('oc-hint').textContent = `UDP ports with a safe request: ${(c.udp_supported || []).join(', ')}.` + (c.last ? ` Last check: ${c.last}.` : ' Not run yet.');
    } catch (e) { $('oc-msg').textContent = e.message; }
  }

  async function ocDo(btn, fn) {
    const msg = $('oc-msg');
    btn.disabled = true;
    try { msg.style.color = ''; msg.textContent = await fn(); } catch (e) { msg.style.color = 'var(--severity-critical)'; msg.textContent = e.message; }
    finally { btn.disabled = false; }
  }
  $('oc-save').addEventListener('click', () => ocDo($('oc-save'), async () => {
    await send(`${API}/outside-check`, 'PUT', { enabled: $('oc-enabled').checked, tcp: $('oc-tcp').value, udp: $('oc-udp').value });
    return 'Saved.';
  }));
  $('oc-run').addEventListener('click', () => ocDo($('oc-run'), async () => {
    await send(`${API}/outside-check/run`, 'POST');
    return 'Started. Results show here when it finishes (usually 10 to 30 minutes).';
  }));

  $('as-add').addEventListener('click', async () => {
    const msg = $('as-msg');
    const text = $('as-paste').value.trim();
    if (!text) { msg.textContent = 'Paste at least one address or range.'; return; }
    $('as-add').disabled = true;
    try {
      const r = await send(`${API}/ranges`, 'POST', { text });
      msg.style.color = '';
      msg.textContent = `Added ${r.added}` + (r.already_listed ? `, ${r.already_listed} already listed` : '')
        + (r.problems.length ? `. Left out: ${r.problems.slice(0, 5).join('; ')}${r.problems.length > 5 ? ` and ${r.problems.length - 5} more` : ''}` : '');
      if (r.added) $('as-paste').value = '';
      table.reload();
    } catch (e) {
      msg.style.color = 'var(--severity-critical)';
      msg.textContent = e.message;
    } finally { $('as-add').disabled = false; }
  });

  let devDlg;
  function devModal() {
    if (devDlg) return devDlg;
    devDlg = document.createElement('dialog');
    devDlg.className = 'modal';
    devDlg.setAttribute('aria-labelledby', 'as-dev-title');
    devDlg.innerHTML = `<div style="padding:16px 20px;min-width:360px;max-width:960px">
      <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px">
        <div><h2 id="as-dev-title" class="panel__title text-mono" style="margin:0"></h2><div id="as-dev-sub" class="text-sm text-muted"></div></div>
        <button type="button" class="btn btn--ghost btn--sm" data-close aria-label="Close">&#10005;</button></div>
      <div id="as-dev-body" style="margin-top:10px;max-height:70vh;overflow:auto"></div></div>`;
    devDlg.addEventListener('click', e => { if (e.target === devDlg || e.target.closest('[data-close]')) devDlg.close(); });
    document.body.appendChild(devDlg);
    return devDlg;
  }

  async function showDevices(key) {
    const m = devModal(), body = m.querySelector('#as-dev-body');
    m.querySelector('#as-dev-title').textContent = 'Loading...';
    m.querySelector('#as-dev-sub').textContent = '';
    body.innerHTML = '';
    m.showModal();
    try {
      const d = await send(`${API}/rows/${encodeURIComponent(key)}/devices`, 'GET');
      m.querySelector('#as-dev-title').textContent = d.address || '';
      m.querySelector('#as-dev-sub').textContent = [d.isp ? `${d.isp}${d.asn ? ` (AS${d.asn})` : ''}` : null, d.name,
        `${d.devices.length}${d.more ? '+' : ''} device${d.devices.length === 1 ? '' : 's'} seen behind it in the last 24 hours`].filter(Boolean).join(' · ');
      const range = d.devices.some(x => x.public_ip);
      const rows = d.devices.map(x => `<tr>
        ${range ? `<td class="text-mono">${esc(x.public_ip || '')}</td>` : ''}
        <td><a class="dt-link" href="/devices/${encodeURIComponent(x.id)}">${esc(x.hostname)}</a></td>
        <td>${esc(x.user || '--')}${x.person ? `<div class="text-sm text-muted">${esc(x.person)}</div>` : ''}</td>
        ${d.people_details ? `<td>${esc(x.title || '--')}</td><td class="text-mono text-sm">${esc(x.upn || '--')}</td>` : ''}
        <td class="text-mono">${esc(x.private_ips.join(' ') || '--')}</td></tr>`).join('');
      body.innerHTML = d.devices.length ? `<table class="data-table" style="width:100%"><thead><tr>
          ${range ? '<th>Public IP</th>' : ''}<th>Computer</th><th>Logged-in user</th>${d.people_details ? '<th>Title</th><th>UPN</th>' : ''}<th>Private IP (RFC 1918)</th></tr></thead>
          <tbody>${rows}</tbody></table>`
          + (d.more ? '<p class="text-sm text-muted">Showing the first 500.</p>' : '')
        : `<p class="text-sm text-muted">${d.zscaler_only ? 'Only Zscaler counts the people behind this address; no EDR device was seen behind it in the last 24 hours.'
            : 'No device you can see was behind this address in the last 24 hours.'}</p>`;
    } catch (e) {
      m.querySelector('#as-dev-title').textContent = 'Devices';
      body.innerHTML = `<p class="text-sm" style="color:var(--severity-critical)">${esc(e.message)}</p>`;
    }
  }

  $('as-table').addEventListener('click', async e => {
    const dev = e.target.closest('button[data-devices]');
    if (dev) { e.stopPropagation(); showDevices(dev.dataset.devices); return; }
    const rm = e.target.closest('button[data-remove]');
    const ours = e.target.closest('button[data-ours]');
    if (!rm && !ours) return;
    e.stopPropagation();
    const b = rm || ours;
    b.disabled = true;
    try {
      if (rm) {
        if (!confirm('Remove this range from the attack surface?')) { b.disabled = false; return; }
        await send(`${API}/ranges/${encodeURIComponent(rm.dataset.remove)}`, 'DELETE');
      } else {
        const v = ours.dataset.value;
        await send(`${API}/egress/${encodeURIComponent(ours.dataset.ours)}`, 'PUT', { ours: v === 'undo' ? null : v === 'true' });
      }
      table.reload();
    } catch (err) {
      b.disabled = false;
      alert(err.message);
    }
  });

  start();
})();
