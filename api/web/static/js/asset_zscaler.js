// The asset page's Zscaler tab: the Client Connector agent, each service's health from the daily export, and on
// request live ZDX telemetry for troubleshooting a user's network trouble (app scores, then one app's timings and the
// cloud path hop by hop, device health, adapters, events) and, for admins and cyber, the agent's live details (when
// and why protection was turned off). The tab appears only for machines Zscaler reports. Everything goes through esc().
window.AssetZscaler = (() => {
  const row = (k, v) => `<span class="text-muted">${esc(k)}</span><span>${v}</span>`;
  const txt = v => (v == null || v === '' ? '<span class="text-muted">--</span>' : esc(v));
  const when = v => (v ? esc(new Date(v).toLocaleString()) : '<span class="text-muted">--</span>');
  const grid = rows => `<div class="text-sm" style="display:grid;grid-template-columns:200px minmax(0,1fr);gap:4px 10px;padding:10px 14px">${rows.join('')}</div>`;
  const head = (t, extra = '') => `<div class="panel__header" style="border-top:1px solid var(--border);display:flex;justify-content:space-between;align-items:center;gap:8px"><span class="panel__title">${esc(t)}</span>${extra}</div>`;
  const table = (cols, rows) => `<div style="overflow:auto;padding:0 14px 10px"><table class="data-table"><thead><tr>${cols.map(c => `<th>${esc(c)}</th>`).join('')}</tr></thead><tbody>${rows || `<tr><td colspan="${cols.length}" class="text-muted text-sm">None</td></tr>`}</tbody></table></div>`;
  const chip = (cls, t) => `<span class="chip ${cls}" style="font-size:.65rem">${esc(t)}</span>`;
  const STATE = { Active: 'chip--low', Inactive: 'chip--critical', Disabled: 'chip--medium' };
  const state = s => (s ? chip(STATE[s] || 'chip--info', s) : txt(null));
  const score = s => (s == null ? txt('No data') : chip(s >= 80 ? 'chip--low' : s >= 66 ? 'chip--medium' : 'chip--critical', s.toFixed(0)));
  const ms = v => (v == null ? txt(null) : esc(`${Math.round(v)} ms`));
  let devId = '';

  async function get(path) {
    try {
      const r = await fetch(`/api/v1/devices/${encodeURIComponent(devId)}/zscaler${path}`, { headers: { Accept: 'application/json' } });
      return r.ok ? await r.json() : (r.status === 404 ? { available: false, reason: 'ZDX has no single record for this machine yet (a new machine, or ZDX lists its name more than once).' } : null);
    } catch (e) { return null; }
  }
  // A live read in progress: spinner, sliding bar and the seconds so far (ZDX can take a while). Returns a stop().
  function busy(box, text) {
    box.innerHTML = `<div class="zs-busy" role="status" aria-live="polite"><div class="zs-busy__line"><span class="vd-spin" aria-hidden="true"></span>
      <span>${esc(text)}</span><span class="zs-busy__secs">0s</span></div><div class="zs-busy__bar" aria-hidden="true"></div></div>`;
    const secs = box.querySelector('.zs-busy__secs'), t0 = Date.now();
    const timer = setInterval(() => { if (secs.isConnected) secs.textContent = `${Math.round((Date.now() - t0) / 1000)}s`; else clearInterval(timer); }, 1000);
    return () => clearInterval(timer);
  }
  const failed = d => `<p class="text-sm text-muted" style="padding:8px 14px">${esc((d && d.reason) || 'That could not load. Try again in a minute.')}</p>`;

  function draw(panel, d) {
    const a = d.agents[0];
    const health = (a.health || []).map(h => `<tr><td class="text-sm">${esc(h.label)}</td><td>${state(h.state)}</td><td class="text-sm text-muted">${when(h.seen)}</td></tr>`).join('');
    const older = d.agents.slice(1).map(x => `${esc(x.registration || '--')}, last check-in ${when(x.last_seen)}`).join('<br>');
    panel.innerHTML = `<div class="panel__header"><span class="panel__title">Client Connector</span></div>
      ${grid([row('Registration', txt(a.registration)), row('Agent version', txt(a.agent_version)), row('OS', txt(a.os)),
              row('Last check-in', when(a.last_seen)), row('Reports to ZDX', a.zdx ? 'Yes' : 'No'),
              ...(a.user ? [row('Zscaler user', txt(a.user))] : []), ...(older ? [row('Older agent records', older)] : [])])}
      ${head('Service health', `<span class="text-sm text-muted">${a.health_at ? 'As of ' + when(a.health_at) : 'Read once a day'}</span>`)}
      ${table(['Service', 'Health', 'Last connected'], health)}
      ${head('Troubleshoot with ZDX (live)', a.zdx ? '<button type="button" class="btn btn--primary btn--sm" data-zs="zdx">Fetch live</button>' : '')}
      <div id="zs-zdx">${a.zdx ? '<p class="text-sm text-muted" style="padding:8px 14px">App scores, device health, network adapters and events from the last two hours, read from Zscaler when you ask.</p>'
        : '<p class="text-sm text-muted" style="padding:8px 14px">This machine doesn\'t report to ZDX.</p>'}</div>
      ${d.can_load_details ? head('Agent details (live)', '<button type="button" class="btn btn--ghost btn--sm" data-zs="details">Load agent details</button>') + '<div id="zs-details"></div>' : ''}`;
    panel.addEventListener('click', e => {
      const b = e.target.closest('[data-zs],[data-zs-app]');
      if (!b) return;
      if (b.dataset.zs === 'zdx') zdx(panel);
      else if (b.dataset.zs === 'details') details(panel);
      else if (b.dataset.zsApp) app(panel, b.dataset.zsApp, b.dataset.zsName);
    });
  }

  async function zdx(panel) {
    const box = panel.querySelector('#zs-zdx');
    const go = panel.querySelectorAll('[data-zs="zdx"]');
    go.forEach(b => { b.disabled = true; });
    const stop = busy(box, 'Reading live ZDX data from Zscaler...');
    const d = await get('/zdx');
    stop();
    go.forEach(b => { b.disabled = false; });
    if (!d || !d.available) { box.innerHTML = failed(d); return; }
    const dev = d.device || {}, hw = dev.hardware || {}, sw = dev.software || {};
    const apps = (d.apps || []).map(x => `<tr class="zs-app-row"><td class="text-sm"><button type="button" class="dt-link" data-zs-app="${esc(x.id)}" data-zs-name="${esc(x.name)}" style="background:none;border:0;padding:0;cursor:pointer">${esc(x.name)}</button></td><td>${score(x.score)}</td></tr>`).join('');
    const hm = (d.health || []).map(h => `<tr><td class="text-sm">${esc(h.category)}${h.instance ? ' <span class="text-muted">' + esc(h.instance) + '</span>' : ''}</td><td class="text-sm">${esc(h.metric)}</td><td class="text-sm">${h.last == null ? txt(null) : esc(`${h.last} ${h.unit || ''}`)}</td></tr>`).join('');
    const nets = (dev.adapters || []).map(n => `<tr><td class="text-sm">${txt(n.net_type)}</td><td class="text-sm">${txt(n.status)}</td><td class="text-sm">${txt(n.ipv4)}</td><td class="text-sm">${txt(n.gateway)}</td><td class="text-sm">${txt(n.dns_srvs)}</td><td class="text-sm">${txt(n.ssid ? `${n.ssid}${n.signal_quality ? ' (' + n.signal_quality + ')' : ''}` : null)}</td></tr>`).join('');
    const ev = (d.events || []).map(x => `<tr><td class="text-sm text-muted">${x.at ? esc(new Date(x.at * 1000).toLocaleString()) : '--'}</td><td class="text-sm">${txt(x.display_name || x.name)}</td><td class="text-sm">${txt([x.prev, x.curr].filter(Boolean).join(' -> '))}</td></tr>`).join('');
    box.innerHTML = `<p class="text-sm text-muted" style="padding:6px 14px 0">Read ${when(d.fetched_at)} (last two hours). Click an app for its timings and network path.
        <button type="button" class="btn btn--ghost btn--sm" data-zs="zdx">Refresh</button></p>
      ${table(['App', 'ZDX score'], apps)}<div id="zs-app"></div>
      ${head('Device health')}${table(['Component', 'Metric', 'Latest'], hm)}
      ${head('Network adapters')}${table(['Type', 'Status', 'IPv4', 'Gateway', 'DNS servers', 'Wi-Fi'], nets)}
      ${head('Events (last two hours)')}${table(['When', 'Event', 'Change'], ev)}
      ${head('Machine')}${grid([row('Model', txt(hw.hw_model)), row('CPU', txt(hw.cpu_model)), row('OS', txt([sw.os_name, sw.os_ver, sw.os_build && 'build ' + sw.os_build].filter(Boolean).join(' '))),
        row('Client Connector / ZDX', txt([sw.client_conn_ver, sw.zdx_ver].filter(Boolean).join(' / '))), ...(dev.user ? [row('Signed-in user', txt(dev.user))] : [])])}`;
  }

  async function app(panel, id, name) {
    const box = panel.querySelector('#zs-app');
    const token = (box.dataset.req = String(Number(box.dataset.req || 0) + 1));   // a later click wins
    const btn = [...panel.querySelectorAll('[data-zs-app]')].find(b => b.dataset.zsApp === id);
    const rowEl = btn && btn.closest('tr');
    panel.querySelectorAll('.zs-app-row').forEach(r => r.classList.remove('is-active', 'is-loading'));
    if (rowEl) rowEl.classList.add('is-active', 'is-loading');
    if (btn) btn.setAttribute('aria-busy', 'true');
    const stop = busy(box, `Reading ${name}'s timings and network path from ZDX...`);
    box.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    const d = await get(`/zdx/apps/${encodeURIComponent(id)}`);
    if (box.dataset.req !== token) return;   // another app was clicked meanwhile
    stop();
    if (rowEl) rowEl.classList.remove('is-loading');
    if (btn) btn.removeAttribute('aria-busy');
    if (!d || !d.available) { box.innerHTML = failed(d); return; }
    const m = d.metrics || {}, v = k => (m[k] ? m[k].last : null);
    const legs = (d.legs || []).map(l => `<tr><td class="text-sm">${esc(l.from)} -> ${esc(l.to)}</td><td class="text-sm">${ms(l.latency_ms)}</td>
        <td class="text-sm">${l.loss_pct ? chip('chip--critical', l.loss_pct + '%') : txt(l.loss_pct == null ? null : '0%')}</td>
        <td class="text-sm"><details><summary>${esc(l.hops.length)} hop${l.hops.length === 1 ? '' : 's'}${l.silent_hops ? ', ' + esc(l.silent_hops) + ' silent' : ''}</summary>
        ${l.hops.map(h => `<div class="text-muted">${txt(h.ip)} ${ms(h.avg_ms)}${h.loss_pct ? ', ' + esc(h.loss_pct) + '% loss' : ''}</div>`).join('')}</details></td></tr>`).join('');
    box.innerHTML = `${head(`${name}: timings and network path`)}
      ${grid([row('Page fetch time', ms(v('pft'))), row('Time to first byte', ms(v('ttfb'))), row('DNS lookup', ms(v('dns'))),
              row('Availability', v('availability') == null ? txt(null) : esc(`${v('availability')}%`)), row('Probe', txt(d.web_probe))])}
      ${table(['Path leg', 'Latency', 'Loss', 'Hops'], legs)}`;
  }

  async function details(panel) {
    const box = panel.querySelector('#zs-details');
    const stop = busy(box, 'Reading the agent from Zscaler...');
    const d = await get('/details');
    stop();
    if (!d || !d.available) { box.innerHTML = failed(d); return; }
    const svc = (d.services || []).map(s => `<tr><td class="text-sm">${esc(s.label)}</td><td class="text-sm">${txt(s.enabled)}</td><td>${state(s.health)}</td><td class="text-sm text-muted">${when(s.seen)}</td></tr>`).join('');
    const off = (d.turned_off || []).map(h => `<tr><td class="text-sm text-muted">${when(h.at)}</td><td class="text-sm">${txt(h.service)}</td><td class="text-sm">${txt(h.reason)}</td></tr>`).join('');
    const upgrade = d.expected_version && d.expected_version !== d.agent_version ? ` ${chip('chip--medium', 'expected ' + d.expected_version)}` : '';
    box.innerHTML = `${grid([row('Policy', txt(d.policy)), row('Agent version', txt(d.agent_version) + upgrade), row('Upgrade', txt(d.upgrade)),
        row('Anti-tampering', d.anti_tamper === '1' ? 'On' : d.anti_tamper == null ? txt(null) : chip('chip--high', 'Off')),
        row('Device trust', txt(d.trust)), row('Model', txt([d.manufacturer, d.model].filter(Boolean).join(' '))), row('Serial', txt(d.serial)),
        row('Registered', when(d.registered_at)), row('Last policy download', when(d.config_at)), row('Read', when(d.fetched_at) + (d.cached ? ' <span class="text-muted">(cached)</span>' : ''))])}
      ${table(['Service', 'Enabled', 'Health', 'Last seen'], svc)}
      ${head('When protection was turned off')}${table(['When', 'Service', 'Reason given'], off)}`;
  }

  async function mount(id) {
    devId = id;
    const d = await get('');
    if (!d || !d.available || !(d.agents || []).length) return;
    const panel = AssetEdr.addTab('zscaler', 'Zscaler');
    if (!panel) return;
    draw(panel, d);
    if (location.hash === '#zscaler') AssetSoftware.show('zscaler');
  }
  return { mount };
})();
