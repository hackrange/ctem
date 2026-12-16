// GRC > control check: what the check found to fix, paged and searchable. Everything goes through esc().
(() => {
  const type = decodeURIComponent(location.pathname.split('/').pop() || '');
  const API = `/api/v1/grc/checks/${encodeURIComponent(type)}`;
  const CHIP = { pass: 'chip--low', warning: 'chip--medium', fail: 'chip--critical', error: 'chip--high' };
  const LABEL = { device_type: 'Type', os: 'OS', cve_id: 'CVE', cvss: 'CVSS', kev: 'KEV', ad_last_logon: 'AD last logon', risk_grade: 'Risk grade',
                  edr_last_seen: 'EDR last seen', edr_contained: 'EDR contained', last_seen_by_tool: 'Last seen by each tool' };
  let asset = '', table = null, group = new URLSearchParams(location.search).get('group') || '';
  // The SLA check's drill-down: the lists behind its numbers, filtered to findings past SLA
  const ASSET_LIST = { workstation: 'device_type=workstation', server: 'device_type=server', network: 'device_type=network_device',
                       cloud: 'asset=cloud', code: 'asset=repositories', web: 'asset=sites', unknown: 'device_type=unknown',
                       printer: 'device_type=printer', phone: 'device_type=phone', camera: 'device_type=camera',
                       storage: 'device_type=storage', mainframe: 'device_type=mainframe' };
  const n = v => Number(v || 0).toLocaleString();

  function drill(d) {
    const x = d.details || {};
    if (!x.by_asset) return;
    document.getElementById('ck-drill').hidden = false;
    document.getElementById('ck-links').innerHTML = [
      ['/devices?past_sla=1', 'Devices', 'Devices with a finding past SLA'], ['/vulns?past_sla=1', 'Findings', 'Vulnerabilities with a finding past SLA'],
      ['/vulns/fixes?kind=all&past_sla=1', 'Fixes', 'The fixes that clear past-SLA findings, ranked by the risk they remove']]
      .map(([h, t, title]) => `<a class="btn btn--ghost btn--sm" href="${h}" title="${esc(title)}">${esc(t)}</a>`).join('')
      + '<button type="button" class="btn btn--ghost btn--sm" id="ck-grade-btn" aria-expanded="false" title="Past-SLA findings by risk grade">Risk grade</button>';
    const g = document.getElementById('ck-grades');
    g.innerHTML = '<b>Past SLA by risk grade:</b> ' + (x.by_grade || []).map(r => `<a class="chip chip--${{ F: 'critical', D: 'high', C: 'medium', B: 'low', A: 'info' }[r.grade]}"
      style="text-decoration:none;margin-left:6px" href="/vulns?past_sla=1&grade=${esc(r.grade)}" title="Open the vulnerabilities">${esc(r.grade)} · ${esc(n(r.findings))}</a>`).join('');
    document.getElementById('ck-grade-btn').addEventListener('click', e => {
      g.hidden = !g.hidden;
      e.target.setAttribute('aria-expanded', String(!g.hidden));
    });
    // One card per kind of asset that has findings past SLA, most first; kinds with none are left out, not greyed
    const kinds = x.by_asset.filter(r => r.findings > 0).sort((a, b) => b.findings - a.findings);
    const box = document.getElementById('ck-assets');
    box.hidden = !kinds.length;
    box.innerHTML = kinds.map(r => `<div class="stat-tile" data-asset="${esc(r.kind)}" data-label="${esc(r.label)}" role="button" tabindex="0"
        aria-pressed="false" title="Show only ${esc(r.label.toLowerCase())} in the list below">
      <div class="stat-tile__label">${esc(r.label)}</div>
      <div class="stat-tile__value">${esc(n(r.findings))}</div>
      <small>past SLA on ${esc(n(r.assets))} asset${r.assets === 1 ? '' : 's'}</small>
      ${ASSET_LIST[r.kind] ? `<a class="text-sm dt-link" href="/devices?past_sla=1&${ASSET_LIST[r.kind]}" data-stop>Open these assets &rsaquo;</a>` : ''}
    </div>`).join('');
    const pick = t => {
      asset = asset === t.dataset.asset ? '' : t.dataset.asset;
      box.querySelectorAll('[data-asset]').forEach(el => el.setAttribute('aria-pressed', String(el.dataset.asset === asset)));
      document.getElementById('ck-list-title').textContent = asset ? `To remediate: ${t.dataset.label}` : 'To remediate';
      if (table) table.reload(true);
    };
    box.addEventListener('click', e => {
      if (e.target.closest('[data-stop]')) return;
      const t = e.target.closest('[data-asset]');
      if (t) pick(t);
    });
    box.addEventListener('keydown', e => {   // a card is a button: Enter and Space pick it too
      const t = e.target.closest('[data-asset]');
      if (t && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); pick(t); }
    });
  }
  // A check that sorts its rows into tabs (EDR: missing, can't run, unidentified); the first tab is the one to fix
  function tabs(d) {
    const g = (d.details || {}).groups;
    if (!Array.isArray(g) || !g.length) { group = ''; return; }
    if (!g.some(x => x.key === group)) group = g[0].key;
    const nav = document.getElementById('ck-tabs');
    nav.hidden = false;
    nav.innerHTML = g.map(x => `<a href="?group=${encodeURIComponent(x.key)}" role="tab" data-group="${esc(x.key)}"
      class="page-tabs__tab${x.key === group ? ' is-active' : ''}" aria-selected="${x.key === group}">${esc(x.label)} (${esc(n(x.count))})</a>`).join('');
    nav.onclick = e => {
      const a = e.target.closest('[data-group]');
      if (!a) return;
      e.preventDefault();
      group = a.dataset.group;
      tabs(d);
      if (table) table.reload(true);
    };
  }
  const label = k => LABEL[k] || k.replace(/_/g, ' ').replace(/^./, c => c.toUpperCase());
  const when = s => (s ? new Date(s).toLocaleString() : '--');
  // Times as well as dates: "seen today at 07:10" and "seen yesterday" are different answers
  const WHEN = /(_seen|_seen_online|_logon|^first_detected)$/;
  const stamp = v => {
    if (!v) return '--';
    const day = /^\d{4}-\d{2}-\d{2}$/.test(String(v));   // a bare date is that day here, not midnight UTC
    const d = new Date(day ? `${v}T00:00` : v);
    if (Number.isNaN(d.getTime())) return String(v);
    return /T\d/.test(String(v)) ? d.toLocaleString([], { dateStyle: 'short', timeStyle: 'short' }) : d.toLocaleDateString();
  };
  const cell = v => (v === true ? 'yes' : v === false ? 'no' : v === null || v === undefined || v === '' ? '--' : String(v));

  document.getElementById('ck-csv').href = `${API}/report?format=csv`;

  const todo = d => (Array.isArray((d.details || {}).groups) ? Number(d.details.groups[0].count || 0) : d.all_items);

  function header(d) {
    const c = d.check;
    document.title = `${c.name} -- open-ctem`;
    document.getElementById('ck-title').textContent = c.name;
    document.getElementById('ck-sub').textContent = `${c.check_type} · ${c.description}`;
    const rules = (d.curated_rules || []).map(r => esc(r.name)).join(', ');
    document.getElementById('ck-result').innerHTML = `
      <span class="chip ${CHIP[d.result] || 'chip--info'}">${esc(d.result)}</span> ${esc(d.summary)}
      <div class="text-muted" style="margin-top:6px">Measured ${esc(when(d.measured_at))}.
        ${esc(todo(d).toLocaleString())} item${todo(d) === 1 ? '' : 's'} to remediate${d.truncated ? ' (list capped)' : ''}.
        ${rules ? `Scoped by curated rule: ${rules}.` : ''}</div>`;
  }

  async function start() {
    let first;
    try {
      const res = await fetch(`${API}/items?limit=1`, { headers: { Accept: 'application/json' } });
      if (!res.ok) throw new Error();
      first = await res.json();
    } catch (_) {
      document.getElementById('ck-title').textContent = 'Control check not found';
      document.getElementById('ck-result').textContent = 'This check is unknown or you do not have access to it.';
      return;
    }
    header(first);
    drill(first);
    tabs(first);
    if (!first.columns.length) {
      document.getElementById('ck-table').innerHTML = '<p class="text-muted text-sm" style="padding:16px">This check has no item list.</p>';
      return;
    }
    const columns = first.columns.map(k => ({
      key: k, label: label(k), sort: k,
      render: k === 'hostname' ? r => (r.device_id ? DataTable.R.link(`/devices/${encodeURIComponent(r.device_id)}`, r.hostname) : esc(cell(r.hostname)))
        : WHEN.test(k) ? r => esc(stamp(r[k]))
          : r => esc(cell(r[k])),
    }));
    table = DataTable.create({
      mount: document.getElementById('ck-table'), endpoint: `${API}/items`, listKey: 'items', columns,
      defaultSort: first.columns[0], defaultOrder: 'asc', pageSize: 50, syncUrl: true,
      emptyText: first.all_items ? 'No items match' : 'Nothing to remediate',
      params: () => ({ q: document.getElementById('ck-search').value.trim(), ...(asset ? { asset } : {}), ...(group ? { group } : {}) }),
      rowHref: r => (r.device_id ? `/devices/${encodeURIComponent(r.device_id)}` : ''),
      onLoad: header,
    });
    let t;
    document.getElementById('ck-search').addEventListener('input', () => { clearTimeout(t); t = setTimeout(() => table.reload(true), 300); });
  }
  start();
})();
