// SLA report: the Vulnerability dashboard's filters plus a date range. Counts, charts (Apache ECharts, themed from CTEM's
// CSS variables) and the breached findings, paged. Every label from the server goes through esc() or is chart data.
(() => {
  const $ = id => document.getElementById(id);
  const SEV = ['critical', 'high', 'medium', 'low'];
  const SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };
  const KINDS = ['infra', 'code', 'web', 'cloud', 'all'];
  const NOUN = { infra: 'Device', code: 'Repository', web: 'Site', cloud: 'Resource', all: 'Asset' };
  const BASIS = { due: 'fell due', found: 'were first found', fixed: 'were fixed' };
  const init = new URLSearchParams(location.search);
  const remembered = (() => { try { return localStorage.getItem('ctem.vulnType'); } catch (e) { return null; } })();
  let kind = KINDS.includes(init.get('kind')) ? init.get('kind') : KINDS.includes(remembered) ? remembered : 'infra';
  const code = VdPicks.fromLink(init);   // the tab's picks (Code: org, app, repo, category; Web: site; Cloud: resource type)
  let codeOpts = null, allSources = [], byType = {}, hostTypes = [], filled = false, data = null, page = 0, pending = null, listReq = null;
  const PAGE = 50;
  const LOW_BREACH = '#64748b';   // low breaches in slate on the met-and-breached chart: green there means met
  const charts = {};
  const n = v => (v == null ? '--' : Number(v).toLocaleString());
  const css = name => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  const theme = () => ({ fg: css('--fg') || '#1a1a2e', muted: css('--fg-muted') || '#6b7280', border: css('--border') || '#e5e7eb',
    surface: css('--surface') || '#fff', accent: css('--accent') || '#f5a623', ok: css('--severity-low') || '#16a34a',
    sev: Object.fromEntries(SEV.map(s => [s, css(`--severity-${s}`)])) });
  const base = t => ({
    textStyle: { color: t.fg, fontFamily: 'inherit' }, grid: { left: 8, right: 16, top: 36, bottom: 8, containLabel: true },
    legend: { top: 0, textStyle: { color: t.muted }, icon: 'roundRect', itemWidth: 12, itemHeight: 8 },
    tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' }, backgroundColor: t.surface, borderColor: t.border, textStyle: { color: t.fg } },
    xAxis: { axisLine: { lineStyle: { color: t.border } }, axisLabel: { color: t.muted }, splitLine: { show: false } },
    yAxis: { axisLabel: { color: t.muted, formatter: v => (v >= 1e6 ? `${v / 1e6}M` : v >= 1e3 ? `${v / 1e3}k` : v) },
             splitLine: { lineStyle: { color: t.border, type: 'dashed' } } },
  });
  function chart(id) {
    if (!charts[id]) {
      charts[id] = echarts.init($(id), null, { renderer: 'canvas' });
      new ResizeObserver(() => charts[id].resize()).observe($(id));
    }
    return charts[id];
  }

  // ---- date range ----
  const iso = d => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  function presetRange(p) {
    // UTC days, like the server: the common ranges it builds ahead then match what this page asks for
    const now = new Date(), t = new Date(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
    const y = t.getFullYear(), m = t.getMonth(), q = Math.floor(m / 3) * 3;
    const days = k => { const a = new Date(t); a.setDate(a.getDate() - k + 1); return [a, t]; };
    const r = { this_month: [new Date(y, m, 1), t], last_month: [new Date(y, m - 1, 1), new Date(y, m, 0)],
      this_quarter: [new Date(y, q, 1), t], last_quarter: [new Date(y, q - 3, 1), new Date(y, q, 0)],
      '30d': days(30), '90d': days(90), ytd: [new Date(y, 0, 1), t], last_year: [new Date(y - 1, 0, 1), new Date(y - 1, 11, 31)] }[p];
    return r ? r.map(iso) : null;
  }
  function setPreset(p) {
    const r = presetRange(p);
    if (r) { $('sr-from').value = r[0]; $('sr-to').value = r[1]; }
  }
  const okDate = v => /^\d{4}-\d{2}-\d{2}$/.test(v || '');
  if (presetRange(init.get('preset'))) {   // a saved "last month" stays last month
    $('sr-preset').value = init.get('preset');
    setPreset(init.get('preset'));
  } else if (okDate(init.get('from')) && okDate(init.get('to'))) {
    $('sr-preset').value = 'custom';
    $('sr-from').value = init.get('from');
    $('sr-to').value = init.get('to');
  } else {
    setPreset($('sr-preset').value);
  }
  if (['due', 'found', 'fixed'].includes(init.get('basis'))) $('sr-basis').value = init.get('basis');

  // Sources, device types and owners: any number of each (none means all); the server ORs within one, ANDs across
  const pick = {
    source: MultiPick($('vd-source'), { all: 'All sources', noun: 'sources', onChange: () => load() }),
    type: MultiPick($('vd-type'), { all: 'All device types', noun: 'device types', onChange: () => load() }),
    exec: MultiPick($('sr-exec'), { all: 'All executive owners', noun: 'executive owners', onChange: () => load() }),
    tech: MultiPick($('sr-tech'), { all: 'All technical owners', noun: 'technical owners', onChange: () => load() }),
  };
  function params() {
    const p = new URLSearchParams({ from: $('sr-from').value, to: $('sr-to').value, basis: $('sr-basis').value, kind });
    const addAll = (k, vals) => vals.forEach(v => p.append(k, v));
    addAll('source', pick.source.values());
    if (kind === 'infra' || kind === 'all') addAll('device_type', pick.type.values());
    addAll('exec_owner', pick.exec.values());
    addAll('tech_owner', pick.tech.values());
    VdPicks.query(kind, code).forEach(([k, v]) => p.set(k, v));
    return p;
  }
  window.slaParams = params;   // the PowerPoint dialog (sla_ppt.js) builds its deck from this same selection
  function listParams() {
    const p = params();
    ['sev', 'out', 'sort'].forEach(k => { const v = $(`sr-${k}`).value; if (v) p.set({ sev: 'severity', out: 'outcome', sort: 'sort' }[k], v); });
    return p;
  }
  function keepInAddress() {
    const p = params();
    if ($('sr-preset').value !== 'custom') p.set('preset', $('sr-preset').value);
    history.replaceState(null, '', `${location.pathname}?${p}`);
    $('sr-csv').href = `/api/v1/sla-report/breaches.csv?${listParams()}`; $('sr-pdf').href = `/api/v1/sla-report/report.pdf?${listParams()}`;
  }

  // ---- loading ----
  function status(text, busy, failed) {
    let el = $('vd-status');
    if (!el) {
      el = document.createElement('div');
      el.id = 'vd-status'; el.className = 'vd-status'; el.setAttribute('role', 'status'); el.setAttribute('aria-live', 'polite');
      $('vd-kpis').before(el);
    }
    el.hidden = !text;
    el.classList.toggle('is-error', !!failed);
    el.innerHTML = text ? `${busy ? '<span class="vd-spin" aria-hidden="true"></span>' : ''}<span>${esc(text)}</span>${failed
      ? ' <button type="button" class="btn btn--ghost btn--sm" id="vd-retry">Try again</button>' : ''}` : '';
    if (failed) $('vd-retry').onclick = () => load();
  }
  async function why(res) {
    try { const j = await res.json(); return typeof j.detail === 'string' ? j.detail : ''; } catch (e) { return ''; }
  }
  async function load() {
    $('sr-err').textContent = '';
    if (!okDate($('sr-from').value) || !okDate($('sr-to').value)) { $('sr-err').textContent = 'Pick both dates.'; return; }
    if ($('sr-from').value > $('sr-to').value) { $('sr-err').textContent = 'The range ends before it starts.'; return; }
    keepInAddress();
    if (pending) pending.abort();
    const mine = pending = new AbortController();
    $('vd-kpis').classList.add('is-loading');
    status('Working out the report from every finding in the range...', true);
    page = 0;
    loadList();
    try {
      const res = await fetch(`/api/v1/sla-report?${params()}`, { headers: { Accept: 'application/json' }, signal: mine.signal });
      if (res.status === 422) {
        const msg = await why(res);
        if (/owner/.test(msg) && (pick.exec.values().length || pick.tech.values().length)) {   // an owner from an old link
          pick.exec.setValues([]); pick.tech.setValues([]); pending = null; return load();
        }
        if (VdPicks.query(kind, code).length && /organization|site|resource type/.test(msg)) {   // a pick from an old link
          VdPicks.clear(code); repoOptions(); pending = null; return load();
        }
        throw new Error(msg || 'Those filters are not valid.');
      }
      if (!res.ok) throw new Error('');
      const got = await res.json();
      if (mine !== pending) return;
      data = got;
      fillFilters(got.filters);
      VdPicks.fill(got.filters, code);
      if (window.SlaPpt) window.SlaPpt.allow(got.can || {});
      status('');
      $('sr-grid').hidden = false;
      render();
    } catch (e) {
      if (mine !== pending || e.name === 'AbortError') return;
      status(e.message || 'The report could not load.', false, true);
    } finally {
      if (mine === pending) { pending = null; $('vd-kpis').classList.remove('is-loading'); }
    }
  }

  async function loadList() {
    if (listReq) listReq.abort();
    const mine = listReq = new AbortController();
    $('sr-list').innerHTML = '<tr><td colspan="8" class="text-muted"><span class="vd-spin" style="display:inline-block;vertical-align:middle"></span> Loading breached findings...</td></tr>';
    $('sr-prev').disabled = $('sr-next').disabled = true;
    const p = listParams();
    p.set('limit', PAGE); p.set('offset', page * PAGE);
    $('sr-csv').href = `/api/v1/sla-report/breaches.csv?${listParams()}`; $('sr-pdf').href = `/api/v1/sla-report/report.pdf?${listParams()}`;
    try {
      const res = await fetch(`/api/v1/sla-report/breaches?${p}`, { headers: { Accept: 'application/json' }, signal: mine.signal });
      if (!res.ok) throw new Error(await why(res));
      const d = await res.json();
      if (mine !== listReq) return;
      const sevChip = s => `<span class="chip chip--${esc(s)}">${esc(SEV_LABEL[s] || s)}</span>`;
      $('sr-list').innerHTML = d.breaches.length ? d.breaches.map(b => `<tr>
        <td><a href="/vulns/${encodeURIComponent(b.vuln_id)}">${esc(b.title || 'Vulnerability')}</a>${b.cve ? `<div class="text-muted text-sm">${esc(b.cve)}</div>` : ''}</td>
        <td>${sevChip(b.severity)}</td>
        <td><a href="/devices/${encodeURIComponent(b.device_id)}">${esc(b.asset || '?')}</a><div class="text-muted text-sm">${esc((b.asset_type || '').replace(/_/g, ' '))}</div></td>
        <td>${esc((b.source || '').replace(/_/g, ' '))}</td><td>${esc(b.first_found || '')}</td>
        <td title="${esc(`${b.sla_days}-day SLA`)}">${esc(b.due || '')}</td>
        <td>${b.fixed ? esc(b.fixed) : '<span class="chip chip--high">Still open</span>'}</td>
        <td><b>${esc(n(b.days_over))}</b></td></tr>`).join('')
        : '<tr><td colspan="8" class="text-muted">No breaches in this report.</td></tr>';
      $('sr-page').textContent = d.breaches.length ? `${n(page * PAGE + 1)}-${n(page * PAGE + d.breaches.length)}` : '';
      $('sr-prev').disabled = page === 0;
      $('sr-next').disabled = !d.more;
    } catch (e) {
      if (mine !== listReq || e.name === 'AbortError') return;
      $('sr-list').innerHTML = `<tr><td colspan="8" class="sr-err">${esc(e.message || 'The breached findings could not load.')}</td></tr>`;
    }
  }

  // ---- drawing ----
  function render() {
    if (!data) return;
    const k = data.kpis, t = theme(), sla = data.sla_days || {};
    const rangeTxt = `${data.from} to ${data.to}`;
    $('sr-sub').textContent = `Findings that ${BASIS[data.basis]} between ${rangeTxt}: fixed in time, fixed late, or still open past their SLA`;
    $('sr-note').textContent = `SLA: ${SEV.map(s => `${SEV_LABEL[s].toLowerCase()} ${sla[s]}d`).join(', ')} (Vulnerabilities > Change SLAs). `
      + 'Findings closed as accepted risk or false positive, and Contained or Not In Scope assets, are not counted.';
    const tile = (label, value, cls = '', hint = '', filter = '') => {
      const tag = filter ? 'button' : 'div';
      return `<${tag} class="vd-kpi ${cls}"${filter ? ` type="button" data-out="${esc(filter)}"` : ''}${hint ? ` title="${esc(hint)}"` : ''}>
        <span class="vd-kpi__label">${esc(label)}</span><span class="vd-kpi__value">${esc(value)}</span></${tag}>`;
    };
    const pct = k.compliance == null ? '--' : `${k.compliance}%`;
    $('vd-kpis').innerHTML = [
      tile('SLA met', pct, k.compliance == null ? '' : k.compliance >= 90 ? 'vd-kpi--low' : k.compliance >= 70 ? 'vd-kpi--medium' : 'vd-kpi--critical',
           'Share of the findings decided in the range (met or breached) that were fixed by their due date'),
      tile('Met', n(k.met), 'vd-kpi--low', 'Fixed on or before the due date'),
      tile('Breached', n(k.breached), 'vd-kpi--critical', 'Fixed late, plus still open past their due date. Click to list both.', 'all'),
      tile('Fixed late', n(k.late), 'vd-kpi--high', 'Fixed after the due date. Click to list them.', 'late'),
      tile('Open past due', n(k.overdue), 'vd-kpi--critical', 'Still open and past the due date. Click to list them.', 'overdue'),
      tile('MTTR (days)', k.mttr == null ? '--' : n(k.mttr), 'vd-kpi--low',
           'Mean Time to Remediate: average days from first found to fixed, for the findings fixed in this report (met and late)'),
      tile('Avg days over', k.avg_days_over == null ? '--' : n(k.avg_days_over), '', 'Average days past the due date, across the breaches'),
      tile('Not due yet', n(k.on_track), 'vd-kpi--ok', 'Still open, due date not reached (a range that runs past today)'),
      tile('Findings counted', n(k.counted)),
    ].join('');

    const b = data.buckets, unit = b.unit;
    $('sr-trend-title').textContent = `SLA met and breached by ${unit}`;
    const mttr = b.mttr || [];
    const pctLine = b.keys.map((_, i) => (b.met[i] + b.breached[i] ? Math.round(1000 * b.met[i] / (b.met[i] + b.breached[i])) / 10 : null));
    const o = base(t);
    chart('c-breach').setOption({
      ...o, legend: { ...o.legend, data: [...SEV.map(s => SEV_LABEL[s]), 'Met', '% met'] },
      tooltip: { ...o.tooltip, valueFormatter: v => (v == null ? '--' : n(v)) },
      // under each date: MTTR, the mean days from first found to fixed for the findings fixed in that group
      xAxis: { ...o.xAxis, type: 'category', data: b.keys.map(x => (unit === 'month' ? x.slice(0, 7) : `wk of ${x}`)),
               axisLabel: { ...o.xAxis.axisLabel, interval: 0, hideOverlap: false, lineHeight: 15,
                            formatter: (v, i) => `${v}\n{m|MTTR ${mttr[i] == null ? '--' : `${mttr[i]}d`}}`,
                            rich: { m: { color: t.ok, fontWeight: 'bold', fontSize: 11 } } } },
      yAxis: [{ ...o.yAxis, type: 'value', name: 'findings', nameTextStyle: { color: t.muted } },
              { ...o.yAxis, type: 'value', min: 0, max: 100, name: '% met', nameTextStyle: { color: t.muted }, splitLine: { show: false },
                axisLabel: { color: t.muted, formatter: '{value}%' } }],
      // the breaches stacked by severity, and beside them the findings that met their SLA, in green
      series: [...SEV.map(s => ({ name: SEV_LABEL[s], type: 'bar', stack: 'b', color: s === 'low' ? LOW_BREACH : t.sev[s], data: b[s], barMaxWidth: 30 })),
               { name: 'Met', type: 'bar', stack: 'm', color: t.ok, data: b.met, barMaxWidth: 30 },
               { name: '% met', type: 'line', yAxisIndex: 1, color: t.fg, symbolSize: 5, connectNulls: true, data: pctLine,
                 tooltip: { valueFormatter: v => (v == null ? '--' : `${v}%`) } }],
    }, true);

    const sv = data.by_severity;
    chart('c-sev').setOption({
      ...base(t), xAxis: { ...o.xAxis, type: 'category', axisLabel: { ...o.xAxis.axisLabel, interval: 0 }, data: sv.map(r => `${SEV_LABEL[r.severity]}${r.compliance == null ? '' : ` (${r.compliance}% met)`}`) },
      yAxis: { ...o.yAxis, type: 'value' },
      series: [{ name: 'Met', type: 'bar', stack: 's', color: t.ok, data: sv.map(r => r.met), barMaxWidth: 48 },
               { name: 'Fixed late', type: 'bar', stack: 's', color: t.sev.high, data: sv.map(r => r.late), barMaxWidth: 48 },
               { name: 'Open past due', type: 'bar', stack: 's', color: t.sev.critical, data: sv.map(r => r.overdue), barMaxWidth: 48 }],
    }, true);

    const src = data.by_source.filter(r => r.breached || r.met).slice(0, 12).reverse();
    chart('c-src').setOption({
      ...base(t), grid: { left: 8, right: 24, top: 36, bottom: 8, containLabel: true },
      yAxis: { ...o.xAxis, type: 'category', data: src.map(r => r.source.replace(/_/g, ' ')) },
      xAxis: { ...o.yAxis, type: 'value' },
      series: [{ name: 'Met', type: 'bar', stack: 'm', color: t.ok, data: src.map(r => r.met), barMaxWidth: 16 },
               { name: 'Fixed late', type: 'bar', stack: 'x', color: t.sev.high, data: src.map(r => r.late), barMaxWidth: 16 },
               { name: 'Open past due', type: 'bar', stack: 'x', color: t.sev.critical, data: src.map(r => r.overdue), barMaxWidth: 16 }],
    }, true);

    $('sr-asset-th').textContent = $('sr-list-asset-th').textContent = NOUN[kind];
    $('sr-assets-title').textContent = `${NOUN[kind] === 'Asset' ? 'Assets' : `${NOUN[kind] === 'Repository' ? 'Repositories' : `${NOUN[kind]}s`}`} with the most breaches`;
    $('sr-assets').innerHTML = data.assets.length ? data.assets.map(a => `<tr>
      <td><a href="/devices/${encodeURIComponent(a.device_id)}">${esc(a.name)}</a></td><td>${esc((a.type || '').replace(/_/g, ' '))}</td>
      <td><b>${esc(n(a.breached))}</b></td><td>${esc(n(a.critical))}</td><td>${esc(n(a.max_days_over))}</td></tr>`).join('')
      : '<tr><td colspan="5" class="text-muted">No breaches in this report.</td></tr>';
  }

  // ---- filters (the dashboard's) ----
  const add = (sel, vals, label) => vals.forEach(v => { const o = document.createElement('option'); o.value = v; o.textContent = label(v); sel.appendChild(o); });
  function sourceOptions() {
    const list = kind === 'all' ? allSources : (byType[kind] || []);
    pick.source.set(list.map(v => ({ value: v, label: v.replace(/_/g, ' ') })));
  }
  // Device type: the host types, with virtual desktops their own pick (Admin > Tag mapping says which tags mean one,
  // and then Workstations and Servers leave them out); on All, code repositories, web apps and cloud resources too
  const TYPE_LABEL = { workstation: 'Workstations', server: 'Servers', virtual_desktop: 'Virtual desktops', network_device: 'Network devices',
    cloud_instance: 'Cloud instances', code_repository: 'Code repositories', website: 'Web apps', cloud_resource: 'Cloud resources',
    printer: 'Printers', phone: 'Phones', camera: 'Cameras', storage: 'Storage', mainframe: 'Mainframes', unknown: 'Unknown' };
  const APP_TYPES = ['code_repository', 'website', 'cloud_resource'];
  let vdi = false;
  function typeList() {
    const hosts = hostTypes.filter(v => !APP_TYPES.includes(v));
    const first = ['workstation', 'server', ...(vdi ? ['virtual_desktop'] : [])];
    const list = [...first, ...hosts.filter(v => !first.includes(v))];
    return kind === 'all' ? [...list, ...APP_TYPES.filter(v => hostTypes.includes(v))] : list;
  }
  function typeOptions() {
    pick.type.set(typeList().map(v => ({ value: v, label: TYPE_LABEL[v] || v.replace(/_/g, ' ') })));
    $('sr-type-wrap').hidden = !(kind === 'infra' || kind === 'all');   // Code, Web apps and Cloud are one type each
    $('sr-type-wrap').title = vdi ? 'Workstations and Servers leave out virtual desktops, which are their own pick' : '';
  }
  function ownerOptions(owners) {
    [[pick.exec, 'exec_owner'], [pick.tech, 'tech_owner']].forEach(([mp, key]) => {
      const vals = (owners && owners[key]) || [];
      if (!vals.length) { mp.disable('None mapped (Admin > Tag mapping)'); return; }   // says where owners come from
      const keep = mp.values().length ? mp.values() : init.getAll(key);
      mp.set(vals);
      mp.setValues(keep);
    });
  }
  function fillFilters(f) {
    if (filled || !f) return;
    filled = true;
    allSources = f.sources || [];
    byType = f.by_type || {};
    hostTypes = f.device_types || [];
    vdi = !!f.virtual_desktops;
    sourceOptions();
    typeOptions();
    ownerOptions(f.owners);
    pick.source.setValues(init.getAll('source'));   // picks from a shared link
    pick.type.setValues(init.getAll('device_type'));
    if (Object.values(pick).some(mp => mp.values().length)) setTimeout(load);
  }
  async function codeFilters() {
    VdPicks.show(kind);
    if (kind !== 'code' || codeOpts) return;
    try {
      const f = await (await fetch('/api/v1/vuln-dashboard/code-filters', { headers: { Accept: 'application/json' } })).json();
      codeOpts = { orgs: f.orgs || [], apps: f.apps || [], repos: f.repos || [] };
    } catch (e) { codeOpts = { orgs: [], apps: [], repos: [] }; }
    const opt = (sel, first, vals, cur) => { sel.innerHTML = `<option value="">${esc(first)}</option>`; add(sel, vals, v => v); sel.value = vals.includes(cur) ? cur : ''; };
    opt($('vd-org'), 'All organizations', codeOpts.orgs, code.org);
    opt($('vd-app'), 'All applications', codeOpts.apps, code.app);
    repoOptions();
    $('vd-org').closest('label').hidden = !codeOpts.orgs.length;
    $('vd-app').closest('label').hidden = !codeOpts.apps.length;
  }
  function repoOptions() {
    if (!codeOpts) return;
    const list = codeOpts.repos.filter(r => (!code.org || r.org === code.org) && (!code.app || (r.apps || []).includes(code.app))).map(r => r.name);
    const sel = $('vd-repo');
    sel.innerHTML = `<option value="">${esc(list.length === codeOpts.repos.length ? 'All repositories' : `All ${list.length} matching repositories`)}</option>`;
    add(sel, list, v => v);
    if (code.repo && !list.includes(code.repo)) code.repo = '';
    sel.value = code.repo;
  }
  ['org', 'app', 'repo'].forEach(k => $(`vd-${k}`).addEventListener('change', () => {
    code[k] = $(`vd-${k}`).value;
    if (k !== 'repo') repoOptions();
    load();
  }));
  $('vd-code-clear').addEventListener('click', () => { VdPicks.clear(code); repoOptions(); load(); });
  VdPicks.bind(code, load);

  const pressKind = () => document.querySelectorAll('#vd-kind [data-kind]').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.kind === kind)));
  $('vd-kind').addEventListener('click', e => {
    const b = e.target.closest('[data-kind]');
    if (!b || b.dataset.kind === kind) return;
    kind = b.dataset.kind;
    pressKind(); sourceOptions(); typeOptions(); codeFilters(); load();
  });
  $('sr-preset').addEventListener('change', () => { if ($('sr-preset').value !== 'custom') { setPreset($('sr-preset').value); load(); } });
  ['sr-from', 'sr-to'].forEach(id => $(id).addEventListener('change', () => { $('sr-preset').value = 'custom'; load(); }));
  $('sr-basis').addEventListener('change', load);
  $('sr-clear').addEventListener('click', () => {
    Object.values(pick).forEach(mp => mp.setValues([]));
    load();
  });
  ['sr-sev', 'sr-out', 'sr-sort'].forEach(id => $(id).addEventListener('change', () => { page = 0; loadList(); }));
  $('sr-prev').addEventListener('click', () => { if (page > 0) { page -= 1; loadList(); } });
  $('sr-next').addEventListener('click', () => { page += 1; loadList(); });
  $('vd-kpis').addEventListener('click', e => {
    const b = e.target.closest('[data-out]');
    if (!b) return;
    $('sr-out').value = b.dataset.out === 'all' ? '' : b.dataset.out;
    page = 0; loadList();
    $('sr-list').closest('.panel').scrollIntoView({ behavior: 'smooth', block: 'start' });
  });
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', render);
  new MutationObserver(render).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });

  pressKind();
  codeFilters().then(load);
})();
