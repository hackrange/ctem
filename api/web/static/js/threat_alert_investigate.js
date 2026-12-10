// Investigate runs read-only Splunk searches around an alert (or a Watch finding) and shows the facts, the checks and
// a verdict with what to do. mount(el, id) fills any element; render(a) is the alert page. Every value is escaped; nothing
// here is sent to an AI.
(function () {
  const API = '/api/v1/threat/alerts/investigate';
  const $ = id => document.getElementById(id);
  const LEVEL = { immediate: 'var(--severity-critical)', investigate: 'var(--severity-medium)', low: 'var(--severity-low)', widespread: 'var(--severity-low)', routine: 'var(--severity-low)' };
  const LABELS = {
    action: 'Action', threatname: 'Threat', threatcat: 'Threat category', threat_severity: 'Tool severity', threat_score: 'Threat score',
    ipsrulelabel: 'IPS rule', rulelabel: 'Firewall rule', destcountry: 'Destination country', nwapp: 'Application', nwsvc: 'Service',
    cdip: 'Destination address', inbytes: 'Bytes in', outbytes: 'Bytes out', numsessions: 'Sessions', duration: 'Duration (s)',
    url: 'URL', urlcategory: 'URL category', appname: 'App', referer: 'Referrer', useragent: 'User agent', signature: 'Signature',
    category: 'Category', app: 'App', dest: 'Destination', dest_ip: 'Destination address', time: 'Time (UTC)',
  };
  const WHO = { user: 'User', host: 'Host', owner: 'Device owner', internal_ip: 'Internal address', public_ip: 'Public address', location: 'Location' };

  const plain = v => { try { return decodeURIComponent(String(v)); } catch { return String(v); } };
  const dl = obj => Object.entries(obj).filter(([, v]) => v != null && v !== '')
    .map(([k, v]) => `<div><dt class="text-sm text-muted">${esc(k)}</dt><dd style="margin:0;overflow-wrap:anywhere">${esc(plain(v))}</dd></div>`).join('');
  const grid = inner => `<dl style="display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:10px 20px;margin:0 0 12px">${inner}</dl>`;
  const table = (head, rows) => rows.length ? `<div class="dt-scroll"><table class="data-table data-table--striped"><thead><tr>${head.map(h => `<th>${esc(h)}</th>`).join('')}</tr></thead>
    <tbody>${rows.map(r => `<tr>${r.map(c => `<td class="text-sm" style="overflow-wrap:anywhere">${esc(c == null ? '' : plain(c))}</td>`).join('')}</tr>`).join('')}</tbody></table></div>` : '';
  const h = t => `<p class="text-sm" style="margin:16px 0 6px"><strong>${esc(t)}</strong></p>`;

  function result(d) {
    const v = d.verdict || {};
    const pick = (src, names) => Object.fromEntries(Object.entries(names).map(([k, label]) => [label, src[k]]));
    const checks = (d.checks || []).map(c => `<li style="margin:4px 0"><span class="chip ${c.found ? (c.strong ? 'chip--critical' : c.key === 'run_key_routine' ? 'chip--low' : 'chip--medium') : 'chip--low'}">${c.found ? 'Yes' : 'No'}</span>
      ${esc(c.label)}${c.events.length ? table(['Time', 'Process', 'Started by', 'Command line or file'], c.events.map(e => [e.time, e.process, e.parent, e.command_line || e.file])) : ''}</li>`).join('');
    const spread = d.spread ? `${d.spread.count || 0} time(s) for ${d.spread.users || 0} people on ${d.spread.hosts || 0} hosts in the last 7 days` : '';
    return `${writeup(d)}
      <div style="border-left:4px solid ${LEVEL[v.level] || 'var(--border)'};padding:8px 12px;margin-bottom:12px">
        <p style="margin:0 0 4px"><strong>${esc(v.label || '')}</strong></p><p class="text-sm" style="margin:0 0 6px">${esc(v.why || '')}</p>
        <ol class="text-sm" style="margin:0;padding-left:18px">${(v.actions || []).map(a => `<li>${esc(a)}</li>`).join('')}</ol></div>
      ${h('Who and where')}${grid(dl(pick(d.who || {}, WHO)))}
      ${Object.keys(d.source || {}).length ? h('What the tool saw') + grid(dl(Object.fromEntries(Object.entries(d.source)
        .filter(([k]) => LABELS[k]).map(([k, x]) => [LABELS[k], x])))) : ''}
      ${spread ? `<p class="text-sm">Same site or detection: ${esc(spread)}</p>` : ''}${(d.new_software || []).length ? `<p class="text-sm">New on this host and not approved: ${d.new_software.map(x => `${esc(x.title)}${x.vendor ? ` (${esc(x.vendor)})` : ''}, first seen ${esc(x.first_seen || '?')}, on ${esc(x.computers)} computer${x.computers === 1 ? '' : 's'}${x.status === 'unauthorized' ? ', unauthorized' : ''}`).join('; ')}</p>` : ''}
      ${h('Did anything run on the host? (30 minutes either side)')}
      ${d.telemetry == null ? '<p class="text-sm text-muted">Endpoint events could not be searched.</p>' : `<p class="text-sm text-muted">${esc(String(d.telemetry))} processes started on the host in that hour.</p>`}
      <ul style="list-style:none;padding:0;margin:0">${checks}</ul>
      ${d.chain && d.chain.length ? h('How they got there') + table(['Time', 'From', 'To'], d.chain.map(c => [c.first, c.from || '(typed or opened directly)', c.site])) : ''}
      ${d.dest_sites && d.dest_sites.length ? `<p class="text-sm text-muted">Sites on ${esc(d.dest || 'the address')}: ${esc(d.dest_sites.slice(0, 5).join(', '))}</p>` : ''}
      ${d.web && d.web.length ? h('What they were doing (15 minutes either side)') + table(['Site', 'Requests', 'First', 'Last', 'Action', 'Category', 'Threat'],
        d.web.map(w => [w.site, w.count, w.first, w.last, w.action, w.category, w.threat])) : ''}
      ${(d.notes || []).map(n => `<p class="text-sm text-muted">${esc(n)}</p>`).join('')}
      <p class="text-sm text-muted" style="margin-top:12px">Searched ${esc((d.indexes || []).join(', '))} at ${esc(String(d.at || '').slice(0, 16).replace('T', ' '))} UTC.
        <button type="button" class="btn btn--ghost btn--sm" data-inv-go>Run again</button></p>`;
  }

  // The plain-language write-up (built from the searches only): verdict, what happened, evidence, what couldn't be
  // seen, what to check by hand, then each check as met / not met / unknown.
  const STATE = { met: ['chip--low', 'Yes'], not_met: ['chip--critical', 'No'], unknown: ['chip--info', 'Unknown'] };
  function writeup(d) {
    const w = d.writeup;
    if (!w) return '';
    const list = (title, xs) => (xs && xs.length ? `<p class="text-sm" style="margin:8px 0 2px"><b>${esc(title)}</b></p>
      <ul class="text-sm" style="margin:0;padding-left:18px">${xs.map(x => `<li>${esc(x)}</li>`).join('')}</ul>` : '');
    const checks = ((d.startup_script || {}).checks || []).map(c => {
      const [chip, word] = STATE[c.state] || STATE.unknown;
      return `<li style="margin:3px 0"><span class="chip ${chip}">${word}</span> ${esc(c.label)}${c.detail ? ` <span class="text-muted">(${esc(c.detail)})</span>` : ''}</li>`;
    }).join('');
    const ips = d.ips && d.ips.hits ? table(['Signature', 'Destination', 'Ports', 'Times', 'Action', 'Firewall'],
      d.ips.hits.map(x => [x.signature, x.dest, (x.ports || []).join(', '), x.count, (x.actions || []).join(', '), (x.device || []).join(', ')])) : '';
    const links = ((w.advisories || []).filter(u => /^https:\/\//.test(u))).map(u =>
      `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(u)}</a>`).join(' · ');
    const good = (d.startup_script && d.startup_script.expected) || (d.ips && d.ips.scanner && d.ips.scan);
    return `<div class="panel" style="padding:10px 12px;margin-bottom:12px;border-left:4px solid ${good ? 'var(--severity-low)' : 'var(--severity-high)'}">
      <p style="margin:0 0 4px"><strong>${esc(w.verdict)}</strong></p>
      <p class="text-sm" style="margin:0">${esc(w.happened)}</p>
      ${list('Evidence', w.evidence)}${list('Doesn\'t fit', w.concerns)}${list('What we couldn\'t see', w.unseen)}${list('Check by hand', w.check_by_hand)}
      ${ips}${links ? `<p class="text-sm" style="margin:6px 0 0">Vendor advisory: ${links}</p>` : ''}
      ${checks ? `<details class="text-sm" style="margin-top:6px"><summary>Each check</summary><ul style="list-style:none;padding:0;margin:4px 0 0">${checks}</ul></details>` : ''}
      <p class="text-sm text-muted" style="margin:6px 0 0">Every line comes from read-only searches of your security tools' own events, not from AI or the alert's text.</p></div>`;
  }

  function mount(body, id, what = 'this alert') {
    let timer = null;
    const show = d => {
      clearTimeout(timer);
      if (!body.isConnected) return;   // the card was redrawn: stop polling
      if (d.status === 'running') {
        body.innerHTML = `<p class="text-sm">Searching Splunk around ${esc(what)}...</p>`;
        timer = setTimeout(poll, 3000);
        return;
      }
      if (d.status === 'done') body.innerHTML = result(d);
      else body.innerHTML = `${d.error ? `<p class="text-sm">${esc(d.error)}</p>` : ''}<p class="text-sm text-muted">Searches Splunk, read-only, around ${esc(what)}:
        who and where, what the tool saw, what ran on the host, and the sites that led there. Nothing is sent to an AI.</p>
        <button type="button" class="btn btn--primary btn--sm" data-inv-go>Investigate in Splunk</button>`;
      const go = body.querySelector('[data-inv-go]');
      if (go) go.addEventListener('click', start);
    };
    async function poll() {
      const r = await fetch(`${API}?id=${encodeURIComponent(id)}`, { headers: { Accept: 'application/json' } }).catch(() => null);
      show(r && r.ok ? await r.json() : { status: 'error', error: 'Could not read the investigation.' });
    }
    async function start() {
      const r = await fetch(API, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
                                   body: JSON.stringify({ id }) }).catch(() => null);
      const d = r ? await r.json().catch(() => ({})) : {};
      show(r && r.ok ? d : { status: 'error', error: typeof d.detail === 'string' ? d.detail : 'Could not start the investigation.' });
    }
    poll();
  }

  function render(a) {
    $('al-inv-panel').style.display = '';
    mount($('al-inv'), a.id);
  }

  window.AlertInvestigate = { render, mount };
})();
