// Cyber Threats > alert: a rule for alerts like it (the allow list): accept (no more hunt, hourly-check or SIEM findings),
// suppress (that, and hidden from the list) or change their severity. The detection is this alert's name or the same name
// from any address or host, narrowed by whatever the person keeps (host, address, process, parent process, file, hash), with a reason and an
// end date. Rules in api/core/alert_allow.py; everything goes through esc().
(() => {
  const $ = id => document.getElementById(id);
  const call = async (url, opts) => {
    const r = await fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json', 'Content-Type': 'application/json' }, ...opts });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(refusal(d.detail));
    return d;
  };
  // A field check comes back as a list: say which field and why, in the form's own words
  const FIELD = { reason: 'Reason', expires_on: 'End date', title: 'Detection', hostname: 'Host', conditions: 'Conditions',
    set_severity: 'Severity', remote_ip: 'Address', process: 'Process', parent: 'Parent process', file: 'File', sha256: 'Hash' };
  const refusal = detail => {
    if (typeof detail === 'string') return detail;
    if (!Array.isArray(detail) || !detail.length) return 'The server refused that.';
    return detail.slice(0, 4).map(e => {
      const key = [...(e && e.loc) || []].reverse().find(k => typeof k === 'string' && k !== 'body');
      const msg = String((e && e.msg) || 'is not valid').replace(/^Value error, /, '')
        .replace(/^String should have at least (\d+) characters?$/, 'write at least $1 characters')
        .replace(/^String should match pattern .*$/, "can't contain < or > or control characters")
        .replace(/^Input should be a valid date.*$/, 'pick a date');
      return key && FIELD[key] ? `${FIELD[key]}: ${msg}` : msg;
    }).join('. ');
  };
  const inDays = n => new Date(Date.now() + n * 864e5).toISOString().slice(0, 10);

  function shown(e) {
    const scope = [['host', e.hostname], ['address', e.remote_ip], ['process', e.process], ['parent process', e.parent], ['file', e.file], ['hash', e.sha256]].filter(x => x[1]);
    (e.conditions || []).forEach(c => scope.push([c.field.replace('_', ' '), (c.values || []).join(', '),
      { contains: 'contains', in_network: 'is in', one_of: 'is one of' }[c.test] || 'is']));
    const act = e.action || 'accept';
    const label = { accept: 'Accepted', suppress: 'Suppressed', severity: `Severity set to ${e.set_severity}` }[act] || 'Accepted';
    const effect = { accept: 'It raises no hunt, hourly-check or SIEM findings; the alert itself stays in the list.',
                     suppress: 'It raises no hunt, hourly-check or SIEM findings and is hidden from the list (see Suppressed).',
                     severity: 'It stays in the list at this severity; the tool\'s own severity is shown beside it.' }[act] || '';
    $('al-allow').innerHTML = `<p style="margin:0 0 6px"><span class="chip chip--low">${esc(label)}</span>
        by ${esc(e.created_by)} until ${esc(new Date(e.expires_at).toLocaleDateString())}: ${esc(e.reason)}</p>
      <p class="text-sm text-muted" style="margin:0 0 8px">Matches <span class="text-mono">${esc(e.title)}</span>${scope.length ? ` when ${scope.map(([k, v, verb]) => `${esc(k)} ${esc(verb || 'is')} ${esc(v)}`).join(', ')}` : ' anywhere'}.
        ${esc(effect)} Matched ${esc(e.hits)} time${e.hits === 1 ? '' : 's'}.</p>
      <button type="button" class="btn btn--ghost btn--sm" id="al-allow-off">Turn this rule off</button>`;
    $('al-allow-off').addEventListener('click', async () => {
      try { await call(`/api/v1/threat/allow/${encodeURIComponent(e.id)}`, { method: 'PUT', body: JSON.stringify({ enabled: false }) }); location.reload(); }
      catch (err) { $('al-allow').insertAdjacentHTML('beforeend', `<p class="text-sm" style="color:var(--severity-critical)">${esc(err.message)}</p>`); }
    });
  }

  async function form(a) {
    let s;
    try { s = await call(`/api/v1/threat/allow/suggest?id=${encodeURIComponent(a.id)}`); } catch (e) { return; }
    const opt = (k, label, v, on) => (v ? `<label class="text-sm" style="display:flex;gap:6px;align-items:flex-start;overflow-wrap:anywhere">
        <input type="checkbox" data-k="${esc(k)}" data-v="${esc(v)}"${on ? ' checked' : ''}> <span>Only when the ${esc(label)} is <span class="text-mono">${esc(v)}</span></span></label>` : '');
    const radio = (name, v, text, on) => `<label class="text-sm" style="display:flex;gap:6px;align-items:flex-start;overflow-wrap:anywhere">
        <input type="radio" name="${esc(name)}" value="${esc(v)}"${on ? ' checked' : ''}> <span>${text}</span></label>`;
    const sevs = ['critical', 'high', 'medium', 'low', 'informational'];
    $('al-allow').innerHTML = `<p class="text-sm text-muted" style="margin:0 0 8px">Make a rule for this alert and every future alert that matches it. Untick the host to cover the same detection on every host (admins only). The alerts stay in CTEM and in ${esc(s.source || 'the tool')}.</p>
      <div style="display:grid;gap:6px;margin-bottom:10px">
        <b class="text-sm">Detection</b>
        ${s.template ? radio('al-det', 'template', `This detection from any address or host: <span class="text-mono">${esc(s.template)}</span>`, true) : ''}
        ${radio('al-det', 'title', `Exactly this alert's name: <span class="text-mono">${esc(s.title)}</span>`, !s.template)}
        <b class="text-sm" style="margin-top:4px">Where</b>
        ${opt('hostname', 'host', s.hostname, true)}
        ${(s.addresses || []).length ? radio('al-ip', '', 'From any address', false) + s.addresses.map((ip, i) => radio('al-ip', ip, `Only from <span class="text-mono">${esc(ip)}</span>`, i === 0)).join('') : ''}
        <b class="text-sm" style="margin-top:4px">Conditions <span class="text-muted" style="font-weight:400">(all must match; read from what the tool recorded, never the description)</span></b>
        <div id="al-conds" style="display:grid;gap:4px"></div>
        <div id="al-suggest" style="display:flex;gap:4px;flex-wrap:wrap"></div>
        <div><button type="button" class="btn btn--ghost btn--sm" id="al-cond-add">Add a condition</button></div>
        <div id="al-preview" class="text-sm" role="status" style="border-left:3px solid var(--border);padding:4px 8px"></div>
        <b class="text-sm" style="margin-top:4px">What to do</b>
        ${radio('al-act', 'accept', 'Accept: keep it in the list, but it raises no hunt, hourly-check or SIEM findings', false)}
        ${radio('al-act', 'suppress', 'Suppress: also hide it from the list (it stays under Suppressed)', true)}
        ${radio('al-act', 'severity', `Change its severity to <select id="al-allow-sev" class="form-input" style="width:auto;display:inline-block;padding:2px 6px">${sevs.map(v => `<option value="${v}"${v === 'informational' ? ' selected' : ''}>${v}</option>`).join('')}</select> for this alert and every one like it from now on (it learns: new ones arrive at this severity), and keep them in the list`, false)}
      </div>
      <label class="text-sm">Why (at least 10 characters)
        <textarea id="al-allow-reason" class="form-input" rows="2" maxlength="1000" style="margin-top:4px" placeholder="For example: this server is open to the internet, so scans from bad addresses are expected"></textarea></label>
      <div style="display:flex;gap:10px;align-items:end;flex-wrap:wrap;margin-top:8px">
        <label class="text-sm">Until<input id="al-allow-until" class="form-input" type="date" value="${inDays(['critical', 'high'].includes(a.severity) ? 30 : 90)}" min="${inDays(1)}" max="${inDays(Number(s.max_days) || 366)}" style="margin-top:4px"></label>
        <button type="button" class="btn btn--primary btn--sm" id="al-allow-save">Save rule</button>
        <span id="al-allow-msg" class="text-sm"></span></div>`;
    const picked = name => { const el = $('al-allow').querySelector(`input[name="${name}"]:checked`); return el ? el.value : null; };
    const fields = s.fields || {}, tests = s.tests || {}, facts = s.facts || {};
    const testFor = f => (fields[f] ? fields[f].tests[0] : 'is');
    function addRow(field, value, test) {
      const f = fields[field] ? field : Object.keys(fields)[0];
      const div = document.createElement('div');
      div.className = 'al-cond';
      div.style.cssText = 'display:flex;gap:4px;align-items:center;flex-wrap:wrap';
      div.innerHTML = `<select class="form-input al-cf" style="width:auto;padding:2px 6px" aria-label="Field">${Object.entries(fields).map(([k, v]) =>
          `<option value="${esc(k)}"${k === f ? ' selected' : ''}>${esc(v.label)}</option>`).join('')}</select>
        <select class="form-input al-ct" style="width:auto;padding:2px 6px" aria-label="Test"></select>
        <input class="form-input al-cv" style="flex:1 1 220px;padding:2px 6px" maxlength="2000" aria-label="Value" placeholder="value (for 'is one of', separate with commas)">
        <button type="button" class="btn btn--ghost btn--sm al-cx" aria-label="Remove this condition">&times;</button>`;
      const tsel = div.querySelector('.al-ct');
      const fillTests = keep => {
        const ok = fields[div.querySelector('.al-cf').value].tests;
        tsel.innerHTML = ok.map(t => `<option value="${esc(t)}"${t === keep ? ' selected' : ''}>${esc(tests[t] || t)}</option>`).join('');
      };
      fillTests(test || testFor(f));
      div.querySelector('.al-cv').value = value || '';
      div.querySelector('.al-cf').addEventListener('change', () => { fillTests(); later(); });
      div.querySelector('.al-cx').addEventListener('click', () => { div.remove(); later(); });
      div.addEventListener('input', later);
      div.addEventListener('change', later);
      $('al-conds').appendChild(div);
    }
    const conditions = () => [...$('al-conds').querySelectorAll('.al-cond')].map(d => {
      const test = d.querySelector('.al-ct').value, raw = d.querySelector('.al-cv').value.trim();
      return { field: d.querySelector('.al-cf').value, test, values: test === 'one_of' ? raw.split(',').map(x => x.trim()).filter(Boolean) : [raw] };
    }).filter(c => c.values.length && c.values[0]);
    // Prefill: the program as before (process and parent; the file when there is one); offer the rest as one-click additions
    ['process', 'parent', 'file'].forEach(k => { if (facts[k]) addRow(k, k === 'file' ? facts[k].slice(0, 200) : facts[k], k === 'file' ? 'contains' : 'is'); });
    const offer = ['source_ip', 'dest_ip', 'source_host', 'dest_host', 'user', 'sha256', 'command_line', 'url'].filter(k => facts[k] && fields[k]);
    $('al-suggest').innerHTML = offer.map(k => `<button type="button" class="btn btn--ghost btn--sm" data-add="${esc(k)}">+ ${esc(fields[k].label)}: <span class="text-mono">${esc(String(facts[k]).slice(0, 60))}</span></button>`).join('');
    $('al-suggest').addEventListener('click', ev => {
      const b = ev.target.closest('button[data-add]');
      if (!b) return;
      const k = b.dataset.add;
      const long = k === 'command_line' || k === 'url';
      addRow(k, long ? String(facts[k]).slice(0, 120) : facts[k], long ? 'contains' : 'is');
      b.remove();
      later();
    });
    $('al-cond-add').addEventListener('click', () => { addRow(Object.keys(fields)[0], ''); });
    function body() {
      const out = { title: picked('al-det') === 'template' && s.template ? s.template : s.title, source: s.source || null };
      const ip = picked('al-ip');
      if (ip) {   // one address: it stays in the detection's name, where it stood
        out.remote_ip = ip;
        if (out.title !== s.title && s.keep && s.keep[ip]) out.title = s.keep[ip];
      }
      $('al-allow').querySelectorAll('input[data-k]').forEach(c => { if (c.checked) out[c.dataset.k] = c.dataset.v; });
      const conds = conditions();
      if (conds.length) out.conditions = conds;
      return out;
    }
    let timer = null, seq = 0;
    function later() { clearTimeout(timer); timer = setTimeout(preview, 400); }
    async function preview() {
      const mine = ++seq;
      $('al-preview').textContent = 'Checking which alerts this rule would cover...';
      try {
        const p = await call('/api/v1/threat/allow/preview', { method: 'POST', body: JSON.stringify(body()) });
        if (mine !== seq) return;
        const list = p.alerts.map(x => `<li><a href="/threat/alert?id=${encodeURIComponent(x.id)}" target="_blank" rel="noopener">${esc(x.title)}</a>
          <span class="text-muted">${esc(x.hostname || '')} &middot; ${esc(x.severity || '')} &middot; ${esc((x.detected_at || '').slice(0, 10))}</span></li>`).join('');
        $('al-preview').innerHTML = `<b>Covers ${esc(p.count)} alert${p.count === 1 ? '' : 's'} on ${esc(p.hosts)} host${p.hosts === 1 ? '' : 's'} in the last ${esc(p.days)} days.</b>
          ${p.count > p.alerts.length ? `<span class="text-muted">The newest ${esc(p.alerts.length)}:</span>` : ''}
          ${list ? `<ul style="margin:4px 0 0 18px;max-height:180px;overflow:auto">${list}</ul>` : ''}`;
      } catch (e) {
        if (mine === seq) $('al-preview').textContent = e.message;
      }
    }
    $('al-allow').addEventListener('change', ev => { if (ev.target.closest('input[name="al-det"], input[name="al-ip"], input[data-k]')) later(); });
    preview();
    $('al-allow-save').addEventListener('click', async () => {
      const act = picked('al-act') || 'accept';
      const out = { ...body(), action: act, reason: $('al-allow-reason').value.trim(), expires_on: $('al-allow-until').value };
      if (act === 'severity') out.set_severity = $('al-allow-sev').value;
      const missing = out.reason.length < 10 ? 'Reason: write at least 10 characters, so the audit trail says why.'
        : !out.expires_on ? 'End date: pick a date.' : '';
      if (missing) { $('al-allow-msg').textContent = missing; $('al-allow-msg').style.color = 'var(--severity-critical)'; return; }
      try { await call('/api/v1/threat/allow', { method: 'POST', body: JSON.stringify(out) }); location.reload(); }
      catch (err) { $('al-allow-msg').textContent = err.message; $('al-allow-msg').style.color = 'var(--severity-critical)'; }
    });
  }

  function render(a) {
    if (!a.title) return;
    $('al-allow-panel').style.display = '';
    if (a.accepted_by) shown(a.accepted_by);
    else $('al-allow').innerHTML = '<button type="button" class="btn btn--ghost btn--sm" id="al-allow-start">Make a rule for alerts like this…</button>';
    const start = $('al-allow-start');
    if (start) start.addEventListener('click', () => form(a));
  }

  window.AlertAllow = { render };
})();
