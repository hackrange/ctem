// Cyber Incidents (api/routes/incidents.py): the incident list, and one incident in PICERL tabs where the response team logs
// tasks, notes, findings and evidence and attaches files, plus its activity log and after-action report. Every value
// shown goes through esc() (base.html). Nothing here acts on any system.
(() => {
  const API = '/api/v1/incidents';
  const PAGE = '/threat/incidents';
  const $ = id => document.getElementById(id);
  const PHASES = [['preparation', 'Preparation'], ['identification', 'Identification'], ['containment', 'Containment'],
    ['eradication', 'Eradication'], ['recovery', 'Recovery'], ['lessons', 'Lessons learned']];
  const HELP = {
    preparation: 'What was ready before this: playbooks, contacts, tooling, access. Note what was missing.',
    identification: 'What happened, how it was found, its scope and who and what it touched.',
    containment: 'What was done to stop it spreading: hosts isolated, accounts disabled, traffic blocked. A person decides and acts in the EDR or other tool; record it here.',
    eradication: 'Removing the cause: malware, persistence, compromised accounts, the vulnerability that let it in.',
    recovery: 'Bringing systems back and watching them: restores, re-enabled accounts, lifted containment, monitoring.',
    lessons: 'What worked, what did not, and what changes: detections, playbooks, training, tooling.',
  };
  const KINDS = [['task', 'Task'], ['note', 'Note'], ['finding', 'Finding'], ['evidence', 'Evidence']];
  const SEV = ['critical', 'high', 'medium', 'low'];
  const HUMAN = `<div class="ir-human" role="note"><strong>AI-suggested items need a person.</strong> Items marked AI-suggested were
    written by an AI model (LLM) from the hunt's evidence and can be wrong. Review each one and decide; open-ctem never contains
    a host or acts on any system. Do what you decide in the right tool, then record it here.</div>`;
  let inc = null;
  let tab = 'identification';

  async function call(url, opts = {}) {
    const headers = opts.body instanceof FormData ? { Accept: 'application/json' } : { 'Content-Type': 'application/json', Accept: 'application/json' };
    const res = await fetch(url, { headers, ...opts });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const d = data.detail;
      throw new Error(Array.isArray(d) ? d.map(x => x.msg).join('; ') : (d || `Request failed (${res.status})`));
    }
    return data;
  }
  const msg = (t, bad) => { const m = $('ir-msg'); m.hidden = !t; m.className = 'hunt-status' + (bad ? ' hunt-status--error' : ''); m.textContent = t || ''; };
  const when = v => v ? esc(new Date(v).toLocaleString()) : '';
  const sevChip = s => `<span class="chip chip--${esc(s)}">${esc(s)}</span>`;

  // ── The list ───────────────────────────────────────────────────────────────
  async function list() {
    $('ir-head-actions').innerHTML = '<button type="button" class="btn btn--primary" id="ir-new">Open an incident</button>';
    const d = await call(API);
    const rows = d.incidents || [];
    $('ir-root').innerHTML = `<div class="panel" id="ir-new-form" hidden></div><div class="panel" style="padding:0"><div style="overflow:auto">
      <table class="data-table"><thead><tr><th>Incident</th><th>Severity</th><th>Status</th><th>Phase</th><th>Open tasks</th><th>Opened</th></tr></thead>
      <tbody>${rows.length ? rows.map(i => `<tr><td><a class="dt-link" href="${PAGE}/${encodeURIComponent(i.id)}">${esc(i.title)}</a>${i.from ? ` <span class="chip">from ${i.from === 'alert' ? 'an alert' : 'a hunt'}</span>` : ''}</td>
        <td>${sevChip(i.severity)}</td><td>${esc(i.status)}</td><td>${esc((PHASES.find(p => p[0] === i.phase) || [])[1] || '')}</td>
        <td>${esc(i.open_tasks)}</td><td class="text-sm">${when(i.created_at)}<br><span class="text-muted">${esc(i.created_by)}</span></td></tr>`).join('')
        : '<tr><td colspan="6" class="text-sm text-muted">No incidents yet. Open one here or from a Threat Hunt result.</td></tr>'}</tbody></table></div></div>`;
    $('ir-new').addEventListener('click', () => newForm());
  }

  function newForm(from = {}) {
    const box = $('ir-new-form');
    box.hidden = false;
    box.innerHTML = `<h3 style="margin:0 0 8px">Open an incident</h3><div class="ir-add">
      <label class="text-sm">Title<input id="ir-n-title" class="form-input" maxlength="200" required></label>
      <label class="text-sm">Severity<select id="ir-n-sev" class="form-input">${SEV.map(s => `<option value="${s}"${s === 'medium' ? ' selected' : ''}>${s}</option>`).join('')}</select></label>
      <label class="text-sm">Summary (optional)<textarea id="ir-n-sum" class="form-input" maxlength="4000"></textarea></label>
      <div><button type="button" class="btn btn--primary btn--sm" id="ir-n-go">Open</button></div></div>`;
    $('ir-n-title').focus();
    $('ir-n-go').addEventListener('click', async () => {
      try {
        const r = await call(API, { method: 'POST', body: JSON.stringify({ title: $('ir-n-title').value.trim(), severity: $('ir-n-sev').value,
          summary: $('ir-n-sum').value.trim() || null, ...from }) });
        location.href = `${PAGE}/${encodeURIComponent(r.id)}`;
      } catch (e) { msg(e.message, true); }
    });
  }

  // ── One incident ───────────────────────────────────────────────────────────
  async function load(id) {
    inc = await call(`${API}/${encodeURIComponent(id)}`);
    if (!PHASES.some(p => p[0] === tab)) tab = inc.phase;
    draw();
  }

  function head() {
    $('ir-back').hidden = false;
    $('ir-title').textContent = inc.title;
    $('ir-sub').innerHTML = `${sevChip(inc.severity)} <span class="chip">${esc(inc.status)}</span> Opened ${when(inc.created_at)} by ${esc(inc.created_by)}`;
    $('ir-head-actions').innerHTML = `<a class="btn btn--ghost" href="${API}/${encodeURIComponent(inc.id)}/report/pdf" download>After-action report (PDF)</a>`;
  }

  function counts(phase) {
    const n = inc.entries.filter(e => e.phase === phase).length + inc.files.filter(f => f.phase === phase).length;
    return n ? `<span class="ir-count">${esc(n)}</span>` : '';
  }

  function draw() {
    head();
    const tabs = [['overview', 'Overview'], ...PHASES, ['activity', 'Activity']];
    $('ir-root').innerHTML = `<nav class="page-tabs" role="tablist" aria-label="Incident phases">${tabs.map(([k, l]) =>
      `<button type="button" role="tab" class="page-tabs__tab${k === tab ? ' is-active' : ''}" aria-selected="${k === tab}" data-tab="${k}">${esc(l)}${PHASES.some(p => p[0] === k) ? counts(k) : ''}${k === inc.phase ? ' &#9679;' : ''}</button>`).join('')}</nav>
      <div id="ir-pane"></div>`;
    $('ir-pane').innerHTML = tab === 'overview' ? overview() : tab === 'activity' ? activity() : phase(tab);
  }

  function overview() {
    const h = inc.origin || {};
    const al = h.alert || null;
    const inv = h.investigation || {};
    const imp = inv.impact || {};
    return `<div class="panel"><h3 style="margin:0 0 8px">Incident</h3><div class="ir-add">
        <label class="text-sm">Title<input id="ir-e-title" class="form-input" maxlength="200" value="${esc(inc.title)}"></label>
        <label class="text-sm">Summary<textarea id="ir-e-sum" class="form-input" maxlength="4000">${esc(inc.summary || '')}</textarea></label>
        <div style="display:flex;gap:10px;flex-wrap:wrap">
          <label class="text-sm">Severity<select id="ir-e-sev" class="form-input">${SEV.map(s => `<option value="${s}"${s === inc.severity ? ' selected' : ''}>${s}</option>`).join('')}</select></label>
          <label class="text-sm">Current phase<select id="ir-e-phase" class="form-input">${PHASES.map(([k, l]) => `<option value="${k}"${k === inc.phase ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select></label>
          <label class="text-sm">Status<select id="ir-e-status" class="form-input"><option value="open"${inc.status === 'open' ? ' selected' : ''}>Open</option><option value="closed"${inc.status === 'closed' ? ' selected' : ''}>Closed</option></select></label>
        </div><div><button type="button" class="btn btn--primary btn--sm" data-act="save-inc">Save</button></div></div></div>
      ${al ? `<div class="panel"><h3 style="margin:0 0 8px">From the Cyber Threats alert</h3><p><a class="dt-link" href="/threat/alert?id=${encodeURIComponent(al.id)}">${esc(al.title)}</a></p>
        <p class="text-sm">${esc(al.source)} &middot; ${esc(al.severity)} &middot; ${esc(al.hostname || 'no host')} &middot; ${when(al.detected_at)}${al.technique_id ? ` &middot; ${esc(al.technique_id)} ${esc(al.technique || '')}` : ''}</p></div>` : ''}
      ${h.question ? `<div class="panel"><h3 style="margin:0 0 8px">From the threat hunt</h3>
        <p class="text-sm"><strong>Question:</strong> ${esc(h.question)}</p>${h.summary ? `<p>${esc(h.summary)}</p>` : ''}
        ${inv.verdict ? `<p class="text-sm"><strong>Verdict (AI):</strong> ${esc(inv.verdict)}${imp.severity ? `, severity ${esc(imp.severity)}` : ''}${imp.outcome ? `, ${esc(imp.outcome)}` : ''}</p>` : ''}
        ${imp.summary ? `<p class="text-sm"><strong>Impact (AI):</strong> ${esc(imp.summary)}</p>` : ''}
        ${(imp.hosts || []).length ? `<p class="text-sm"><strong>Affected hosts:</strong> ${imp.hosts.map(esc).join(', ')}</p>` : ''}
        ${(imp.users || []).length ? `<p class="text-sm"><strong>Affected accounts:</strong> ${imp.users.map(esc).join(', ')}</p>` : ''}
        ${(h.clues || []).length ? `<p class="text-sm"><strong>Indicators:</strong> ${h.clues.map(c => `${esc(c.kind)}: <code>${esc(c.value)}</code>`).join(', ')}</p>` : ''}
        ${(h.issues || []).map(i => `<p class="text-sm"><strong>${esc(i.title)}</strong> (${esc(i.severity)}): ${esc(i.what_happened || '')}</p>`).join('')}</div>` : ''}
      <div class="panel"><h3 style="margin:0 0 8px">Progress</h3>${PHASES.map(([k, l]) => {
        const ts = inc.entries.filter(e => e.phase === k && e.kind === 'task');
        const done = ts.filter(t => t.state !== 'open').length;
        return `<p class="text-sm"><a href="#" class="dt-link" data-tab="${k}">${esc(l)}</a>: ${esc(done)} of ${esc(ts.length)} tasks closed</p>`;
      }).join('')}</div>`;
  }

  function entry(e) {
    const task = e.kind === 'task';
    return `<div class="ir-entry${task && e.state !== 'open' ? ' ir-entry--done' : ''}" data-entry="${esc(e.id)}">
      <div class="ir-entry__head">${task ? `<input type="checkbox" data-act="toggle" aria-label="Done"${e.state === 'done' ? ' checked' : ''}>` : ''}
        <span class="chip">${esc((KINDS.find(k => k[0] === e.kind) || [])[1] || e.kind)}</span>
        ${e.ai_suggested ? '<span class="chip chip--high" title="Written by an AI model: a person must review and decide">AI-suggested</span>' : ''}
        ${task && e.state !== 'open' ? `<span>${esc(e.state)} by ${esc(e.done_by)} ${when(e.done_at)}</span>` : ''}
        <span style="flex:1"></span><span>${esc(e.author)} &middot; ${when(e.created_at)}</span>
        ${task && e.state === 'open' ? '<button type="button" class="btn btn--ghost btn--sm" data-act="skip">Not needed</button>' : ''}
        <select class="form-input" data-act="move" aria-label="Move to phase" style="width:auto;padding:2px 4px;font-size:.78rem">${PHASES.map(([k, l]) => `<option value="${k}"${k === e.phase ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select>
        <button type="button" class="btn btn--ghost btn--sm" data-act="edit">Edit</button>
        <button type="button" class="btn btn--ghost btn--sm" data-act="remove">Remove</button></div>
      <div class="ir-text">${esc(e.text)}</div></div>`;
  }

  function phase(k) {
    const mine = inc.entries.filter(e => e.phase === k);
    const files = inc.files.filter(f => f.phase === k);
    const order = { task: 0, finding: 1, evidence: 2, note: 3 };
    mine.sort((a, b) => (order[a.kind] - order[b.kind]) || (a.state === 'open' ? -1 : 1) - (b.state === 'open' ? -1 : 1));
    return `<div class="panel"><p class="text-sm text-muted" style="margin-top:0">${esc(HELP[k])}</p>
      ${mine.some(e => e.ai_suggested) ? HUMAN : ''}
      ${mine.length ? mine.map(entry).join('') : '<p class="text-sm text-muted">Nothing logged in this phase yet.</p>'}
      <div class="ir-add"><div style="display:flex;gap:8px;align-items:center"><select id="ir-a-kind" class="form-input" style="width:auto">${KINDS.map(([v, l]) => `<option value="${v}">${esc(l)}</option>`).join('')}</select>
        <span class="text-sm text-muted">Log what you found, decided or did</span></div>
        <textarea id="ir-a-text" class="form-input" maxlength="4000" aria-label="What to log"></textarea>
        <div><button type="button" class="btn btn--primary btn--sm" data-act="add">Add</button></div></div></div>
      <div class="panel"><h3 style="margin:0 0 8px">Files</h3>
      ${files.length ? `<table class="data-table"><thead><tr><th>File</th><th>Note</th><th>SHA-256</th><th>Added</th><th></th></tr></thead><tbody>${files.map(f => `<tr data-file="${esc(f.id)}">
        <td><a class="dt-link" href="${API}/${encodeURIComponent(inc.id)}/files/${encodeURIComponent(f.id)}" download>${esc(f.name)}</a> <span class="text-sm text-muted">${esc(Math.ceil(f.size / 1024))} KB</span></td>
        <td class="text-sm">${esc(f.note || '')}</td><td class="text-sm text-mono" style="overflow-wrap:anywhere">${esc(f.sha256)}</td>
        <td class="text-sm">${esc(f.author)}<br>${when(f.created_at)}</td><td><button type="button" class="btn btn--ghost btn--sm" data-act="rmfile">Remove</button></td></tr>`).join('')}</tbody></table>` : '<p class="text-sm text-muted">No files in this phase.</p>'}
      <div class="ir-add"><input type="file" id="ir-f-file" accept=".pdf,.png,.jpg,.jpeg,.docx,.xlsx,.pptx,.txt,.csv,.log,.json,.md">
        <input id="ir-f-note" class="form-input" maxlength="1000" placeholder="What it is (optional)">
        <div><button type="button" class="btn btn--ghost btn--sm" data-act="upload">Attach</button> <span class="text-sm text-muted">PDF, images, Office files or text, up to 8 MB. Files are always downloaded, never opened here.</span></div></div></div>`;
  }

  function activity() {
    return `<div class="panel" style="padding:0"><table class="data-table"><thead><tr><th>When</th><th>Who</th><th>What</th><th>Detail</th></tr></thead>
      <tbody>${(inc.activity || []).map(a => `<tr><td class="text-sm">${when(a.when)}</td><td>${esc(a.who)}</td><td>${esc(a.action)}</td><td class="text-sm">${esc(a.detail || '')}</td></tr>`).join('')
        || '<tr><td colspan="4" class="text-sm text-muted">No activity yet.</td></tr>'}</tbody></table></div>`;
  }

  async function act(t, ev) {
    const base = `${API}/${encodeURIComponent(inc.id)}`;
    const row = t.closest('[data-entry]');
    const eid = row && row.dataset.entry;
    const put = body => call(`${base}/entries/${encodeURIComponent(eid)}`, { method: 'PATCH', body: JSON.stringify(body) });
    switch (t.dataset.act) {
      case 'add': {
        const text = $('ir-a-text').value.trim();
        if (!text) return;
        await call(`${base}/entries`, { method: 'POST', body: JSON.stringify({ phase: tab, kind: $('ir-a-kind').value, text }) });
        break;
      }
      case 'toggle': await put({ state: t.checked ? 'done' : 'open' }); break;
      case 'skip': await put({ state: 'skipped' }); break;
      case 'move': if (ev.type !== 'change') return; await put({ phase: t.value }); break;
      case 'edit': {
        const e = inc.entries.find(x => x.id === eid);
        const text = prompt('Edit', e ? e.text : '');
        if (text === null || !text.trim()) return;
        await put({ text: text.trim() });
        break;
      }
      case 'remove': if (!confirm('Remove this entry? The activity log keeps a record that it was removed.')) return;
        await call(`${base}/entries/${encodeURIComponent(eid)}`, { method: 'DELETE' }); break;
      case 'rmfile': if (!confirm('Remove this file?')) return;
        await call(`${base}/files/${encodeURIComponent(t.closest('[data-file]').dataset.file)}`, { method: 'DELETE' }); break;
      case 'upload': {
        const f = $('ir-f-file').files[0];
        if (!f) return;
        const fd = new FormData();
        fd.append('phase', tab);
        fd.append('note', $('ir-f-note').value.trim());
        fd.append('file', f);
        await call(`${base}/files`, { method: 'POST', body: fd });
        break;
      }
      case 'save-inc':
        await call(base, { method: 'PATCH', body: JSON.stringify({ title: $('ir-e-title').value.trim(), summary: $('ir-e-sum').value.trim(),
          severity: $('ir-e-sev').value, phase: $('ir-e-phase').value, status: $('ir-e-status').value }) });
        msg('Saved.');
        break;
      default: return;
    }
    await load(inc.id);
  }

  function wire() {
    const root = $('ir-root');
    root.addEventListener('click', ev => {
      const tb = ev.target.closest('[data-tab]');
      if (tb && inc) { ev.preventDefault(); tab = tb.dataset.tab; history.replaceState(null, '', `#${tab}`); draw(); return; }
      const t = ev.target.closest('[data-act]');
      if (t && inc && t.tagName !== 'SELECT') act(t, ev).catch(e => msg(e.message, true));
    });
    root.addEventListener('change', ev => {
      const t = ev.target.closest('[data-act="move"]');
      if (t && inc) act(t, ev).catch(e => msg(e.message, true));
    });
  }

  async function start() {
    wire();
    const id = (location.pathname.match(/^\/threat\/incidents\/([0-9a-f-]{36})$/) || [])[1];
    const hash = location.hash.slice(1);
    if (['overview', 'activity', ...PHASES.map(p => p[0])].includes(hash)) tab = hash;
    try {
      if (id) await load(id);
      else {
        await list();
        // "Make a Cyber Incident" from a hunt, one of its findings, or a Cyber Threats alert: the server checks each one
        const qs = new URLSearchParams(location.search);
        const from = {};
        if (/^[0-9a-f-]{36}$/.test(qs.get('hunt') || '')) from.hunt = qs.get('hunt');
        if (from.hunt && /^\d{1,2}$/.test(qs.get('issue') || '')) from.issue = Number(qs.get('issue'));
        if (/^threat_alert_[^#\s]{1,280}(#\d{1,4})?$/.test(qs.get('alert') || '')) from.alert = qs.get('alert');
        if (Object.keys(from).length) {
          newForm(from);
          $('ir-n-title').value = (qs.get('title') || '').slice(0, 200);
          if (qs.get('severity') && SEV.includes(qs.get('severity'))) $('ir-n-sev').value = qs.get('severity');
        }
      }
    } catch (e) { msg(e.message, true); $('ir-root').innerHTML = ''; }
  }
  start();
})();
