// Identity: click a row for its detail. An identity opens its own page (/identity/person); an ITDR alert, a posture
// finding or an app opens in a panel here (GET /api/v1/identity/threats/{id}, /posture/{id}, /saas-apps/{id}); an alert can be
// triaged from its panel. Everything goes through esc().
(() => {
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const when = s => (s ? new Date(s).toLocaleString() : '--');
  const ID = /^[0-9a-f-]{36}$/i;
  const box = document.createElement('div');
  box.className = 'modal-overlay';
  box.style.display = 'none';
  box.setAttribute('role', 'dialog');
  box.setAttribute('aria-modal', 'true');
  box.innerHTML = `<div class="modal-box" style="max-width:720px"><div class="modal-header"><h2 class="modal-title" id="idd-title"></h2>
    <button type="button" class="modal-close" aria-label="Close">&times;</button></div><div class="modal-body" id="idd-body"></div></div>`;
  document.body.appendChild(box);
  const title = box.querySelector('#idd-title'), body = box.querySelector('#idd-body');
  const close = () => { box.style.display = 'none'; };
  box.addEventListener('click', e => { if (e.target === box || e.target.closest('.modal-close')) close(); });
  document.addEventListener('keydown', e => { if (e.key === 'Escape') close(); });

  const grid = rows => `<dl style="display:grid;grid-template-columns:170px 1fr;gap:6px 14px;font-size:.86rem;margin:0 0 12px">${rows
    .filter(([, v]) => v !== null && v !== undefined && v !== '' && !(Array.isArray(v) && !v.length))
    .map(([k, v]) => `<dt class="text-muted">${esc(k)}</dt><dd style="margin:0;overflow-wrap:anywhere">${v}</dd>`).join('')}</dl>`;
  const person = (p, masked, identityId) => {
    const name = p ? `<b>${esc(p.name)}</b> &middot; ${esc(p.email || '')}` : esc(masked || '--');
    return identityId ? `${name} <a class="dt-link" href="/identity/person?id=${encodeURIComponent(identityId)}">Open identity &rsaquo;</a>` : name;
  };

  function posture(f) {
    title.textContent = f.title || 'Posture finding';
    body.innerHTML = grid([
      ['Severity', esc(f.severity)], ['Type', esc((f.finding_type || '').replace(/_/g, ' '))], ['Source', esc(f.source)],
      ['App', esc(f.app_name)], ['Identity', f.person || f.user_display ? person(f.person, f.user_display, f.identity_id) : ''],
      ['Affected', esc(f.affected_count)], ['Detected', esc(when(f.detected_at))],
      ['Status', f.is_resolved ? `Resolved ${esc(when(f.resolved_at))}` : 'Open'], ['Reference', `<code>${esc(f.external_id)}</code>`],
    ]) + (f.description ? `<div class="ud-h" style="font-size:.78rem;text-transform:uppercase;color:var(--text-muted);font-weight:700;margin:12px 0 6px">What was found</div>
      <p style="white-space:pre-wrap;overflow-wrap:anywhere;font-size:.88rem;margin:0">${esc(f.description)}</p>` : '');
  }

  function scopes(o) {
    if (!o) return '';
    if (Array.isArray(o)) return o.map(x => `<code style="margin:0 4px 4px 0;display:inline-block">${esc(typeof x === 'object' ? JSON.stringify(x) : x)}</code>`).join('');
    return Object.entries(o).filter(([, v]) => v !== null && v !== '' && !(Array.isArray(v) && !v.length))
      .map(([k, v]) => `<div><span class="text-muted">${esc(k.replace(/_/g, ' '))}:</span> ${Array.isArray(v) ? v.map(x => `<code>${esc(typeof x === 'object' ? JSON.stringify(x) : x)}</code>`).join(' ') : esc(typeof v === 'object' ? JSON.stringify(v) : v)}</div>`).join('');
  }

  function app(a) {
    title.textContent = a.app_name || 'App';
    body.innerHTML = grid([
      ['Kind', esc(a.source === 'grip_ai_agent' ? 'AI agent' : a.source === 'grip_extension' ? 'Browser extension' : a.is_shadow_ai ? 'AI app' : 'SaaS app')],
      ['Vendor / domain', esc(a.vendor)], ['Category', esc(a.app_category)], ['Risk', `${esc(a.risk_level)}${a.risk_score != null ? ` (${esc(Math.round(a.risk_score))})` : ''}`],
      ['Users', esc(a.user_count)], ['Sanctioned', a.is_sanctioned ? 'Yes' : 'No'], ['Source', esc(a.source)],
      ['First seen by CTEM', esc(when(a.first_seen))], ['Last used', esc(when(a.last_seen))],
      ['OAuth scopes', scopes(a.oauth_scopes)], ['Data and details', scopes(a.data_access)],
    ]);
  }

  // An ITDR alert: where it came from, what the identity provider decided and why, how often it repeated, and who
  function threat(t) {
    title.textContent = t.title || 'ITDR alert';
    const d = t.details || {}, L = t.labels || {};
    const repeats = t.count > 1 ? `${esc(t.count)} times, ${esc(when(t.detected_at))} to ${esc(when(d.last_seen))}` : esc(when(t.detected_at));
    body.innerHTML = grid([
      ['Severity', esc(t.severity)], ['Type', esc((t.threat_type || '').replace(/_/g, ' '))], ['Source', esc(t.source)],
      ['App', esc(t.app_name)], ['Identity', t.person || t.user_display ? person(t.person, t.user_display, t.identity_id)
        : '<span class="text-muted">None: the request was stopped before anyone signed in</span>'],
      ['Source IP', t.source_ip ? `<code>${esc(t.source_ip)}</code>` : ''], ['Country', esc(t.country)],
      ['Outcome', esc(d.outcome)], ...['reason', 'risk', 'asOrg', 'isProxy', 'zone', 'eventType', 'severity'].map(k => [L[k] || k, esc(d[k])]),
      ['Seen', repeats], ['MITRE', t.mitre_technique_id ? `<code>${esc(t.mitre_technique_id)}</code>` : ''],
      ['Status', esc(t.status)], ['User agent', d.userAgent ? `<span class="text-sm">${esc(d.userAgent)}</span>` : ''],
    ]) + whereView(t.where) + (t.description ? `<p style="white-space:pre-wrap;overflow-wrap:anywhere;font-size:.88rem;margin:0">${esc(t.description)}</p>` : '')
      + triagePanel(t);
  }

  // A brute-force sign-in: what was attacked, where it succeeded from, and the failed tries before it
  function whereView(w) {
    if (!w || !Object.keys(w).length) return '';
    const failed = (w.failed_from || []).map(f => `<li><code>${esc(f.ip)}</code>${f.location ? ` ${esc(f.location)}` : ''}${f.attempts > 1 ? ` (${esc(f.attempts)} tries)` : ''}</li>`).join('');
    return `<h4 style="margin:14px 0 6px;font-size:.9rem">Where it happened</h4>` + grid([
      ['Assessment', esc(w.assessment)], ['Target', esc(w.target)], ['Apps opened right after', esc((w.apps_after || []).join(', '))],
      ['Succeeded from', w.source_ip ? `<code>${esc(w.source_ip)}</code>${w.location ? ` ${esc(w.location)}` : ''}` : esc(w.location)],
      ['Device', esc(w.device)], ['Succeeded at', w.success_at ? esc(when(w.success_at)) : ''],
      ['Failed tries', w.failures ? `${esc(w.failures)}${w.first_failure ? `, from ${esc(when(w.first_failure))}` : ''}` : ''],
      ['Why they failed', esc((w.failure_reasons || []).join('; '))],
    ]) + (failed ? `<p class="text-sm" style="margin:6px 0 2px">Failed tries came from:</p><ul class="text-sm" style="margin:0 0 8px">${failed}</ul>` : '');
  }

  // Triage: resolve, false positive (a note says why) or reopen; POST /api/v1/identity/threats/{id}/triage
  const STATUS = { resolved: 'Resolved', false_positive: 'False positive', active: 'Reopened' };
  function triagePanel(t) {
    const tr = t.triage, isOpen = t.status === 'active' || t.status === 'investigating';
    const was = tr ? `<p class="text-sm" style="margin:0 0 8px">${esc(STATUS[tr.status] || tr.status)} by ${esc(tr.by)}, ${esc(when(tr.at))}${
      tr.note ? `: <span style="white-space:pre-wrap;overflow-wrap:anywhere">${esc(tr.note)}</span>` : ''}</p>`
      : t.expired ? '<p class="text-sm text-muted" style="margin:0 0 8px">Closed on its own: no new event in 30 days.</p>' : '';
    const btns = isOpen
      ? '<button type="button" class="btn btn--sm" data-triage="resolved">Resolve</button> <button type="button" class="btn btn--ghost btn--sm" data-triage="false_positive">False positive</button>'
      : '<button type="button" class="btn btn--ghost btn--sm" data-triage="active">Reopen</button>';
    return `<div id="idd-triage" data-id="${esc(t.id)}" style="margin-top:14px;border-top:1px solid var(--border);padding-top:10px">${was}
      <textarea id="idd-note" class="form-control" rows="2" maxlength="1000" placeholder="Note (required for a false positive)" style="width:100%;margin-bottom:8px"></textarea>
      <div style="display:flex;gap:8px;align-items:center">${btns}<span class="text-sm text-muted" id="idd-msg"></span></div></div>`;
  }

  async function triage(id, status) {
    const note = (box.querySelector('#idd-note') || {}).value || '';
    const msg = box.querySelector('#idd-msg');
    if (status === 'false_positive' && !note.trim()) { msg.textContent = 'Say why it is a false positive.'; return; }
    box.querySelectorAll('[data-triage]').forEach(b => { b.disabled = true; });
    try {
      const r = await fetch(`/api/v1/identity/threats/${encodeURIComponent(id)}/triage`, { method: 'POST', credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify({ status, note: note.trim() }) });
      if (!r.ok) { const d = await r.json().catch(() => ({})); throw new Error(typeof d.detail === 'string' ? d.detail : 'Could not save this.'); }
      await open('threat', id);
      if (typeof window.loadThreats === 'function') window.loadThreats(0);
      if (typeof window.loadSummary === 'function') window.loadSummary();
    } catch (e) {
      msg.textContent = e.message;
      box.querySelectorAll('[data-triage]').forEach(b => { b.disabled = false; });
    }
  }
  box.addEventListener('click', e => {
    const b = e.target.closest('[data-triage]'), panel = box.querySelector('#idd-triage');
    if (b && panel && ID.test(panel.dataset.id || '')) triage(panel.dataset.id, b.dataset.triage);
  });

  async function open(kind, id) {
    if (!ID.test(id || '')) return;
    if (kind === 'identity') { location.href = `/identity/person?id=${encodeURIComponent(id)}`; return; }
    box.style.display = 'flex';
    title.textContent = 'Loading...';
    body.textContent = '';
    try {
      const path = { posture: 'posture', threat: 'threats' }[kind] || 'saas-apps';
      const r = await fetch(`/api/v1/identity/${path}/${encodeURIComponent(id)}`, { headers: { Accept: 'application/json' } });
      if (!r.ok) throw new Error(r.status === 404 ? 'Not found' : r.statusText);
      ({ posture, threat }[kind] || app)(await r.json());
    } catch (e) { title.textContent = 'Could not load this'; body.textContent = e.message; }
  }

  const row = e => e.target.closest('tr.id-row[data-kind]');
  document.addEventListener('click', e => {
    const tr = row(e);
    if (tr && tr.dataset.kind && !e.target.closest('a, button')) open(tr.dataset.kind, tr.dataset.id);
  });
  document.addEventListener('keydown', e => {
    const tr = row(e);
    if (tr && tr.dataset.kind && e.key === 'Enter') open(tr.dataset.kind, tr.dataset.id);
  });
})();
