// Broad Exception requests (api/routes/rfi_links.py, exception_requests.py): sent as a link to an owner, or filled in
// inside CTEM. On a vulnerability's page and under Exceptions/RFI: send one, see who has opened or answered each, read
// the answers with the attestation and its seal, get the PDF, send the same link again while it is open, withdraw it,
// or start, continue and discard your own request.
// Uses CtemFindings.dialog/button (exception_modal.js). Everything from the server goes through esc() or textContent.
(function () {
  const STATE = { sent: ['info', 'Sent'], viewed: ['medium', 'Opened'], submitted: ['low', 'Answered'], expired: ['info', 'Expired'], withdrawn: ['info', 'Withdrawn'] };
  const DRAFT = { sent: ['medium', 'Not started'], viewed: ['medium', 'In progress'], submitted: ['low', 'Submitted'], expired: ['info', 'Ran out of time'], withdrawn: ['info', 'Discarded'] };
  const when = iso => (iso ? new Date(iso).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '');
  const chip = (st, kind) => { const m = (kind === 'request' ? DRAFT : STATE)[st]; return `<span class="chip chip--${m ? m[0] : 'info'}" style="font-size:.7rem">${esc(m ? m[1] : st)}</span>`; };
  const kindChip = x => (x.kind === 'request' ? '<span class="chip chip--info" style="font-size:.7rem">In CTEM</span>' : '<span class="chip chip--info" style="font-size:.7rem">Link</span>');

  // Start a detailed request inside CTEM for these vulnerabilities (and, from a vulnerability's page, the ticked assets)
  async function request(vulnIds, deviceIds, btn) {
    if (btn) { btn.disabled = true; btn.dataset.label = btn.textContent; btn.textContent = 'Preparing the form...'; }
    try {
      const x = await call('POST', '/api/v1/exception-requests', { vuln_ids: vulnIds, ...(deviceIds && deviceIds.length ? { device_ids: deviceIds } : {}) });
      if (/^\/exceptions\/requests\/[0-9a-f-]{36}$/.test(x.url)) location.href = x.url;
    } catch (e) {
      alert(e.message);
      if (btn) { btn.disabled = false; btn.textContent = btn.dataset.label; }
    }
  }

  async function call(method, url, body) {
    const r = await fetch(url, { method, headers: { Accept: 'application/json', ...(body ? { 'Content-Type': 'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined });
    let j = null;
    try { j = await r.json(); } catch (e) { /* none */ }
    if (!r.ok) throw new Error((j && typeof j.detail === 'string' && j.detail) || (r.status === 403 ? "You don't have permission for that." : `Something went wrong (${r.status}).`));
    return j;
  }

  const sentTo = x => [x.recipient ? esc(x.recipient) : '', x.emailed_to ? `<div class="text-sm text-muted">Emailed to ${esc(x.emailed_to)}${x.email_count > 1 ? ` (${esc(String(x.email_count))} times)` : ''}</div>` : ''].join('')
    || '<span class="text-muted">--</span>';
  const progress = x => (x.state === 'submitted' ? `<div class="text-sm">${esc(x.respondent || '')}, ${esc(when(x.submitted_at))}${x.exceptions ? ` · ${esc(String(x.exceptions))} exception request${x.exceptions === 1 ? '' : 's'}` : ''}</div>`
    : x.last_saved_at ? `<div class="text-sm text-muted">Last saved ${esc(when(x.last_saved_at))}</div>`
    : x.views ? `<div class="text-sm text-muted">Opened ${esc(String(x.views))} time${x.views === 1 ? '' : 's'}</div>` : '');
  const open = x => ['sent', 'viewed'].includes(x.state);
  const mineOpen = x => x.kind === 'request' && x.mine && open(x);
  const actions = (x, canSend) => `<td style="white-space:nowrap">${mineOpen(x) ? `<a class="btn btn--primary btn--sm" href="/exceptions/requests/${encodeURIComponent(x.id)}">Continue</a>` : x.kind === 'request'
      ? `<a class="btn btn--ghost btn--sm" href="/exceptions/requests/${encodeURIComponent(x.id)}">${x.state === 'submitted' ? 'Answers' : 'View'}</a>`
      : `<button type="button" class="btn btn--ghost btn--sm" data-view="${esc(x.id)}">${x.state === 'submitted' ? 'Answers' : 'Progress'}</button>`}
      <a class="btn btn--ghost btn--sm" data-pdf href="/api/v1/rfi-links/${encodeURIComponent(x.id)}/pdf" id="rfi-pdf-${esc(x.id)}">PDF</a>
      ${canSend && open(x) && x.resendable ? `<button type="button" class="btn btn--ghost btn--sm" data-resend="${esc(x.id)}" data-ref="${esc(x.ref || '')}" data-mail="${esc(x.emailed_to || '')}">Send again</button>` : ''}
      ${mineOpen(x) ? `<button type="button" class="btn btn--ghost btn--sm" data-discard="${esc(x.id)}">Discard</button>`
        : canSend && open(x) && x.kind !== 'request' ? `<button type="button" class="btn btn--ghost btn--sm" data-withdraw="${esc(x.id)}">Withdraw</button>` : ''}</td>`;

  // The buttons in a list of links (both places)
  function wire(el, reload) {
    el.addEventListener('click', async e => {
      const v = e.target.closest('[data-view]'), w = e.target.closest('[data-withdraw]'), r = e.target.closest('[data-resend]'), dc = e.target.closest('[data-discard]');
      if (dc && confirm('Discard this unfinished request? Your answers so far are thrown away.')) {
        try { await call('POST', `/api/v1/exception-requests/${encodeURIComponent(dc.dataset.discard)}/discard`); reload(); } catch (err) { alert(err.message); }
      }
      if (v) view(v.dataset.view);
      if (r) resend(r.dataset.resend, r.dataset.ref, r.dataset.mail, reload);
      if (w && confirm('Withdraw this link? Anyone holding it will no longer be able to open the form. Answers saved so far are kept.')) {
        try { await call('POST', `/api/v1/rfi-links/${encodeURIComponent(w.dataset.withdraw)}/withdraw`); reload(); } catch (err) { alert(err.message); }
      }
    });
  }

  function mount(el, vulnId, sendBtn) {
    const base = `/api/v1/vulns/${encodeURIComponent(vulnId)}/rfi-links`;
    async function load() {
      let j;
      try { j = await call('GET', base); } catch (e) { el.hidden = true; return; }
      if (sendBtn) sendBtn.hidden = !j.can_send;
      el.hidden = !j.links.length;
      el.innerHTML = `<div class="panel" style="padding:0;margin-top:16px"><div class="panel__header"><span class="panel__title">Broad Exception requests</span>
        <a class="btn btn--ghost btn--sm" href="/exceptions?tab=incomplete" style="margin-left:auto">All in Exceptions/RFI</a></div>
        <div class="dt-scroll"><table class="data-table"><thead><tr><th>Reference</th><th>Sent to</th><th>Status</th><th>Sent</th><th>Open until</th><th></th></tr></thead><tbody>
        ${j.links.map(x => `<tr><td class="text-mono text-sm">${esc(x.ref || '')}</td><td>${sentTo(x)}<div class="text-sm text-muted">by ${esc(x.created_by || '')}</div></td>
          <td>${kindChip(x)} ${chip(x.state, x.kind)}${progress(x)}</td>
          <td class="text-sm">${esc(when(x.created_at))}</td><td class="text-sm">${esc(when(x.expires_at))}</td>${actions(x, j.can_send)}</tr>`).join('')}
        </tbody></table></div></div>`;
    }
    wire(el, load);
    if (sendBtn) sendBtn.addEventListener('click', () => send(base, load));
    load();
  }

  // Exceptions/RFI, Incomplete (state "open") or any state: Broad Exception links and requests on the vulnerabilities
  // this person can see (others' unfinished requests stay private). Returns a reload function.
  function list(el, opts) {
    async function load() {
      const u = new URLSearchParams({ ...(opts.state ? { state: opts.state } : {}), ...(opts.q() ? { q: opts.q() } : {}) });
      let j;
      try { j = await call('GET', `/api/v1/rfi-links?${u}&limit=500`); } catch (e) { el.innerHTML = `<p class="text-muted" style="padding:16px">${esc(e.message)}</p>`; return; }
      if (opts.onCounts) opts.onCounts(j.counts || {});
      const more = x => (x.vulns > 1 ? ` <span class="text-muted text-sm">and ${esc(String(x.vulns - 1))} more</span>` : '');
      el.innerHTML = j.links.length ? `<div class="dt-scroll"><table class="data-table"><thead><tr><th>Reference</th><th>Vulnerability</th><th>For</th><th>Started by</th><th>Status</th><th>Started</th><th>Open until</th><th></th></tr></thead><tbody>
        ${j.links.map(x => `<tr><td class="text-mono text-sm">${esc(x.ref || '')}</td>
          <td style="max-width:28em"><a class="dt-link" href="/vulns/${encodeURIComponent(x.vuln_id)}">${esc(x.vuln || 'Vulnerability')}</a>${more(x)}</td>
          <td>${x.kind === 'request' ? '<span class="text-sm">Filled in inside CTEM</span>' : sentTo(x)}</td><td class="text-sm">${esc(x.created_by || '')}</td>
          <td>${kindChip(x)} ${chip(x.state, x.kind)}${progress(x)}</td>
          <td class="text-sm">${esc(when(x.created_at))}</td><td class="text-sm">${esc(when(x.expires_at))}</td>${actions(x, j.can_send)}</tr>`).join('')}
        </tbody></table></div>`
        : `<p class="text-muted" style="padding:16px">${esc(opts.empty || 'Nothing here.')}</p>`;
    }
    wire(el, load);
    load();
    return load;
  }

  // The link people already have, again: emailed to an address (optional) and shown to copy
  function resend(id, ref, mail, reload) {
    const { dialog, button } = window.CtemFindings;
    const d = dialog('rfi-resend', 'Send the link again');
    d.sub.textContent = `${ref}: the same link, so answers saved so far stay with it.`;
    d.body.innerHTML = `<div class="form-group"><label class="form-label" for="rfi-re-mail">Email it to <span class="text-muted">(optional)</span></label>
        <input id="rfi-re-mail" class="form-input" type="email" maxlength="254" placeholder="owner@company.com">
        <div class="text-sm text-muted" style="margin-top:4px">Leave it empty to just copy the link. Either way it is recorded in the audit log.</div></div>
      <div id="rfi-re-msg" class="text-sm" style="min-height:1.2em"></div>`;
    document.getElementById('rfi-re-mail').value = mail || '';
    const go = button('Send again', 'btn--primary', async () => {
      go.disabled = true; go.textContent = 'Working...';
      try {
        const x = await call('POST', `/api/v1/rfi-links/${encodeURIComponent(id)}/resend`, { email_to: document.getElementById('rfi-re-mail').value.trim() });
        showLink(d, x, 'Anyone holding it can open the form');
        d.actions.innerHTML = '';
        d.actions.appendChild(button('Done', 'btn--primary', () => { d.close(); reload(); }));
      } catch (err) {
        document.getElementById('rfi-re-msg').textContent = err.message;
        go.disabled = false; go.textContent = 'Send again';
      }
    });
    d.actions.append(button('Cancel', 'btn--ghost', d.close), go);
  }

  function showLink(d, x, lead) {
    const url = `${location.origin}${x.path}`;
    d.body.innerHTML = `${x.emailed ? `<div class="tk-note"><b>Emailed to ${esc(x.emailed_to || '')}.</b></div>` : ''}${x.note ? `<div class="tk-note" style="border-left-color:var(--severity-high)">${esc(x.note)}</div>` : ''}
      <div class="tk-note">${esc(lead)} until ${esc(when(x.expires_at))}, or until you withdraw it. Admin and cyber can send it again from Exceptions/RFI.</div>
      <div style="display:flex;gap:8px"><input id="rfi-url" class="form-input text-mono" readonly style="flex:1"><button type="button" class="btn btn--primary btn--sm" id="rfi-copy">Copy</button></div>
      <div class="text-sm text-muted" style="margin-top:8px">Reference ${esc(x.ref || '')}. Send it the way you would any sensitive link (a direct message or email to the owner, not a shared channel).</div>`;
    document.getElementById('rfi-url').value = url;
    document.getElementById('rfi-copy').addEventListener('click', e => {
      document.getElementById('rfi-url').select();
      (navigator.clipboard ? navigator.clipboard.writeText(url) : Promise.reject()).then(() => { e.target.textContent = 'Copied'; }).catch(() => document.execCommand('copy'));
    });
  }

  function send(base, reload) {
    const { dialog, button } = window.CtemFindings;
    const d = dialog('rfi-send', 'Send a Broad Exception link');
    d.sub.textContent = 'A link to a form anyone holding it can open, answer and attest to. No CTEM account is needed.';
    d.body.innerHTML = `<div class="tk-note">The form shows this check, the plain-language explanation, the questions, and each affected resource's
        name, type, environment and region. It never shows account numbers, public addresses, scores or other findings.
        Answers save as they are typed and everyone with the link sees them.</div>
      <div class="form-group"><label class="form-label" for="rfi-to">Who it is for <span class="text-muted">(optional)</span></label>
        <input id="rfi-to" class="form-input" maxlength="120" placeholder="e.g. Cloud platform team"></div>
      <div class="form-group"><label class="form-label" for="rfi-mail">Email it to <span class="text-muted">(optional)</span></label>
        <input id="rfi-mail" class="form-input" type="email" maxlength="254" placeholder="owner@company.com">
        <div class="text-sm text-muted" style="margin-top:4px">CTEM sends the link to this address. You also get it to copy.</div></div>
      <div class="form-group"><label class="form-label" for="rfi-days">The link works for</label>
        <select id="rfi-days" class="form-input" style="max-width:200px"><option value="7">7 days</option><option value="14" selected>14 days</option><option value="30">30 days</option></select></div>
      <div id="rfi-msg" class="text-sm" style="min-height:1.2em"></div>`;
    const go = button('Create link', 'btn--primary', async () => {
      const to = document.getElementById('rfi-to').value.trim();
      if (/[<>]/.test(to)) { document.getElementById('rfi-msg').textContent = "Please don't use < or >."; return; }
      go.disabled = true; go.textContent = 'Creating...';
      try {
        const x = await call('POST', base, { recipient: to, days: Number(document.getElementById('rfi-days').value), email_to: document.getElementById('rfi-mail').value.trim() });
        showLink(d, x, 'Anyone holding this link can open the form');
        d.actions.innerHTML = '';
        d.actions.appendChild(button('Done', 'btn--primary', () => { d.close(); reload(); }));
      } catch (err) {
        document.getElementById('rfi-msg').textContent = err.message;
        go.disabled = false; go.textContent = 'Create link';
      }
    });
    d.actions.append(button('Cancel', 'btn--ghost', d.close), go);
  }

  async function view(id) {
    const { dialog, button } = window.CtemFindings;
    const d = dialog('rfi-view', 'Broad Exception');
    d.body.innerHTML = '<p class="text-muted">Loading...</p>';
    d.actions.append(button('Close', 'btn--primary', d.close));
    let x;
    try { x = await call('GET', `/api/v1/rfi-links/${encodeURIComponent(id)}`); } catch (e) { d.body.textContent = e.message; return; }
    const f = x.form || {}, a = x.answers || {}, ed = x.edits || {};
    d.sub.textContent = `${f.ref || ''} · ${STATE[x.state] ? STATE[x.state][1] : x.state}`;
    const by = k => (ed[k] && x.state !== 'submitted' ? `<div class="text-sm text-muted">${esc(ed[k].by)}, ${esc(when(ed[k].at))}</div>` : '');
    const ans = k => (a[k] ? `<div style="white-space:pre-wrap">${esc(a[k])}</div>` : '<div class="text-muted">No answer yet</div>');
    const row = (label, html) => `<div style="display:grid;grid-template-columns:220px minmax(0,1fr);gap:12px;padding:8px 0;border-bottom:1px solid var(--border)"><div class="text-sm"><b>${label}</b></div><div>${html}</div></div>`;
    const at = x.attestation || {};
    const seal = x.state === 'submitted' ? `<div class="tk-note" style="border-left-color:${x.seal_ok ? 'var(--severity-low)' : 'var(--severity-critical)'}">
        <b>${x.seal_ok ? 'Seal intact: unchanged since it was submitted.' : 'Seal broken: the stored answers were changed after submission.'}</b>
        <div class="text-sm" style="margin-top:4px">Attested by <b>${esc(at.full_name || '')}</b>, ${esc(at.job_title || '')}${at.team ? `, ${esc(at.team)}` : ''} (${esc(at.email || '')}, ${at.email_verified ? 'email confirmed with a code' : 'email not confirmed: email was not set up'}),
        signed as "${esc(at.signature || '')}", ${esc(when(x.submitted_at))} from ${esc(at.ip || '')}.</div>
        <div class="text-sm text-muted" style="margin-top:4px">${esc(at.statement || '')}</div></div>` : '';
    const proposal = { fix: 'Fix it', exception: 'A time-limited exception', controls: 'Keep it with added controls' }[a.proposal] || '';
    d.body.innerHTML = seal
      + (f.data_classes || []).map(c => row(esc(c.label), `${esc(a[`${c.id}_held`] || 'Not answered')}${a[`${c.id}_where`] ? `<div class="text-sm" style="white-space:pre-wrap">${esc(a[`${c.id}_where`])}</div>` : ''}${by(`${c.id}_held`)}`)).join('')
      + (f.sections || []).flatMap(s => s.questions).map(q => row(`${esc(String(q.n))}. ${esc(q.question)}`, ans(q.id) + by(q.id))).join('')
      + row('Proposal', proposal ? `${esc(proposal)}${a.proposal_date ? `, by ${esc(a.proposal_date)}` : ''}` : '<span class="text-muted">None yet</span>')
      + row('Notes and evidence', ans('notes') + by('notes'));
  }

  window.RfiLinks = { mount, list, request, view };
})();
