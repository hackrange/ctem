// A Broad Exception request, answered through its link (api/routes/rfi_public.py), or inside CTEM by someone signed
// in (api/routes/exception_requests.py: the page carries the request's id in data-request and no key is used).
// The key arrives in the #fragment; it is moved to this tab's sessionStorage and taken out of the address bar, and sent
// only in the X-RFI-Key header. Answers save to the server as they are typed (only the fields that changed), and other
// people's saved answers appear here too. The page is built with DOM calls and textContent: nothing from the server
// is ever parsed as HTML.
(function () {
  'use strict';
  const root = document.getElementById('rfi');
  const KEY_RE = /^[A-Za-z0-9_-]{40,64}$/;
  const RID = /^[0-9a-f-]{36}$/i.test(document.body.dataset.request || '') ? document.body.dataset.request : '';
  let key = RID ? '' : location.hash.slice(1);
  if (RID) { /* signed in: the session cookie, not a key */ } else if (KEY_RE.test(key)) {
    try { sessionStorage.setItem('rfi.key', key); } catch (e) { /* private mode: keep it in the address bar */ }
    try { if (sessionStorage.getItem('rfi.key') === key) history.replaceState(null, '', location.pathname); } catch (e) { /* keep */ }
  } else {
    try { key = sessionStorage.getItem('rfi.key') || ''; } catch (e) { key = ''; }
  }

  // ── tiny DOM helpers ──────────────────────────────────────────────────────
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? '' : String(v));
    }
    for (const kid of kids.flat()) if (kid !== null && kid !== undefined && kid !== false) el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    return el;
  }
  const ago = iso => {
    const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
    return s < 60 ? 'just now' : s < 3600 ? `${Math.round(s / 60)} min ago` : s < 86400 ? `${Math.round(s / 3600)} h ago` : new Date(iso).toLocaleDateString();
  };
  const fail = text => { root.replaceChildren(h('div', { class: 'rfi-main', style: 'display:block;max-width:640px' }, h('div', { class: 'rfi-card rfi-done' }, h('h2', { text: RID ? "This request can't be opened" : "This link can't be opened" }), h('p', { class: 'rfi-muted', text }),
    RID ? h('p', {}, h('a', { href: '/exceptions', text: 'Back to Exceptions/RFI' })) : null))); };

  async function api(method, path, body) {
    const url = RID ? `/api/v1/exception-requests/${encodeURIComponent(RID)}${path === 'form' ? '' : `/${path}`}` : `/api/v1/rfi/s/${path}`;
    const r = await fetch(url, {
      method, headers: { Accept: 'application/json', ...(RID ? {} : { 'X-RFI-Key': key }), ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined, credentials: RID ? 'same-origin' : 'omit', cache: 'no-store', referrerPolicy: 'no-referrer',
    });
    let j = null;
    try { j = await r.json(); } catch (e) { /* not JSON */ }
    if (!r.ok) { const err = new Error((j && (typeof j.detail === 'string' ? j.detail : j.detail && j.detail.message)) || `Error ${r.status}`); err.status = r.status; err.detail = j && j.detail; throw err; }
    return j;
  }

  // ── state ─────────────────────────────────────────────────────────────────
  let F = null, answers = {}, edits = {}, required = [];
  const dirty = new Map();          // field -> value not yet saved
  const inputs = new Map();         // field -> {get(), set(v), meta el, wrap el}
  let saving = false, saveTimer = null, retry = 0;
  const editorName = () => (document.getElementById('rfi-editor') || {}).value || '';

  function setSave(state, text) { const el = document.getElementById('rfi-save'); if (el) { el.dataset.state = state; el.textContent = text; } }
  function meta(id) {
    const x = inputs.get(id); if (!x || !x.meta) return;
    const e = edits[id];
    x.meta.textContent = e ? `Last edited by ${e.by}, ${ago(e.at)}` : '';
  }
  function progress() {
    const done = required.filter(id => { const v = (answers[id] || '').trim(); return id.endsWith('_held') ? v && v !== 'Not answered' : v.length >= 2; }).length;
    const fill = document.getElementById('rfi-fill'), label = document.getElementById('rfi-progress-label');
    if (fill) fill.style.width = `${required.length ? Math.round(100 * done / required.length) : 0}%`;
    if (label) label.textContent = `${done} of ${required.length} answered`;
    document.querySelectorAll('[data-nav]').forEach(a => {
      const ids = (a.dataset.nav || '').split(' ').filter(Boolean);
      a.classList.toggle('is-done', ids.length > 0 && ids.every(id => { const v = (answers[id] || '').trim(); return id.endsWith('_held') ? v && v !== 'Not answered' : v.length >= 2; }));
    });
  }

  // A change: remember it, save shortly
  function changed(id, value) {
    answers[id] = value;
    dirty.set(id, value);
    const w = inputs.get(id); if (w && w.wrap) w.wrap.classList.remove('is-missing');
    progress();
    setSave('saving', 'Saving...');
    clearTimeout(saveTimer);
    saveTimer = setTimeout(flush, 700);
  }

  // Merge the server's copy: everything except what is being typed here and not saved yet
  function merge(srv) {
    const focus = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.field : null;
    for (const [id, v] of Object.entries(srv.answers || {})) {
      if (dirty.has(id) || id === focus) continue;
      if (answers[id] !== v) { answers[id] = v; const x = inputs.get(id); if (x) x.set(v); }
    }
    edits = srv.edits || edits;
    inputs.forEach((_, id) => meta(id));
    progress();
  }

  async function flush() {
    if (saving) { clearTimeout(saveTimer); saveTimer = setTimeout(flush, 400); return; }
    const changes = Object.fromEntries(dirty);
    saving = true;
    try {
      const srv = await api('PATCH', 'draft', { editor: editorName().slice(0, 80), changes });
      for (const [id, v] of Object.entries(changes)) if (dirty.get(id) === v) dirty.delete(id);
      retry = 0;
      merge(srv);
      setSave(dirty.size ? 'saving' : 'ok', dirty.size ? 'Saving...' : `All changes saved ${new Date(srv.saved_at).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}`);
    } catch (e) {
      if (e.status === 404 || e.status === 409) { setSave('error', e.message); return; }
      if (e.status === 400) { setSave('error', `Not saved: ${e.message}`); return; }
      retry = Math.min(retry + 1, 6);
      setSave('error', e.status === 429 ? 'Saving too fast, retrying...' : 'Offline: will retry');
      clearTimeout(saveTimer); saveTimer = setTimeout(flush, 1000 * 2 ** retry);
    } finally { saving = false; if (dirty.size && !saveTimer) saveTimer = setTimeout(flush, 700); }
  }
  window.addEventListener('beforeunload', e => { if (dirty.size) { e.preventDefault(); e.returnValue = ''; } });
  // Others' saved answers: picked up every 20 seconds and when the tab comes back
  async function refresh() {
    if (document.hidden || saving || dirty.size || !F) return;
    try { merge(await api('PATCH', 'draft', { editor: '', changes: {} })); } catch (e) { /* next time */ }
  }
  setInterval(refresh, 20000);
  document.addEventListener('visibilitychange', refresh);

  // ── fields ────────────────────────────────────────────────────────────────
  function grow(t) { t.style.height = 'auto'; t.style.height = `${Math.max(t.scrollHeight + 2, 84)}px`; }
  function area(id, label, min, max, placeholder) {
    const t = h('textarea', { class: 'rfi-area', 'data-field': id, maxlength: max, 'aria-label': label, rows: 3, placeholder: placeholder || null });
    t.value = answers[id] || '';
    if (min) t.style.minHeight = `${min}px`;
    t.addEventListener('input', () => { grow(t); changed(id, t.value); });
    requestAnimationFrame(() => grow(t));
    const m = h('div', { class: 'rfi-meta' });
    const wrap = h('div', { class: 'rfi-field' }, t, m);
    inputs.set(id, { set: v => { t.value = v; grow(t); }, meta: m, wrap });
    meta(id);
    return wrap;
  }
  function seg(id, label) {
    const opts = ['Yes', 'No', 'Unsure'];
    const btns = opts.map(o => h('button', { type: 'button', 'aria-pressed': String(answers[id] === o), 'data-field': id, text: o,
      onclick: () => { const v = answers[id] === o ? 'Not answered' : o; paint(v); changed(id, v); } }));
    const paint = v => btns.forEach((b, i) => b.setAttribute('aria-pressed', String(opts[i] === v)));
    const group = h('div', { class: 'rfi-seg', role: 'group', 'aria-label': label }, btns);
    const m = h('div', { class: 'rfi-meta' });
    const wrap = h('div', {}, group, m);
    inputs.set(id, { set: paint, meta: m, wrap });
    meta(id);
    return wrap;
  }

  // ── the page ──────────────────────────────────────────────────────────────
  function card(id, kicker, title, ...body) { return h('section', { class: 'rfi-card', id }, h('h2', {}, h('small', { text: kicker }), title), ...body); }

  function render(j) {
    F = j.form; answers = { ...j.answers }; edits = j.edits || {};
    if (/^#[0-9a-f]{6}$/i.test(F.accent || '')) document.documentElement.style.setProperty('--accent', F.accent);
    document.title = `Broad Exception ${F.ref}: ${F.title}`;
    const me = j.signed_in || null;
    const qs = F.sections.flatMap(s => s.questions);
    required = [...F.data_classes.map(d => `${d.id}_held`), ...qs.map(q => q.id), 'proposal'];
    let saved = ''; try { saved = localStorage.getItem('rfi.editor') || ''; } catch (e) { /* none */ }
    if (me) saved = me.name || '';
    const editor = h('input', { id: 'rfi-editor', class: 'rfi-input', placeholder: 'Your name', maxlength: 80, value: saved,
      'aria-label': 'Your name, shown next to your answers', oninput: e => { try { localStorage.setItem('rfi.editor', e.target.value); } catch (x) { /* none */ } } });

    const hero = h('header', { class: 'rfi-hero' }, h('div', { class: 'rfi-hero-in' },
      RID ? h('p', { class: 'rfi-kicker' }, h('a', { href: '/exceptions', style: 'color:inherit', text: '← Exceptions/RFI' })) : null,
      h('p', { class: 'rfi-kicker', text: [RID ? 'Exception request' : 'Broad Exception', F.org || F.app].filter(Boolean).join(' · ') }),
      h('h1', { text: F.title }),
      h('div', { class: 'rfi-chips' }, [F.ref, F.tool, F.cvss ? `CVSS ${F.cvss}` : '', `${F.total} resource${F.total === 1 ? '' : 's'}`,
        `Requested by ${F.requested_by}`, F.recipient ? `For ${F.recipient}` : '', `Open until ${new Date(j.expires_at).toLocaleDateString()}`]
        .filter(Boolean).map(t => h('span', { class: 'rfi-chip', text: t })))));
    const bar = h('div', { class: 'rfi-bar' }, h('div', { class: 'rfi-bar-in' },
      h('div', { class: 'rfi-progress' }, h('div', { class: 'rfi-progress-label', id: 'rfi-progress-label' }), h('div', { class: 'rfi-track' }, h('div', { class: 'rfi-fill', id: 'rfi-fill' }))),
      me ? h('span', { class: 'rfi-editor', text: `Answering as ${me.name}` }) : h('label', { class: 'rfi-editor' }, 'Answering as', editor),
      h('div', { class: 'rfi-save', id: 'rfi-save', 'data-state': 'ok', role: 'status', text: 'Answers save automatically' })));

    const intro = card('purpose', 'Why you are getting this', 'Purpose', h('p', { text: F.purpose }),
      F.analogy ? h('div', { class: 'rfi-callout' }, h('b', { text: 'In everyday terms: ' }), F.analogy) : null,
      h('p', { class: 'rfi-muted', style: 'margin-top:14px', text: RID
        ? 'Everything you type is saved as you go, so you can stop and come back to it from Exceptions/RFI (Incomplete). Nothing is sent for approval until you submit and attest at the end, and after that it can no longer be changed.'
        : 'Everything you type is saved as you go, so you can stop and come back, or pass the link to a colleague: they will see what has been answered and who answered it. Nothing is final until you submit and attest at the end.' }));

    const data = card('part1', 'Part 1', 'What data do these resources hold?', h('p', { class: 'rfi-lede', text: 'The kind of data decides how much exposure is acceptable. Answer each row and name the resources it applies to.' }),
      F.data_classes.map(d => h('div', { class: 'rfi-data' },
        h('div', {}, h('b', { text: d.label }), h('p', { text: d.meaning }), h('p', { text: `Example: ${d.example}` })),
        seg(`${d.id}_held`, `${d.label}: held?`),
        area(`${d.id}_where`, `${d.label}: which resources`, 42, 1000, 'Which resources?'))));

    const parts = F.sections.map((s, i) => card(`part${i + 2}`, `Part ${i + 2}`, s.title,
      s.questions.map(q => h('div', { class: 'rfi-q' },
        h('p', { class: 'rfi-q-text' }, h('span', { class: 'rfi-num', text: q.n }), h('span', { text: q.question })),
        q.why ? h('p', { class: 'rfi-why', text: `Why we ask: ${q.why}` }) : null,
        area(q.id, `Answer to question ${q.n}`, 84, 4000)))));

    const ctx = [];
    if (F.challenges.length) ctx.push(h('table', { class: 'rfi-table' }, h('thead', {}, h('tr', {}, h('th', { text: 'Concern with the current setup' }), h('th', { text: 'Recommended change' }))),
      h('tbody', {}, F.challenges.map(c => h('tr', {}, h('td', { text: c.concern }), h('td', { text: c.recommendation }))))));
    if (F.exception_bar) ctx.push(h('div', { class: 'rfi-callout' }, h('b', { text: 'What it takes to justify an exception: ' }), F.exception_bar));
    const res = F.resources.map(r => h('tr', {}, h('td', { text: r.name }), h('td', { text: r.type }), h('td', { text: r.env }), h('td', { text: r.region })));
    const table = rows => h('table', { class: 'rfi-table', style: 'margin-top:12px' }, h('thead', {}, h('tr', {}, ['Resource', 'Type', 'Environment', 'Region'].map(t => h('th', { text: t })))), h('tbody', {}, rows));
    if ((F.vulns || []).length) ctx.push(h('h3', { text: `Vulnerabilities this covers (${F.vulns.length})`, style: 'margin:18px 0 0;font-size:16px' }),
      h('ul', {}, F.vulns.map(v => h('li', { text: [v.cve, v.title].filter(Boolean).join(' ') }))));
    ctx.push(h('h3', { text: `Affected resources (${F.total})`, style: 'margin:18px 0 0;font-size:16px' }), table(res.slice(0, 12)),
      res.length > 12 ? h('details', { class: 'rfi-more' }, h('summary', { text: `Show all ${res.length}` }), table(res.slice(12))) : null);
    const context = card('context', 'For reference', 'Where the current setup adds risk', ctx);

    const pick = answers.proposal || '';
    const date = h('input', { type: 'date', class: 'rfi-input', 'data-field': 'proposal_date', value: answers.proposal_date || '', 'aria-label': 'Date',
      oninput: e => changed('proposal_date', e.target.value) });
    const choice = (v, label, withDate) => h('label', { class: 'rfi-choice' },
      h('input', { type: 'radio', name: 'proposal', value: v, checked: pick === v, onchange: () => changed('proposal', v) }), h('span', { text: label }), withDate ? null : null);
    const choices = h('div', { class: 'rfi-choices' }, choice('fix', 'We will fix it'), choice('exception', 'We request a time-limited exception'), choice('controls', 'Keep it, with the added controls described above'));
    inputs.set('proposal', { set: v => choices.querySelectorAll('input').forEach(i => { i.checked = i.value === v; }), meta: null, wrap: choices });
    inputs.set('proposal_date', { set: v => { date.value = v; }, meta: null, wrap: date });
    const notesEl = area('notes', 'Notes and evidence', 100, 4000);
    const finish = card('decision', 'Almost done', 'Your proposal and notes',
      h('p', { class: 'rfi-lede', text: RID ? 'What do you propose? A time-limited exception, or keeping it with added controls, goes to admin or cyber to approve. Choosing to fix it asks for no exception.' : 'What do you propose? Security makes the final decision.' }), choices,
      h('label', { class: 'rfi-label', text: 'By (fix date, or the date an exception would end)' }), date,
      h('label', { class: 'rfi-label', text: 'Notes, and the evidence you can send (screenshots, policies, diagrams)' }), notesEl);

    const f = (id, label, attrs) => [h('label', { class: 'rfi-label', for: id, text: label }), h('input', { id, class: 'rfi-input', ...attrs })];
    const err = h('div', { class: 'rfi-error', hidden: true, role: 'alert' });
    // Email check: a 6-digit code to the address given, so the record shows the person controls it
    const codeMsg = h('div', { class: 'rfi-meta', role: 'status' });
    const sendCode = h('button', { type: 'button', class: 'rfi-btn rfi-btn--ghost', text: 'Send code', onclick: async () => {
      const email = document.getElementById('a-email').value.trim();
      if (!/^[^@\s<>]+@[^@\s<>]+\.[A-Za-z]{2,}$/.test(email)) { codeMsg.textContent = 'Enter your work email first.'; return; }
      sendCode.disabled = true; sendCode.textContent = 'Sending...';
      try {
        const r = await api('POST', 'code', { email });
        codeMsg.textContent = `Code sent to ${email}. It works for ${r.minutes} minutes; check junk mail if it doesn't arrive.`;
        sendCode.textContent = 'Send again';
        document.getElementById('a-code').focus();
      } catch (e) { codeMsg.textContent = e.message; sendCode.textContent = 'Send code'; } finally { sendCode.disabled = false; }
    } });
    const codeBox = j.email_check ? h('div', { class: 'rfi-callout' },
      h('b', { text: 'Confirm your email' }), h('p', { class: 'rfi-muted', style: 'margin:2px 0 8px', text: 'We email a 6-digit code to the address above. Entering it shows the attestation came from that mailbox.' }),
      h('div', { style: 'display:flex;gap:10px;flex-wrap:wrap;align-items:center' }, sendCode,
        h('input', { id: 'a-code', class: 'rfi-input', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 6, placeholder: '6-digit code', style: 'max-width:160px;letter-spacing:.2em', 'aria-label': 'Verification code' })),
      codeMsg) : null;
    const btn = h('button', { type: 'button', class: 'rfi-btn', text: 'Submit and attest', onclick: () => submit(btn, err) });
    const attest = card('attest', 'Final step', 'Attestation',
      h('p', { class: 'rfi-lede', text: `Submitting locks the answers. Your name${j.email_check ? ', confirmed email' : me ? ', account' : ''}, the time, your network address and browser are recorded with them, and the response is sealed so any later change shows.` }),
      h('div', { class: 'rfi-grid2' }, h('div', {}, f('a-name', 'Full name', { autocomplete: 'name', maxlength: 120, value: saved })), h('div', {}, f('a-title', 'Job title', { autocomplete: 'organization-title', maxlength: 120 })),
        h('div', {}, f('a-email', 'Work email', { type: 'email', autocomplete: 'email', maxlength: 254, ...(me && me.email ? { value: me.email, readonly: true, title: 'Your account email' } : {}) })), h('div', {}, f('a-team', 'Team (optional)', { maxlength: 120 }))),
      codeBox,
      h('label', { class: 'rfi-check' }, h('input', { type: 'checkbox', id: 'a-acc' }), h('span', { text: j.statement })),
      h('label', { class: 'rfi-check' }, h('input', { type: 'checkbox', id: 'a-auth' }), h('span', { text: 'I am the owner of these resources, or authorized by the owner to answer for them.' })),
      f('a-sign', 'Sign by typing your full name', { class: 'rfi-input rfi-sign', maxlength: 120, autocomplete: 'off' }),
      h('div', { class: 'rfi-actions' }, btn, h('button', { type: 'button', class: 'rfi-btn rfi-btn--ghost', text: 'Print or save a copy', onclick: () => window.print() })), err);

    const navItems = [['purpose', 'Purpose', ''], ['part1', 'What data', F.data_classes.map(d => `${d.id}_held`).join(' ')],
      ...F.sections.map((s, i) => [`part${i + 2}`, s.title, s.questions.map(q => q.id).join(' ')]), ['context', 'Reference', ''], ['decision', 'Proposal', ''], ['attest', 'Attest', '']];
    const nav = h('nav', { class: 'rfi-nav', 'aria-label': 'Sections' }, h('ol', {}, navItems.map(([id, label, ids]) =>
      h('li', {}, h('a', { href: `#${id}`, 'data-nav': ids || null, onclick: e => { e.preventDefault(); document.getElementById(id).scrollIntoView(); } }, h('span', { class: 'rfi-dot' }), label)))));
    root.replaceChildren(hero, bar, h('main', { class: 'rfi-main' }, nav, h('div', {}, intro, data, parts, context, finish, attest)));
    progress();
  }

  async function submit(btn, err) {
    err.hidden = true;
    const v = id => document.getElementById(id).value.trim();
    const body = { editor: editorName().slice(0, 80), changes: Object.fromEntries(dirty), attestation: {
      full_name: v('a-name'), job_title: v('a-title'), team: v('a-team'), email: v('a-email'), signature: v('a-sign'),
      agree_accurate: document.getElementById('a-acc').checked, agree_authorized: document.getElementById('a-auth').checked,
      code: (document.getElementById('a-code') || { value: '' }).value.trim() } };
    btn.disabled = true; btn.textContent = 'Submitting...';
    try {
      clearTimeout(saveTimer);
      const r = await api('POST', 'submit', body);
      dirty.clear();
      done(r, true);
    } catch (e) {
      const miss = e.detail && e.detail.missing;
      if (miss && miss.length) {
        miss.forEach(id => { const x = inputs.get(id); if (x && x.wrap) x.wrap.classList.add('is-missing'); });
        const first = inputs.get(miss[0]);
        if (first && first.wrap) first.wrap.scrollIntoView({ block: 'center' });
        err.textContent = `${miss.length} answer${miss.length === 1 ? ' is' : 's are'} still needed (marked in red).`;
      } else {
        err.textContent = e.message;
        if (e.detail && e.detail.field === 'code') { const c = document.getElementById('a-code'); if (c) { c.focus(); c.select(); } }
      }
      err.hidden = false;
    } finally { btn.disabled = false; btn.textContent = 'Submit and attest'; }
  }

  function done(r, justNow) {
    try { sessionStorage.removeItem('rfi.key'); } catch (e) { /* none */ }
    if (r.accent && /^#[0-9a-f]{6}$/i.test(r.accent)) document.documentElement.style.setProperty('--accent', r.accent);
    const card2 = h('div', { class: 'rfi-card rfi-done' }, h('div', { class: 'rfi-tick', text: '✓' }),
      h('h2', { text: justNow ? 'Thank you. Your response is submitted.' : 'This request has been answered.' }),
      h('p', { class: 'rfi-muted', text: `${r.ref || ''} · answered by ${r.by || 'the owner'} on ${new Date(r.submitted_at).toLocaleString()}` }),
      h('p', { class: 'rfi-muted', text: r.exceptions ? `The answers are locked and sealed. ${r.exceptions} exception request${r.exceptions === 1 ? ' is' : 's are'} now waiting for admin or cyber to approve.`
        : 'The answers are locked and sealed. Security will review them and follow up.' }),
      RID ? h('p', {}, h('a', { href: '/exceptions?tab=pending', text: 'See it under Exceptions/RFI' })) : null,
      h('p', { class: 'rfi-seal', text: `Seal ${r.seal || ''}` }),
      justNow ? h('div', { class: 'rfi-actions', style: 'justify-content:center' }, h('button', { type: 'button', class: 'rfi-btn rfi-btn--ghost', text: 'Print or save a copy of your answers', onclick: () => window.print() })) : null);
    if (justNow || r.keep) {   // keep the answers on screen (read-only) above the receipt, so they can be printed
      document.querySelectorAll('.rfi-area, .rfi-input, .rfi-seg button, .rfi-choice input, #rfi-editor').forEach(x => { x.disabled = true; });
      const bar = document.querySelector('.rfi-bar'); if (bar) bar.remove();
      const att = document.getElementById('attest'); if (att) att.replaceWith(card2);
      card2.scrollIntoView();
    } else root.replaceChildren(h('main', { class: 'rfi-main', style: 'display:block;max-width:640px' }, card2));
  }

  // Inside CTEM a submitted or someone else's request is shown read-only, answers and all
  function readOnly(j) {
    render(j);
    if (j.state === 'submitted') { done({ ...j, keep: true }, false); return; }
    document.querySelectorAll('.rfi-area, .rfi-input, .rfi-seg button, .rfi-choice input').forEach(x => { x.disabled = true; });
    const bar = document.querySelector('.rfi-bar'); if (bar) bar.remove();
    const att = document.getElementById('attest');
    if (att) att.replaceWith(h('div', { class: 'rfi-card rfi-done' }, h('h2', { text: j.status === 'withdrawn' ? 'This request was discarded.' : j.status === 'expired' ? 'This request ran out of time before it was submitted.' : `${j.owner || 'Its owner'} is still filling this in.` }),
      h('p', {}, h('a', { href: '/exceptions', text: 'Back to Exceptions/RFI' }))));
  }
  if (!RID && !KEY_RE.test(key)) { fail('The link is incomplete. Open it again from the message you received.'); return; }
  api('GET', 'form').then(j => (RID && (j.state !== 'open') ? readOnly(j) : j.state === 'submitted' ? done(j, false) : render(j)))
    .catch(e => fail(e.status === 404 ? e.message : e.status === 429 ? e.message : "Couldn't open the form. Check your connection and try again."));
})();
