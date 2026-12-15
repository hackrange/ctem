// Software inventory: one row per title ("Google Chrome (14 versions)"), its versions and the assets running each,
// and approving a title or marking it unauthorized (admins and cyber). Everything shown goes through esc().
(() => {
  const API = '/api/v1/software';
  const $ = id => document.getElementById(id);
  const n = v => Number(v || 0).toLocaleString();
  const CHIP = { approved: 'chip--low', unauthorized: 'chip--critical', unreviewed: 'chip--info' };
  const LABEL = { approved: 'Approved', unauthorized: 'Unauthorized', unreviewed: 'Unreviewed' };
  const init = new URLSearchParams(location.search);
  let status = ['unreviewed', 'approved', 'unauthorized'].includes(init.get('status')) ? init.get('status') : '';
  let sort = 'assets', order = 'desc', offset = 0, pending = null, picked = init.get('id') || '';
  const LIMIT = 50;
  const chosen = new Map();   // title id -> name, kept across pages and filters until cleared
  let canDecide = false, shown = [];
  const cols = () => (canDecide ? 5 : 4);
  $('sw-q').value = init.get('q') || '';
  $('sw-user').value = init.get('user') || '';
  const who = () => $('sw-user').value.trim();
  const withWho = q => { if (who()) q.set('user', who()); return q; };
  $('sw-system').checked = init.get('system') === '1';

  async function get(url, signal) {
    const r = await fetch(url, { headers: { Accept: 'application/json' }, signal });
    if (r.status === 401) { location.href = `/login?next=${encodeURIComponent(location.pathname + location.search)}`; return null; }
    if (!r.ok) throw new Error(r.status);
    return r.json();
  }

  function remember() {
    const q = new URLSearchParams();
    if (status) q.set('status', status);
    if ($('sw-q').value.trim()) q.set('q', $('sw-q').value.trim());
    withWho(q);
    if ($('sw-system').checked) q.set('system', '1');
    if (picked) q.set('id', picked);
    history.replaceState(null, '', `?${q}`);
  }

  async function load() {
    remember();
    if (pending) pending.abort();
    const mine = pending = new AbortController();
    const q = new URLSearchParams({ sort, order, limit: LIMIT, offset, include_system: $('sw-system').checked });
    if (status) q.set('status', status);
    if ($('sw-q').value.trim()) q.set('q', $('sw-q').value.trim());
    withWho(q);
    $('sw-rows').style.opacity = '.5';
    try {
      const d = await get(`${API}?${q}`, mine.signal);
      if (mine !== pending || !d) return;
      Object.entries(d.counts).forEach(([k, v]) => {
        const el = document.querySelector(`[data-count="${k}"]`);
        if (!el) return;
        const red = el.classList.contains('count-bubble');   // unauthorized: a red bubble, gone at zero
        el.textContent = red ? n(v) : `(${n(v)})`;
        if (red) el.hidden = !v;
      });
      $('sw-sub').textContent = d.user ? `Software on the machines ${d.user} uses: signed in, assigned, or seen by the identity provider.` : d.scoped ? 'Third-party software on the assets you have access to, one title per product.'
        : 'Third-party software on your assets, one title per product. Approve it or mark it unauthorized.';
      canDecide = !!d.can_decide;
      shown = d.titles;
      $('sw-pick-head').hidden = !canDecide;
      $('sw-rows').innerHTML = d.titles.map(t => `<tr data-id="${esc(t.id)}" class="${t.id === picked ? 'is-picked' : ''}" style="cursor:pointer">
          ${canDecide ? `<td class="sw-pick"><input type="checkbox" data-pick="${esc(t.id)}"${chosen.has(t.id) ? ' checked' : ''} aria-label="Select ${esc(t.title)}"></td>` : ''}
          <td class="text-sm"><b>${esc(t.title)}</b> <button type="button" class="sw-vers" data-open="${esc(t.id)}" title="See every version">(${esc(n(t.versions))} version${t.versions === 1 ? '' : 's'})</button>
            ${t.system ? ' <span class="chip chip--info" style="font-size:.65rem">system</span>' : ''}</td>
          <td class="text-sm text-muted">${esc(t.vendor || '--')}</td>
          <td class="text-sm">${esc(n(t.assets))}</td>
          <td><span class="chip ${CHIP[t.status]}">${esc(LABEL[t.status])}</span></td></tr>`).join('')
        || `<tr><td colspan="${cols()}" class="text-muted text-sm" style="text-align:center;padding:16px">${
          $('sw-q').value || status ? 'No software matches.' : 'No software yet. It arrives with the next software inventory from a connected scanner or endpoint tool (once a day).'}</td></tr>`;
      const end = Math.min(offset + LIMIT, d.total);
      $('sw-page').textContent = d.total ? `${n(offset + 1)} to ${n(end)} of ${n(d.total)} titles` : '';
      $('sw-prev').disabled = offset === 0;
      $('sw-next').disabled = end >= d.total;
      bulkBar();
    } catch (e) {
      if (mine !== pending || e.name === 'AbortError') return;
      $('sw-rows').innerHTML = `<tr><td colspan="${cols()}" class="text-muted text-sm" style="text-align:center;padding:16px">Software could not load. Try again in a minute.</td></tr>`;
    } finally {
      if (mine === pending) { pending = null; $('sw-rows').style.opacity = ''; }
    }
  }

  async function assets(id, version) {
    const box = $('sw-assets');
    if (!box) return;
    box.innerHTML = '<p class="text-muted text-sm">Loading...</p>';
    const q = withWho(new URLSearchParams({ limit: 200 }));
    if (version != null) q.set('version', version);
    let d;
    try { d = await get(`${API}/${encodeURIComponent(id)}/assets?${q}`); } catch (e) { d = null; }
    if (!d) { box.innerHTML = '<p class="text-muted text-sm">The assets could not load.</p>'; return; }
    const xq = withWho(new URLSearchParams());
    if (version != null) xq.set('version', version);
    const csv = `${API}/${encodeURIComponent(id)}/assets/export${xq.toString() ? '?' + xq : ''}`;
    box.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:baseline;gap:8px;margin:0 0 6px">
        <h3 style="font-size:14px;margin:0">${version != null ? `Version ${esc(version)}` : 'Every version'}: ${esc(n(d.total))} asset${d.total === 1 ? '' : 's'}</h3>
        ${d.total ? `<a class="btn btn--ghost btn--sm" href="${esc(csv)}" download title="Every asset with this software as a CSV file">Download CSV</a>` : ''}</div>
      <div style="max-height:360px;overflow:auto"><table class="data-table"><thead><tr><th>Asset</th><th>Version</th><th>OS</th><th>Last reported</th></tr></thead><tbody>
      ${d.assets.map(a => `<tr><td class="text-sm"><a class="dt-link" href="/devices/${encodeURIComponent(a.id)}#software">${esc(a.hostname)}</a>${
        a.exception && a.exception.active ? ` <span class="chip ${a.exception.decision === 'allowed' ? 'chip--low' : 'chip--critical'}" style="font-size:.65rem" title="${esc(a.exception.reason)}">${a.exception.decision === 'allowed' ? 'allowed here' : 'not allowed here'}</span>` : ''}</td>
        <td class="text-sm">${esc(a.version)}</td><td class="text-sm text-muted">${esc(a.os || '--')}</td>
        <td class="text-sm text-muted">${a.last_seen ? esc(new Date(a.last_seen).toLocaleDateString()) : '--'}</td></tr>`).join('')
        || '<tr><td colspan="4" class="text-muted text-sm" style="text-align:center;padding:12px">None</td></tr>'}</tbody></table></div>
      ${d.total > d.assets.length ? `<p class="text-sm text-muted">Showing the first ${esc(n(d.assets.length))}. Download CSV has all ${esc(n(d.total))}.</p>` : ''}`;
  }

  // Get more info (AI on only): the AI's profile with privacy and data risks first, beside what CTEM knows. The AI is
  // given the title, vendor and versions only; the server says so and keeps one profile per title.
  const RISK = { high: 'chip--critical', medium: 'chip--medium', low: 'chip--low', unknown: 'chip--info' };
  const ul = xs => (xs && xs.length ? `<ul style="margin:2px 0 6px 18px">${xs.map(x => `<li>${esc(x)}</li>`).join('')}</ul>` : '<p class="text-sm text-muted" style="margin:2px 0 6px">Unknown.</p>');
  function profile(d, p) {
    const pr = p.privacy || {};
    const total = d.versions.reduce((s, v) => s + v.assets, 0);
    return `<div class="panel" style="padding:12px;margin:8px 0">
      <div style="display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;align-items:center">
        <h3 style="font-size:15px;margin:0">About ${esc(d.title)}</h3>
        <span class="text-sm text-muted">Written by AI on ${esc(new Date(p.at).toLocaleDateString())} from the name, vendor and version only. Check before acting.
          <button type="button" class="btn btn--ghost btn--sm" id="sw-info-again">Refresh</button></span></div>
      <div style="border-left:4px solid var(--severity-high);padding:6px 10px;margin:8px 0;background:var(--bg-subtle, transparent)">
        <b>Privacy and data risks</b> <span class="chip ${RISK[pr.risk] || 'chip--info'}">${esc((pr.risk || 'unknown').replace(/^./, c => c.toUpperCase()))} risk</span>
        <p class="text-sm" style="margin:4px 0">${esc(pr.summary || '')}</p>
        <div class="text-sm"><b>Maker:</b> ${esc(pr.maker || 'Unknown')}</div>
        <div class="text-sm"><b>Laws that can reach its data:</b> ${esc(pr.jurisdiction || 'Unknown')}</div>
        <div class="text-sm" style="margin-top:4px"><b>What it sends out</b></div>${ul(pr.data_sent)}
        <div class="text-sm"><b>Known security and privacy issues</b></div>${ul(pr.known_issues)}
        <div class="text-sm"><b>If you keep it</b></div>${ul(pr.controls)}
        <div class="text-sm"><b>Safer choices</b></div>${ul(p.alternatives)}</div>
      <div class="sw-cols">
        <div class="text-sm"><b>What it is</b><p style="margin:2px 0 6px">${esc(p.what_it_is)}</p>
          <b>What's in it</b>${ul(p.contents)}<b>Key points</b>${ul(p.key_points)}</div>
        <div class="text-sm" style="border-left:1px solid var(--border);padding-left:10px"><b>In your environment</b> <span class="text-muted">(from CTEM, not sent to the AI)</span>
          <ul style="margin:2px 0 6px 18px"><li>On ${esc(n(total))} computer${total === 1 ? '' : 's'} you can see, ${esc(n(d.versions.length))} version${d.versions.length === 1 ? '' : 's'}</li>
          <li>${d.decided_by ? `${esc(LABEL[d.status])} by ${esc(d.decided_by)} on ${esc(new Date(d.decided_at).toLocaleDateString())}` : 'Not reviewed yet'}</li></ul></div></div></div>`;
  }
  async function info(id, d) {
    const box = $('sw-info');
    let got;
    try { got = await get(`${API}/${encodeURIComponent(id)}/info`); } catch (e) { return; }
    if (picked !== id || !got.available) return;
    const ask = async () => {
      box.innerHTML = '<p class="text-sm text-muted">Asking the AI about this software. This can take up to a minute...</p>';
      let r;
      try {
        const res = await fetch(`${API}/${encodeURIComponent(id)}/info`, { method: 'POST', credentials: 'same-origin', headers: { Accept: 'application/json' } });
        r = res.ok ? await res.json() : { error: 'The server refused that.' };
      } catch (e) { r = { error: 'Could not reach the server.' }; }
      if (picked !== id) return;
      show(r.info, r.error);
    };
    const show = (p, err) => {
      box.innerHTML = p ? profile(d, p) : `<button type="button" class="btn btn--ghost btn--sm" id="sw-info-ask">Get more info</button>
        <span class="text-sm text-muted">AI profile with privacy and data risks</span>${err ? `<p class="text-sm" style="color:var(--severity-critical)">${esc(err)}</p>` : ''}`;
      const b = $('sw-info-again') || $('sw-info-ask');
      if (b) b.addEventListener('click', ask);
    };
    show(got.info, null);
  }

  async function detail(id) {
    picked = id;
    remember();
    document.querySelectorAll('#sw-rows tr[data-id]').forEach(tr => tr.classList.toggle('is-picked', tr.dataset.id === id));
    const box = $('sw-detail');
    box.hidden = false;
    box.innerHTML = '<div class="text-muted text-sm">Loading...</div>';
    let d;
    const dq = withWho(new URLSearchParams()).toString();
    try { d = await get(`${API}/${encodeURIComponent(id)}${dq ? '?' + dq : ''}`); } catch (e) { d = null; }
    if (picked !== id) return;
    if (!d) { box.innerHTML = '<div class="text-muted text-sm">That software isn\'t available to you.</div>'; return; }
    box.innerHTML = `<div style="display:flex;justify-content:space-between;gap:12px;align-items:flex-start;flex-wrap:wrap">
        <div><h2>${esc(d.title)} <span class="chip ${CHIP[d.status]}" style="font-size:.7rem;vertical-align:middle">${esc(LABEL[d.status])}</span></h2>
          <div class="text-sm text-muted">${esc(d.vendor || 'Unknown vendor')} · ${esc(n(d.versions.length))} version${d.versions.length === 1 ? '' : 's'}${
            d.decided_by ? ` · ${esc(LABEL[d.status].toLowerCase())} by ${esc(d.decided_by)} ${esc(new Date(d.decided_at).toLocaleDateString())}` : ''}${
            d.status_note ? ` · "${esc(d.status_note)}"` : ''}</div>
          ${d.reported_as.length ? `<div class="text-sm text-muted" style="margin-top:2px">Reported as: ${esc(d.reported_as.slice(0, 6).join('; '))}${d.reported_as.length > 6 ? '...' : ''}</div>` : ''}</div>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
          ${d.can_decide ? `<input id="sw-note" class="form-input" maxlength="1000" placeholder="Note (optional)" value="${esc(d.status_note || '')}" style="width:220px">
            <button type="button" class="btn btn--primary btn--sm" data-decide="approved">Approve</button>
            <button type="button" class="btn btn--ghost btn--sm" data-decide="unauthorized" style="color:var(--severity-critical)">Mark unauthorized</button>
            ${d.status !== 'unreviewed' ? '<button type="button" class="btn btn--ghost btn--sm" data-decide="unreviewed">Clear</button>' : ''}` : ''}
          <button type="button" class="btn btn--ghost btn--sm" id="sw-close">Close</button></div></div>
      <p id="sw-msg" class="text-sm" role="status" style="min-height:1em;margin:6px 0 0"></p>
      <div id="sw-info"></div>
      <div class="sw-cols">
        <div><h3 style="font-size:14px;margin:0 0 6px">Versions</h3>
          <div style="max-height:360px;overflow:auto"><table class="data-table"><thead><tr><th>Version</th><th>Assets</th></tr></thead><tbody>
          <tr data-ver="" style="cursor:pointer"><td class="text-sm"><b>Every version</b></td><td class="text-sm">${esc(n(d.versions.reduce((s, v) => s + v.assets, 0)))}</td></tr>
          ${d.versions.map(v => `<tr data-ver="${esc(v.version)}" style="cursor:pointer"><td class="text-sm">${esc(v.version)}</td><td class="text-sm">${esc(n(v.assets))}</td></tr>`).join('')}
          </tbody></table></div></div>
        <div id="sw-assets"></div></div>`;
    info(id, d);
    $('sw-close').onclick = () => { box.hidden = true; picked = ''; remember(); document.querySelectorAll('#sw-rows tr.is-picked').forEach(tr => tr.classList.remove('is-picked')); };
    box.querySelectorAll('[data-decide]').forEach(b => b.addEventListener('click', async () => {
      b.disabled = true;
      const r = await fetch(`${API}/${encodeURIComponent(id)}/status`, { method: 'PUT', headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
                                                                         body: JSON.stringify({ status: b.dataset.decide, note: $('sw-note').value.trim() || null }) });
      b.disabled = false;
      if (!r.ok) { $('sw-msg').textContent = r.status === 422 ? 'The note can\'t contain < or >.' : 'Could not save.'; return; }
      window.dispatchEvent(new Event('software-changed'));
      await detail(id);
      load();
    }));
    box.querySelectorAll('tr[data-ver]').forEach(tr => tr.addEventListener('click', () => {
      box.querySelectorAll('tr[data-ver]').forEach(x => x.classList.toggle('is-picked', x === tr));
      assets(id, tr.dataset.ver === '' ? null : tr.dataset.ver);
    }));
    assets(id, null);
    box.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  $('sw-status').addEventListener('click', e => {
    const b = e.target.closest('[data-status]');
    if (!b) return;
    status = b.dataset.status;
    offset = 0;
    document.querySelectorAll('#sw-status [data-status]').forEach(x => x.setAttribute('aria-pressed', String(x.dataset.status === status)));
    load();
  });
  document.querySelectorAll('[data-sort]').forEach(b => b.addEventListener('click', () => {
    const text = ['title', 'vendor', 'status'].includes(b.dataset.sort);
    order = sort === b.dataset.sort ? (order === 'asc' ? 'desc' : 'asc') : (text ? 'asc' : 'desc');   // same column flips
    sort = b.dataset.sort;
    offset = 0;
    load();
  }));
  let typing;
  $('sw-q').addEventListener('input', () => { clearTimeout(typing); typing = setTimeout(() => { offset = 0; load(); }, 300); });
  $('sw-system').addEventListener('change', () => { offset = 0; load(); });
  let typingWho;
  $('sw-user').addEventListener('input', () => {
    clearTimeout(typingWho);
    typingWho = setTimeout(() => { offset = 0; load(); if (picked) detail(picked); }, 400);
  });
  $('sw-prev').addEventListener('click', () => { offset = Math.max(0, offset - LIMIT); load(); });
  $('sw-next').addEventListener('click', () => { offset += LIMIT; load(); });
  $('sw-rows').addEventListener('click', e => {
    if (e.target.closest('.sw-pick')) return;   // ticking a box doesn't open the title
    const tr = e.target.closest('tr[data-id]');
    if (tr) detail(tr.dataset.id);
  });

  // Several titles at once: tick them (across pages too), then Approve, Mark unauthorized or Clear status
  function bulkBar() {
    $('sw-bulk').hidden = !canDecide || !chosen.size;
    $('sw-bulk-count').textContent = `${n(chosen.size)} selected`;
    const onPage = shown.filter(t => chosen.has(t.id)).length;
    $('sw-pick-all').checked = !!shown.length && onPage === shown.length;
    $('sw-pick-all').indeterminate = onPage > 0 && onPage < shown.length;
  }
  $('sw-rows').addEventListener('change', e => {
    const box = e.target.closest('[data-pick]');
    if (!box) return;
    const t = shown.find(x => x.id === box.dataset.pick);
    if (box.checked && chosen.size >= 500) { box.checked = false; $('sw-bulk-msg').textContent = 'Up to 500 at a time.'; return; }
    if (box.checked) chosen.set(box.dataset.pick, t ? t.title : ''); else chosen.delete(box.dataset.pick);
    $('sw-bulk-msg').textContent = '';
    bulkBar();
  });
  $('sw-pick-all').addEventListener('change', e => {
    shown.forEach(t => { if (e.target.checked && chosen.size < 500) chosen.set(t.id, t.title); else if (!e.target.checked) chosen.delete(t.id); });
    document.querySelectorAll('#sw-rows [data-pick]').forEach(b => { b.checked = chosen.has(b.dataset.pick); });
    bulkBar();
  });
  $('sw-bulk-none').addEventListener('click', () => {
    chosen.clear();
    document.querySelectorAll('#sw-rows [data-pick]').forEach(b => { b.checked = false; });
    $('sw-bulk-msg').textContent = '';
    bulkBar();
  });

  function confirmBulk(count) {
    return new Promise(done => {
      let wrap = $('sw-confirm');
      if (!wrap) {
        wrap = document.createElement('div');
        wrap.id = 'sw-confirm';
        wrap.className = 'tk-backdrop';
        wrap.setAttribute('role', 'alertdialog');
        wrap.setAttribute('aria-modal', 'true');
        wrap.setAttribute('aria-labelledby', 'sw-confirm-title');
        document.body.appendChild(wrap);
      }
      const names = [...chosen.values()].filter(Boolean);
      wrap.innerHTML = `<div class="tk-dialog" style="max-width:500px">
        <h2 class="tk-title" id="sw-confirm-title">Mark ${esc(n(count))} title${count === 1 ? '' : 's'} unauthorized?</h2>
        <p class="tk-sub">Every asset running ${count === 1 ? 'it' : 'them'} fails the Unauthorized software control check, unless an asset has an exception.</p>
        <p class="text-sm text-muted">${esc(names.slice(0, 8).join(', '))}${names.length > 8 ? `, and ${esc(n(names.length - 8))} more` : ''}</p>
        <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:10px">
          <button type="button" class="btn btn--ghost btn--sm" id="sw-confirm-no">Cancel</button>
          <button type="button" class="btn btn--sm" id="sw-confirm-yes" style="background:var(--severity-critical);color:#fff">Mark unauthorized</button></div></div>`;
      wrap.classList.add('is-open');
      $('sw-confirm-yes').focus();
      const close = ok => { wrap.classList.remove('is-open'); done(ok); };   // only its own buttons close it
      $('sw-confirm-no').onclick = () => close(false);
      $('sw-confirm-yes').onclick = () => close(true);
    });
  }
  document.querySelectorAll('[data-bulk]').forEach(b => b.addEventListener('click', async () => {
    const decision = b.dataset.bulk, ids = [...chosen.keys()];
    if (!ids.length) return;
    if (decision === 'unauthorized' && !(await confirmBulk(ids.length))) return;
    document.querySelectorAll('[data-bulk]').forEach(x => { x.disabled = true; });
    $('sw-bulk-msg').textContent = 'Saving...';
    const r = await fetch(`${API}/bulk-status`, { method: 'PUT', headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ ids, status: decision, note: $('sw-bulk-note').value.trim() || null }) }).catch(() => null);
    document.querySelectorAll('[data-bulk]').forEach(x => { x.disabled = false; });
    if (!r || !r.ok) {
      $('sw-bulk-msg').textContent = r && r.status === 422 ? 'The note can\'t contain < or >.' : 'Could not save. Nothing was changed.';
      return;
    }
    const d = await r.json();
    const word = { approved: 'approved', unauthorized: 'marked unauthorized', unreviewed: 'set back to unreviewed' }[decision];
    chosen.clear();
    $('sw-bulk-note').value = '';
    window.dispatchEvent(new Event('software-changed'));
    load();
    $('sw-bulk-msg').textContent = '';
    if (typeof toast === 'function') toast(`${n(d.updated)} title${d.updated === 1 ? '' : 's'} ${word}`, 'success');
    if (picked) detail(picked);
  }));

  document.querySelectorAll('#sw-status [data-status]').forEach(x => x.setAttribute('aria-pressed', String(x.dataset.status === status)));
  load();
  if (picked) detail(picked);
})();
