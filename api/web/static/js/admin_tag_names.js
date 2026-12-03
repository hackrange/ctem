// Admin > Tag mapping > Friendly names: show a value one way everywhere (edward.fritz@acme.example as Ed Fritz).
// Suggestions for owner email addresses come from the server; everything goes through esc().
window.TagNames = (() => {
  const API = '/api/v1/tag-roles/names';
  let names = [], sugs = [], dirty = false, el = null;

  async function call(method, body) {
    const res = await fetch(API, { method, credentials: 'same-origin', headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body) });
    const d = await res.json().catch(() => ({}));
    if (res.status === 422) throw new Error('Check the names: a value is up to 254 characters and a name up to 128.');
    if (!res.ok) throw new Error('The server refused that change.');
    if (d.ok === false) throw new Error(d.error || 'The server refused that change.');
    return d;
  }

  function draw() {
    if (!el) return;
    const sugRows = sugs.map((s, i) => `<tr><td><code>${esc(s.from)}</code></td>
        <td><input class="form-input" data-sug-to="${i}" value="${esc(s.to)}" maxlength="128" aria-label="Friendly name for ${esc(s.from)}" style="max-width:240px"></td>
        <td class="text-sm text-muted">${esc(s.why)}</td>
        <td style="white-space:nowrap"><button type="button" class="btn btn--ghost btn--sm" data-sug-ok="${i}">Use</button>
          <button type="button" class="btn btn--ghost btn--sm" data-sug-no="${i}">Dismiss</button></td></tr>`).join('');
    const rows = names.map((r, i) => `<tr><td><code>${esc(r.from)}</code></td>
        <td><input class="form-input" data-to="${i}" value="${esc(r.to)}" maxlength="128" aria-label="Friendly name for ${esc(r.from)}" style="max-width:240px"></td>
        <td><button type="button" class="btn btn--ghost btn--sm" data-del="${i}" aria-label="Remove">Remove</button></td></tr>`).join('');
    el.innerHTML = `<div class="panel" style="margin-bottom:12px">
      <div style="display:flex;gap:10px;align-items:center;flex-wrap:wrap">
        <strong>Friendly names</strong><span style="flex:1"></span>
        <button type="button" class="btn btn--primary btn--sm" id="tn-save"${dirty ? '' : ' disabled'}>Save names</button></div>
      <p class="text-sm text-muted" style="margin:4px 0 10px">When sources spell the same owner differently, for example one tags
        <code>exec_owner:jane.doe@acme.example</code> and another <code>owner:E-O: Jane Doe</code>, give the address a friendly name and
        CTEM shows and filters both as <em>Jane Doe</em>: in lists, dashboards and the SLA Report. Access rules by owner read these
        names too, so a rule for <em>Jane Doe</em> then also covers the assets tagged with her address. Tags are never changed; case is ignored.</p>
      ${sugs.length ? `<div style="margin-bottom:10px"><div style="display:flex;align-items:center;gap:8px;margin-bottom:4px">
          <b class="text-sm">Suggested (${sugs.length})</b>
          <button type="button" class="btn btn--ghost btn--sm" id="tn-all">Use all</button></div>
        <div style="overflow-x:auto"><table class="data-table"><thead><tr><th>Value</th><th>Show as</th><th>Why</th><th></th></tr></thead>
        <tbody>${sugRows}</tbody></table></div></div>` : ''}
      <div style="overflow-x:auto"><table class="data-table"><thead><tr><th>Value</th><th>Show as</th><th></th></tr></thead>
        <tbody>${rows || '<tr><td colspan="3" class="text-muted text-sm">No friendly names yet.</td></tr>'}</tbody></table></div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-top:8px">
        <input class="form-input" id="tn-from" maxlength="254" placeholder="Value, e.g. jane.doe@acme.example" style="max-width:300px">
        <input class="form-input" id="tn-to" maxlength="128" placeholder="Show as, e.g. Jane Doe" style="max-width:220px">
        <button type="button" class="btn btn--ghost btn--sm" id="tn-add">Add</button></div></div>`;
  }

  const touch = () => { dirty = true; const b = document.getElementById('tn-save'); if (b) b.disabled = false; };
  function add(from, to) {
    from = (from || '').trim(); to = (to || '').trim();
    if (!from || !to) return toast('Give the value and the name to show.', 'error');
    if (/[<>]/.test(from + to)) return toast("Please don't use < or >.", 'error');
    const i = names.findIndex(r => r.from.toLowerCase() === from.toLowerCase());
    if (i >= 0) names[i].to = to; else names.push({ from, to });
    sugs = sugs.filter(s => s.from.toLowerCase() !== from.toLowerCase());
    touch();
  }

  async function save() {
    try {
      names = (await call('PUT', { names })).names || [];
      dirty = false;
      try { sessionStorage.removeItem('ctem.tagLabels'); } catch (e) { /* private mode */ }
      toast('Friendly names saved', 'ok');
      draw();
    } catch (e) { toast(e.message, 'error'); }
  }

  function wire() {
    el.addEventListener('input', e => {
      const t = e.target;
      if (t.dataset.to != null) { names[+t.dataset.to].to = t.value; touch(); }
      if (t.dataset.sugTo != null) sugs[+t.dataset.sugTo].to = t.value;
    });
    el.addEventListener('click', e => {
      const b = e.target.closest('button');
      if (!b) return;
      if (b.id === 'tn-save') return save();
      if (b.id === 'tn-add') { add(document.getElementById('tn-from').value, document.getElementById('tn-to').value); return draw(); }
      if (b.id === 'tn-all') { sugs.slice().forEach(s => add(s.from, s.to)); return draw(); }
      if (b.dataset.del != null) { names.splice(+b.dataset.del, 1); touch(); return draw(); }
      if (b.dataset.sugOk != null) { const s = sugs[+b.dataset.sugOk]; add(s.from, s.to); return draw(); }
      if (b.dataset.sugNo != null) { sugs.splice(+b.dataset.sugNo, 1); return draw(); }
    });
  }

  async function mount(target) {
    if (!target) return;
    const fresh = el !== target;
    el = target;
    if (fresh) wire();
    if (!dirty) {
      try { const d = await call('GET'); names = d.names || []; sugs = d.suggestions || []; } catch (e) {
        el.innerHTML = `<div class="panel text-muted">${esc(e.message)}</div>`; return;
      }
    }
    draw();
  }
  return { mount };
})();
