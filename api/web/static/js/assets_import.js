// Asset Management import (preview, then apply), undo history and clear-all (api/routes/assets_import.py and
// assets_admin.py). The file goes up in 768 KB parts; nothing changes until Apply. Everything shown goes through esc().
(() => {
  const $ = id => document.getElementById(id);
  const J = { Accept: 'application/json' };
  const JP = { Accept: 'application/json', 'Content-Type': 'application/json' };
  const PART = 768 * 1024;
  const FIELDS = { user_id: 'Assigned to', status: 'Status', carrier: 'Carrier', tracking_number: 'Tracking',
    status_note: 'Note', serial_number: 'Serial', asset_model: 'Model', cost_center: 'Cost center', stockroom: 'Stockroom', location: 'Location', vendor: 'Vendor',
    warranty_expires: 'Warranty' };
  const WHO = { upn: 'by UPN', username: 'by username', name: 'by name', 'name+sign-in': 'by name, settled by last sign-in',
    'name+active': 'by name, the only active one', ambiguous: 'several people share the name', not_found: 'no match', blank: 'no assignee in file' };
  const num = n => Number(n || 0).toLocaleString();
  let plan = null, rowsKind = 'changes';

  function modal(title, body, foot) {
    $('am-modal-title').textContent = title;
    $('am-modal-body').innerHTML = body;
    $('am-modal-foot').innerHTML = foot || '<button class="btn btn--ghost btn--sm" data-am-close>Close</button>';
    $('am-modal').style.display = 'flex';
  }
  const close = () => { $('am-modal').style.display = 'none'; };

  function openImport() {
    plan = null;
    modal('Import asset records', `
      <p class="text-sm" style="margin-top:0">A CSV or XLSX with a column for the device name (or serial number). Anything else it has is used:
      assigned person (UPN, username, or name like "Jane Doe" or "Doe, Jane"), last signed-in user (to tell people with the same name apart),
      inventory status, carrier, tracking number, serial, model, cost center, stockroom and warranty date. Our own export reads straight back in.</p>
      <ul class="text-sm text-muted">
        <li>You see every change before anything is saved.</li>
        <li>Blank cells change nothing. Devices marked lost or stolen, and anything someone changed here in the last 7 days, are kept.</li>
        <li>People are matched only when exactly one person fits. The rest are listed for review, never guessed.</li>
        <li>Applying saves an undo snapshot for 14 days.</li>
      </ul>
      <input type="file" id="am-file" accept=".csv,.xlsx,text/csv,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" class="form-input">
      <div id="am-progress" class="text-sm text-muted" style="margin-top:8px"></div>`,
      '<button class="btn btn--ghost btn--sm" data-am-close>Cancel</button> <button class="btn btn--primary btn--sm" id="am-upload">Preview</button>');
    $('am-upload').addEventListener('click', upload);
  }

  async function upload() {
    const f = $('am-file').files[0];
    if (!f) { toast('Pick a file first', 'error'); return; }
    if (f.size > 64 * 1024 * 1024) { toast('The file is over 64 MB', 'error'); return; }
    $('am-upload').disabled = true;
    const id = Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, '0')).join('');
    const of = Math.max(1, Math.ceil(f.size / PART));
    try {
      let d = null;
      for (let n = 0; n < of; n++) {
        $('am-progress').textContent = n < of - 1 ? `Uploading ${Math.round((n / of) * 100)}%...` : 'Reading the file and matching devices and people...';
        const res = await fetch(`/api/v1/assets/import/part?upload=${id}&n=${n}&of=${of}`, {
          method: 'PUT', headers: { ...J, 'X-File-Name': f.name.replace(/[^\w .()-]/g, '_').slice(0, 120) },
          body: f.slice(n * PART, (n + 1) * PART),
        });
        d = await res.json().catch(() => ({}));
        if (!res.ok || d.ok === false) throw new Error(d.error || (typeof d.detail === 'string' ? d.detail : 'The upload failed'));
      }
      plan = d;
      preview();
    } catch (e) {
      $('am-progress').textContent = '';
      toast(e.message, 'error');
      $('am-upload').disabled = false;
    }
  }

  function preview() {
    const s = plan.summary;
    const cols = Object.entries(s.columns).map(([k, v]) => `${esc(k.replace(/_/g, ' '))}: <b>${esc(v.join(', '))}</b>`).join(' &middot; ');
    const who = Object.entries(s.people).map(([k, v]) => `<li>${esc(num(v))} ${esc(WHO[k] || k)}</li>`).join('');
    const fields = Object.entries(s.fields).map(([k, v]) => `${esc(FIELDS[k] || k)} ${esc(num(v))}`).join(', ');
    modal(`Preview: ${plan.file}`, `
      <div class="summary-grid">
        <div class="summary-card summary-card--info"><p class="summary-card__eyebrow">Rows</p><p class="summary-card__value">${esc(num(s.rows))}</p></div>
        <div class="summary-card summary-card--low"><p class="summary-card__eyebrow">New records</p><p class="summary-card__value">${esc(num(s.create))}</p></div>
        <div class="summary-card summary-card--medium"><p class="summary-card__eyebrow">Updated</p><p class="summary-card__value">${esc(num(s.update))}</p></div>
        <div class="summary-card summary-card--info"><p class="summary-card__eyebrow">Unchanged</p><p class="summary-card__value">${esc(num(s.same))}</p></div>
        <div class="summary-card summary-card--high"><p class="summary-card__eyebrow">Skipped</p><p class="summary-card__value">${esc(num(s.skip))}</p></div>
      </div>
      <p class="text-sm" style="margin:10px 0 4px">Columns used: ${cols}</p>
      <p class="text-sm" style="margin:4px 0">Fields changing: ${fields || 'none'}</p>
      <details class="text-sm"><summary>How people were matched</summary><ul>${who}</ul></details>
      <p class="text-sm">${esc(num(s.with_issues))} rows need a look and ${esc(num(s.kept))} keep something on purpose.
        <a href="/api/v1/assets/import/${encodeURIComponent(plan.plan)}/issues.csv">Download them as CSV</a></p>
      <div style="display:flex;gap:6px;margin:8px 0">
        <button class="btn btn--ghost btn--sm" data-kind="changes">Changes</button>
        <button class="btn btn--ghost btn--sm" data-kind="issues">Needs review</button>
        <button class="btn btn--ghost btn--sm" data-kind="kept">Kept</button>
      </div>
      <div id="am-rows" style="max-height:340px;overflow:auto"></div>
      <label class="text-sm" style="display:block;margin-top:10px"><input type="checkbox" id="am-ok"> I've reviewed the changes. Apply ${esc(num(s.create + s.update))} of them.</label>`,
      '<button class="btn btn--ghost btn--sm" data-am-close>Cancel</button> <button class="btn btn--primary btn--sm" id="am-apply" disabled>Apply</button>');
    $('am-ok').addEventListener('change', () => { $('am-apply').disabled = !$('am-ok').checked || !(s.create + s.update); });
    $('am-apply').addEventListener('click', apply);
    $('am-modal-body').querySelectorAll('[data-kind]').forEach(b => b.addEventListener('click', () => { rowsKind = b.dataset.kind; rows(); }));
    rowsKind = 'changes';
    rows();
  }

  const fmt = (f, v) => (v == null || v === '' ? '<span class="text-muted">(none)</span>' : esc(f === 'status' ? (v || 'in use').replace(/_/g, ' ') : v));

  async function rows() {
    const res = await fetch(`/api/v1/assets/import/${encodeURIComponent(plan.plan)}/rows?kind=${rowsKind}&limit=200`, { headers: J });
    if (!res.ok) { $('am-rows').innerHTML = '<p class="text-sm">That import has expired; upload the file again.</p>'; return; }
    const d = await res.json();
    $('am-rows').innerHTML = !d.rows.length ? '<p class="text-sm text-muted">None.</p>'
      : `<p class="text-sm text-muted">${esc(num(d.total))} rows${d.total > d.rows.length ? `, first ${esc(d.rows.length)} shown` : ''}</p>
      <table class="data-table"><thead><tr><th>Row</th><th>Device</th><th>Changes</th><th>Notes</th></tr></thead><tbody>
      ${d.rows.map(r => `<tr><td class="text-sm">${esc(r.row)}</td><td class="text-sm">${esc(r.host)}</td>
        <td class="text-sm">${Object.entries(r.changes).map(([f, [o, n]]) => `${esc(FIELDS[f] || f)}: ${fmt(f, o)} &rarr; ${fmt(f, n)}`).join('<br>')}</td>
        <td class="text-sm">${[...r.issues, ...r.kept].map(esc).join('<br>')}</td></tr>`).join('')}</tbody></table>`;
  }

  async function apply() {
    $('am-apply').disabled = true;
    const res = await fetch(`/api/v1/assets/import/${encodeURIComponent(plan.plan)}/apply`, { method: 'POST', headers: JP, body: JSON.stringify({ confirm: true }) });
    const d = await res.json().catch(() => ({}));
    if (!res.ok) { toast(typeof d.detail === 'string' ? d.detail : 'The import failed', 'error'); return; }
    close();
    toast(`Imported: ${num(d.created)} new, ${num(d.updated)} updated. You can undo it from Undo history.`, 'success');
    AM.refresh(); snaps();
  }

  // Step-up: the same 10-minute check as Admin > Maintenance
  function stepUp(needs) {
    return new Promise((resolve, reject) => {
      const want = needs.filter(n => n === 'password' || n === 'code');
      $('am-su-password').style.display = want.includes('password') ? '' : 'none';
      $('am-su-code').style.display = want.includes('code') ? '' : 'none';
      $('am-su-sso').style.display = want.length ? 'none' : '';
      $('am-su-password').value = ''; $('am-su-code').value = ''; $('am-su-err').textContent = '';
      $('am-stepup').style.display = 'flex';
      const done = ok => { $('am-stepup').style.display = 'none'; $('am-su-go').onclick = null; ok ? resolve() : reject(new Error('Cancelled')); };
      $('am-stepup').querySelectorAll('[data-su-cancel]').forEach(b => { b.onclick = () => done(false); });
      $('am-su-go').onclick = async () => {
        const res = await fetch('/api/v1/assets/step-up', { method: 'POST', headers: JP,
          body: JSON.stringify({ password: $('am-su-password').value || null, code: $('am-su-code').value || null }) });
        if (res.ok) { done(true); return; }
        const d = await res.json().catch(() => ({}));
        $('am-su-err').textContent = typeof d.detail === 'string' ? d.detail : 'That did not work. Try again.';
      };
    });
  }

  async function guarded(url, body) {
    for (let i = 0; i < 2; i++) {
      const res = await fetch(url, { method: 'POST', headers: JP, body: JSON.stringify(body) });
      if (res.status === 403 && res.headers.get('X-Step-Up') === 'required') {
        await stepUp((res.headers.get('X-Step-Up-Needs') || '').split(','));
        continue;
      }
      const d = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(typeof d.detail === 'string' ? d.detail : 'That didn\'t work');
      return d;
    }
    throw new Error('Confirm it\'s you first');
  }

  async function snaps() {
    const res = await fetch('/api/v1/assets/snapshots', { headers: J });
    if (!res.ok) return;
    const d = await res.json();
    $('am-snaps').innerHTML = !d.snapshots.length ? '<p class="text-sm text-muted" style="padding:0 14px 14px">Nothing to undo.</p>'
      : `<table class="data-table"><thead><tr><th>When</th><th>What</th><th>By</th><th>Records saved</th><th>Kept until</th><th></th></tr></thead><tbody>
      ${d.snapshots.map(s => `<tr><td class="text-sm">${esc(new Date(s.at).toLocaleString())}</td><td class="text-sm">${esc(s.reason)}</td>
        <td class="text-sm">${esc(s.by)}</td><td class="text-sm">${esc(num(s.records))}</td><td class="text-sm">${esc(new Date(s.expires_at).toLocaleDateString())}</td>
        <td class="text-sm">${s.restored_at ? `<span class="text-muted">restored by ${esc(s.restored_by)}</span>`
          : `<button class="btn btn--ghost btn--sm" data-restore="${esc(s.id)}" data-reason="${esc(s.reason)}">Restore</button>`}</td></tr>`).join('')}</tbody></table>`;
  }

  async function restore(id, reason) {
    const ok = window.confirm(`Put back the records this ${reason} changed? Devices it touched go back to how they were then, `
      + 'including any changes made to them since. This restore can itself be undone.');
    if (!ok) return;
    try {
      const d = await guarded(`/api/v1/assets/snapshots/${encodeURIComponent(id)}/restore`, { confirm: true });
      toast(`Restored ${num(d.restored)} records`, 'success');
      AM.refresh(); snaps();
    } catch (e) { if (e.message !== 'Cancelled') toast(e.message, 'error'); }
  }

  function openTruncate() {
    modal('Clear all asset records', `
      <p class="text-sm" style="margin-top:0"><b>This removes every assignment, inventory status and shipment record.</b>
      Devices, findings, sign-ins and everything else in CTEM stay exactly as they are.</p>
      <p class="text-sm">Export first if you want your own copy. A snapshot is kept for 14 days so it can be restored from Undo history.</p>
      <p class="text-sm">Type <b>CLEAR ASSET RECORDS</b> to confirm.</p>
      <input class="form-input" id="am-phrase" autocomplete="off" maxlength="40">`,
      '<button class="btn btn--ghost btn--sm" data-am-close>Cancel</button> <button class="btn btn--danger btn--sm" id="am-clear" disabled>Clear records</button>');
    $('am-phrase').addEventListener('input', () => { $('am-clear').disabled = $('am-phrase').value !== 'CLEAR ASSET RECORDS'; });
    $('am-clear').addEventListener('click', async () => {
      $('am-clear').disabled = true;
      try {
        const d = await guarded('/api/v1/assets/truncate', { confirm: 'CLEAR ASSET RECORDS' });
        close();
        toast(`Cleared ${num(d.cleared)} records. Restore them from Undo history within 14 days.`, 'success');
        AM.refresh(); snaps();
      } catch (e) { if (e.message !== 'Cancelled') toast(e.message, 'error'); $('am-clear').disabled = false; }
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    $('am-import').addEventListener('click', openImport);
    $('am-truncate').addEventListener('click', openTruncate);
    $('am-modal').addEventListener('click', e => { if (e.target === $('am-modal') || e.target.closest('[data-am-close]')) close(); });
    $('am-snaps').addEventListener('click', e => { const b = e.target.closest('[data-restore]'); if (b) restore(b.dataset.restore, b.dataset.reason); });
    snaps();
  });
})();
