// Hardening page: requests to except a posture check (GET /api/v1/posture-exception-requests). People who may accept
// posture checks approve or reject the ones waiting; everyone else sees their own and can withdraw one. The server
// decides who may do which. Everything goes through esc().
(() => {
  const API = '/api/v1/posture-exception-requests';
  const box = document.getElementById('hd-requests');
  if (!box) return;
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const day = s => (s ? new Date(s).toLocaleDateString() : '');
  const CHIP = { pending: 'chip--medium', approved: 'chip--low', rejected: 'chip--critical', withdrawn: 'chip--info' };
  const WORD = { pending: 'Waiting', approved: 'Approved', rejected: 'Rejected', withdrawn: 'Withdrawn' };

  async function call(url, opts) {
    const r = await fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json', 'Content-Type': 'application/json' }, ...opts });
    const b = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(typeof b.detail === 'string' ? b.detail : 'The server refused that.');
    return b;
  }

  function acts(r, d) {
    if (r.status !== 'pending') return esc(r.decided_by ? `${r.decided_by}${r.note ? ': ' + r.note : ''}` : '');
    const mine = r.mine ? `<button type="button" class="btn btn--ghost btn--sm" data-rq="withdraw" data-id="${esc(r.id)}">Withdraw</button>` : '';
    if (!d.can_decide || r.mine) return mine || '<span class="text-muted">Waiting for a decision</span>';
    return `<button type="button" class="btn btn--primary btn--sm" data-rq="approve" data-id="${esc(r.id)}">Approve</button>
      <button type="button" class="btn btn--ghost btn--sm" data-rq="reject" data-id="${esc(r.id)}">Reject</button>`;
  }

  function draw(d) {
    const list = d.requests.filter(r => r.status === 'pending').concat(d.requests.filter(r => r.status !== 'pending').slice(0, 10));
    box.hidden = !list.length;
    if (!list.length) return;
    box.innerHTML = `<h2>Exception requests <span class="text-sm text-muted">${esc(d.waiting)} waiting</span></h2>
      <div style="max-height:340px;overflow:auto"><table class="data-table"><thead><tr><th>Check</th><th>Where</th><th>Asked by</th><th>Why</th><th>Until</th><th>Status</th><th></th></tr></thead><tbody>
      ${list.map(r => `<tr><td class="text-sm">${esc(r.check)}</td>
        <td class="text-sm">${r.device_id ? `<a href="/devices/${encodeURIComponent(r.device_id)}#hardening">${esc(r.where)}</a>` : esc(r.where)}</td>
        <td class="text-sm text-muted">${esc(r.requested_by)}<div style="font-size:.74rem">${esc(day(r.created_at))}</div></td>
        <td class="text-sm" style="overflow-wrap:anywhere;max-width:340px">${esc(r.reason)}</td><td class="text-sm">${esc(day(r.expires_at))}</td>
        <td><span class="chip ${CHIP[r.status] || 'chip--info'}" style="font-size:.65rem">${esc(WORD[r.status] || r.status)}</span></td>
        <td class="text-sm">${acts(r, d)}</td></tr>`).join('')}</tbody></table></div><div class="text-sm" id="hd-rq-msg"></div>`;
  }

  async function load() {
    try { draw(await call(API)); } catch (err) { box.hidden = true; }
  }

  box.addEventListener('click', async e => {
    const b = e.target.closest('[data-rq]');
    if (!b) return;
    const id = encodeURIComponent(b.dataset.id), what = b.dataset.rq;
    try {
      if (what === 'withdraw') await call(`${API}/${id}`, { method: 'DELETE' });
      else {
        const note = what === 'reject' ? prompt('Why is this rejected? The person who asked sees it.', '') : '';
        if (note === null) return;
        await call(`${API}/${id}/${what}`, { method: 'POST', body: JSON.stringify({ note: note.trim().slice(0, 500) }) });
      }
      await load();
      document.dispatchEvent(new CustomEvent('posture-requests-changed'));
    } catch (err) {
      const m = document.getElementById('hd-rq-msg');
      if (m) { m.textContent = err.message; m.style.color = 'var(--severity-critical)'; }
    }
  });
  load();
})();
