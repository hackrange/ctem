// Cyber Threats > Alert rules: every accept, suppress and severity rule, to review what each hides, renew it within
// the same limits as making it, turn it off or remove it. Rules in api/core/alert_allow.py; all text goes through esc().
(() => {
  const $ = id => document.getElementById(id);
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const call = async (url, opts) => {
    const r = await fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json', 'Content-Type': 'application/json' }, ...opts });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(typeof d.detail === 'string' ? d.detail : 'The server refused that.');
    return d;
  };
  const inDays = n => new Date(Date.now() + n * 864e5).toISOString().slice(0, 10);
  const ACT = { accept: 'Accept', suppress: 'Suppress', severity: 'Change severity' };
  const STATE = { active: ['On', 'low'], expiring: ['Ends soon', 'medium'], expired: ['Ended', 'info'], off: ['Off', 'info'] };
  let data = { allows: [], counts: {} };

  function wanted(r) {
    const s = $('ar-state').value, a = $('ar-action').value, q = $('ar-q').value.trim().toLowerCase();
    if (a && r.action !== a) return false;
    if (s === 'review' && !(r.state === 'expiring' || r.unused)) return false;
    if (s === 'live' && !['active', 'expiring'].includes(r.state)) return false;
    if (['expiring', 'expired', 'off'].includes(s) && r.state !== s) return false;
    if (s === 'unused' && !r.unused) return false;
    return !q || [r.title, r.describe, r.created_by, r.reason, r.hostname].some(x => String(x || '').toLowerCase().includes(q));
  }

  function row(r) {
    const [label, tone] = STATE[r.state] || ['', 'info'];
    const ends = r.state === 'expired' ? `Ended ${esc(new Date(r.expires_at).toLocaleDateString())}`
      : `${esc(new Date(r.expires_at).toLocaleDateString())}<br><span class="text-sm text-muted">${esc(r.days_left)} day${r.days_left === 1 ? '' : 's'} left</span>`;
    const act = r.action === 'severity' ? `Change severity to ${esc(r.set_severity)}` : esc(ACT[r.action] || r.action);
    const last = r.last_hit_at ? `last ${esc(new Date(r.last_hit_at).toLocaleDateString())}` : 'never';
    const renewed = r.renewed_by ? `<br><span class="text-sm text-muted">renewed by ${esc(r.renewed_by)}</span>` : '';
    const live = ['active', 'expiring'].includes(r.state);
    return `<tr data-id="${esc(r.id)}">
      <td style="min-width:280px;overflow-wrap:anywhere"><span class="text-mono">${esc(r.title)}</span>
        ${r.source ? `<span class="text-sm text-muted"> (${esc(r.source)})</span>` : ''}
        <div class="text-sm text-muted">${r.describe ? `When ${esc(r.describe)}` : 'Every host and address'}</div>
        <div class="text-sm" style="margin-top:2px">Why: ${esc(r.reason)}</div></td>
      <td><span class="chip chip--${esc(tone)}">${esc(label)}</span><br>${act}
        ${r.unused ? '<br><span class="chip chip--medium" title="On for a month and matched nothing in the last month">Not matching anything</span>' : ''}</td>
      <td>${esc(r.hits)}<br><span class="text-sm text-muted">${last}</span></td>
      <td>${esc(r.created_by)}<br><span class="text-sm text-muted">${esc(r.created_at ? new Date(r.created_at).toLocaleDateString() : '')}</span>${renewed}</td>
      <td>${ends}</td>
      <td style="white-space:nowrap">
        <label class="text-sm" style="display:block">Renew to
          <input type="date" class="form-input ar-until" style="width:auto;display:inline-block;padding:2px 6px" min="${inDays(1)}" max="${inDays(Number(data.max_days) || 366)}"
                 value="${inDays(r.action === 'severity' ? 90 : 30)}" aria-label="New end date"></label>
        <button type="button" class="btn btn--ghost btn--sm" data-do="renew">Renew</button>
        <button type="button" class="btn btn--ghost btn--sm" data-do="${live || r.state === 'expired' ? 'off' : 'on'}">${live || r.state === 'expired' ? 'Turn off' : 'Turn on'}</button>
        <button type="button" class="btn btn--ghost btn--sm" data-do="delete">Remove</button></td></tr>`;
  }

  function render() {
    const c = data.counts || {};
    $('ar-counts').textContent = `${c.active || 0} on, ${c.expiring || 0} ending within ${data.expiring_days} days, `
      + `${c.unused || 0} not matching anything in ${data.unused_days} days, ${c.expired || 0} ended, ${c.off || 0} off`;
    const rows = data.allows.filter(wanted);
    $('ar-body').innerHTML = rows.length ? rows.map(row).join('')
      : '<tr><td colspan="6" class="text-sm text-muted">No rules here. Make one from an alert\'s page.</td></tr>';
  }

  function say(text, bad) {
    $('ar-msg').hidden = false;
    $('ar-msg').style.color = bad ? 'var(--severity-critical)' : '';
    $('ar-msg').textContent = text;
  }

  async function load() {
    try {
      data = await call('/api/v1/threat/allow');
      render();
    } catch (e) {
      $('ar-body').innerHTML = `<tr><td colspan="6" class="text-sm text-muted">${esc(e.message)}</td></tr>`;
    }
  }

  $('ar-body').addEventListener('click', async ev => {
    const b = ev.target.closest('button[data-do]');
    if (!b) return;
    const tr = b.closest('tr'), id = tr.dataset.id, what = b.dataset.do;
    const url = `/api/v1/threat/allow/${encodeURIComponent(id)}`;
    try {
      if (what === 'renew') {
        await call(url, { method: 'PUT', body: JSON.stringify({ expires_on: tr.querySelector('.ar-until').value, enabled: true }) });
        say('Renewed. The same limits as a new rule apply.');
      } else if (what === 'off' || what === 'on') {
        await call(url, { method: 'PUT', body: JSON.stringify({ enabled: what === 'on' }) });
        say(what === 'on' ? 'Turned on.' : 'Turned off. Matching alerts show again from now on.');
      } else if (what === 'delete') {
        if (!confirm('Remove this rule? Matching alerts show again. The Audit Log keeps a record.')) return;
        await call(url, { method: 'DELETE' });
        say('Removed.');
      }
      await load();
    } catch (e) {
      say(e.message, true);
    }
  });
  ['ar-state', 'ar-action'].forEach(id => $(id).addEventListener('change', render));
  $('ar-q').addEventListener('input', render);
  load();
})();
