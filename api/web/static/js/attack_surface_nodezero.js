// External IP Addresses > Edit settings > NodeZero scope sync (api/core/nodezero_sync.py). Shown only when the server says
// the Horizon3 integration is on; the server checks the permission, decides what is stale and audits every change.
(() => {
  'use strict';
  const API = '/api/v1/attack-surface/nodezero';
  const $ = id => document.getElementById(id);
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const when = v => (v ? new Date(v).toLocaleString() : '');
  let loaded = false, available = false;

  async function send(url, method, body) {
    const r = await fetch(url, { method, credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: body ? JSON.stringify(body) : undefined });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) {
      const d = data.detail;
      throw new Error(Array.isArray(d) ? d.map(x => x.msg).join('; ') : (d || `Request failed (${r.status})`));
    }
    return data;
  }
  const say = (text, bad) => { const m = $('nz-msg'); m.style.color = bad ? 'var(--severity-critical)' : ''; m.textContent = text; };

  function lastLine(l) {
    if (!l || !l.at) return 'Not run yet.';
    if (l.error) return `Last run ${when(l.at)}${l.daily ? ' (timer)' : ''}: skipped. ${l.error}`;
    return `Last run ${when(l.at)} by ${l.by}: removed ${(l.removed || []).length} stale, authorized ${l.authorized || 0}, ${l.kept} kept`
      + (l.verified === false ? '. NodeZero’s list didn’t match afterward: check the group in NodeZero.' : '.');
  }

  async function load() {
    const d = await send(API, 'GET');
    available = !!d.available;
    $('as-nz').hidden = !available;
    if (!available) return;
    const s = d.settings || {};
    $('nz-enabled').checked = !!s.enabled;
    $('nz-every').value = String(s.every || 0);
    $('nz-hour').value = String(s.hour ?? 5);
    $('nz-group').innerHTML = '<option value="">Pick an asset group</option>' + (d.groups || []).map(g =>
      `<option value="${esc(g.uuid)}"${g.uuid === s.group_uuid ? ' selected' : ''}>${esc(g.name)} (${esc(String(g.ips))} IPs in scope)</option>`).join('');
    $('nz-last').textContent = lastLine(d.last);
    if (window.NodeZeroGroups) window.NodeZeroGroups.fill(d);
  }

  function plan(p) {
    const stale = p.stale || [], unknown = p.unknown || [], auth = p.authorize || [];
    const row = (x, box) => `<tr>${box ? `<td><input type="checkbox" class="nz-pick" value="${esc(x.entry)}" aria-label="Remove ${esc(x.entry)}"></td>` : ''}
      <td class="text-mono">${esc(x.entry)}</td><td>${esc(x.was || x.why || '')}</td><td>${esc(x.last_seen ? when(x.last_seen) : '')}</td></tr>`;
    $('nz-plan').innerHTML = `
      <p class="text-sm"><strong>${esc(p.group.name)}</strong>: ${esc(String(p.total))} entries in scope. ${esc(String((p.current || []).length))} are ours now,
        <strong>${esc(String(stale.length))} stale</strong> (will be removed), ${esc(String(unknown.length))} CTEM has never known (kept unless you tick them).
        ${esc(String(auth.length))} of ours will be authorized${p.not_allowed ? `; ${esc(String(p.not_allowed))} can't be, by NodeZero's rules` : ''}.</p>
      ${stale.length ? `<details open><summary class="text-sm">Stale: will be removed (${esc(String(stale.length))})</summary>
        <table class="data-table no-cards"><thead><tr><th>Address</th><th>Was</th><th>Last ours</th></tr></thead><tbody>${stale.map(x => row(x, false)).join('')}</tbody></table></details>` : ''}
      ${unknown.length ? `<details><summary class="text-sm">Never known to CTEM: tick any to remove too (${esc(String(unknown.length))})</summary>
        <p class="text-sm text-muted">These may be systems CTEM doesn't track. Remove only addresses you know are no longer yours.</p>
        <table class="data-table no-cards"><thead><tr><th><input type="checkbox" id="nz-pick-all" aria-label="Tick all"></th><th>Address</th><th>Why</th><th></th></tr></thead><tbody>${unknown.map(x => row(x, true)).join('')}</tbody></table></details>` : ''}
      <div style="display:flex;gap:8px;align-items:center;margin-top:8px">
        <button type="button" class="btn btn--primary" id="nz-apply"${stale.length || auth.length ? '' : ' disabled'}>Remove stale and authorize</button>
        <span class="text-sm text-muted">NodeZero is changed only when you click this.</span></div>`;
    $('nz-plan').hidden = false;
    $('nz-plan').addEventListener('change', e => {
      if (e.target.id === 'nz-pick-all') $('nz-plan').querySelectorAll('.nz-pick').forEach(b => { b.checked = e.target.checked; });
      const n = $('nz-plan').querySelectorAll('.nz-pick:checked').length;
      $('nz-apply').disabled = !(stale.length || auth.length || n);
    });
    $('nz-apply').addEventListener('click', async () => {
      const picked = [...$('nz-plan').querySelectorAll('.nz-pick:checked')].map(b => b.value);
      const n = stale.length + picked.length;
      if (!confirm(`Remove ${n} address${n === 1 ? '' : 'es'} from "${p.group.name}" in NodeZero and authorize ${auth.length}?`)) return;
      const btn = $('nz-apply');
      btn.disabled = true;
      try {
        const out = await send(`${API}/apply`, 'POST', { remove: [...stale.map(x => x.entry), ...picked] });
        say(`Done: removed ${out.removed.length}, authorized ${out.authorized}, ${out.kept} kept.` + (out.verified ? '' : ' NodeZero’s list didn’t match afterward: check the group.'), !out.verified);
        $('nz-last').textContent = lastLine(out);
        $('nz-plan').hidden = true;
      } catch (e) { say(e.message, true); btn.disabled = false; }
    });
  }

  $('nz-save').addEventListener('click', async () => {
    try {
      await send(API, 'PUT', { enabled: $('nz-enabled').checked, group_uuid: $('nz-group').value || null,
        every: Number($('nz-every').value), hour: Number($('nz-hour').value) });
      say('Saved.');
    } catch (e) { say(e.message, true); }
  });
  $('nz-preview').addEventListener('click', async () => {
    const btn = $('nz-preview');
    btn.disabled = true; say('Reading NodeZero...');
    try { plan(await send(`${API}/preview`, 'GET')); say(''); } catch (e) { say(e.message, true); }
    finally { btn.disabled = false; }
  });

  window.NodeZeroSync = {
    toggle(open) {
      if (!open) { $('as-nz').hidden = true; return; }
      if (loaded) { $('as-nz').hidden = !available; return; }
      loaded = true;
      load().catch(e => { $('as-nz').hidden = false; say(e.message, true); });
    },
  };
})();

// CTEM's own groups in NodeZero, one per source (api/core/nodezero_sync.py managed_*)
(() => {
  'use strict';
  const API = '/api/v1/attack-surface/nodezero';
  const $ = id => document.getElementById(id);
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const LABEL = { fortigate: 'FortiGate WANs', cloud: 'Cloud', range: 'Public ranges', office: 'Offices' };
  async function send(url, method, body) {
    const r = await fetch(url, { method, credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: body ? JSON.stringify(body) : undefined });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) { const d = data.detail; throw new Error(Array.isArray(d) ? d.map(x => x.msg).join('; ') : (d || `Request failed (${r.status})`)); }
    return data;
  }
  const say = (t, bad) => { const m = $('nzm-msg'); m.style.color = bad ? 'var(--severity-critical)' : ''; m.textContent = t; };
  const lastLine = l => (!l || !l.at) ? 'Not synced yet.'
    : `Last sync ${new Date(l.at).toLocaleString()} by ${l.by}: ` + (l.groups || []).map(g => `${g.group} +${g.added} -${g.removed}, ${g.authorized} authorized`
      + (g.waiting ? `, ${g.waiting} waiting for NodeZero to find them` : '') + (g.note ? ` (${g.note})` : '') + (g.verified === false ? ' (check it in NodeZero)' : '')).join('; ');

  window.NodeZeroGroups = {
    fill(d) {
      const m = d.managed || {};
      $('nzm-enabled').checked = !!m.enabled;
      $('nzm-every').value = String(m.every || 0);
      $('nzm-hour').value = String(m.hour ?? 5);
      $('nzm-sources').innerHTML = Object.keys(LABEL).map(k => `<label class="text-sm" style="display:flex;gap:6px;align-items:center">
        <input type="checkbox" class="nzm-src" value="${esc(k)}"${(m.sources || []).includes(k) ? ' checked' : ''}> ${esc(LABEL[k])}
        <span class="text-muted">(${esc((m.names || {})[k] || '')})</span></label>`).join('');
      $('nzm-last').textContent = lastLine(d.managed_last);
    },
  };
  $('nzm-save').addEventListener('click', async () => {
    try {
      await send(`${API}/groups`, 'PUT', { enabled: $('nzm-enabled').checked, every: Number($('nzm-every').value), hour: Number($('nzm-hour').value),
        sources: [...document.querySelectorAll('.nzm-src:checked')].map(b => b.value) });
      say('Saved.');
    } catch (e) { say(e.message, true); }
  });
  $('nzm-preview').addEventListener('click', async () => {
    const btn = $('nzm-preview'); btn.disabled = true; say('Reading NodeZero...');
    try {
      const p = await send(`${API}/groups/preview`, 'GET');
      const any = p.groups.some(g => !g.skip && (!g.exists || g.add.length || g.remove.length));
      $('nzm-plan').innerHTML = `<table class="data-table no-cards"><thead><tr><th>Group</th><th>Ours now</th><th>In NodeZero</th><th>Add</th><th>Remove</th><th></th></tr></thead><tbody>
        ${p.groups.map(g => `<tr><td>${esc(g.group)}${g.exists ? '' : ' <span class="chip chip--info">new</span>'}</td><td>${esc(String(g.current))}</td>
          <td>${esc(String(g.in_group))}</td><td>${esc(String(g.add.length))}</td><td>${esc(String(g.remove.length))}</td><td class="text-sm text-muted">${esc(g.skip || '')}</td></tr>`).join('')}
        </tbody></table>
        <div style="display:flex;gap:8px;align-items:center;margin-top:8px"><button type="button" class="btn btn--primary" id="nzm-sync">Sync now</button>
        <span class="text-sm text-muted">${any ? 'Creates any new group, updates each to match, then authorizes ours.' : 'Already in step; Sync now still authorizes any newly found addresses.'}</span></div>`;
      $('nzm-plan').hidden = false;
      $('nzm-sync').addEventListener('click', async () => {
        if (!confirm('Update CTEM’s groups in NodeZero to match the current addresses and authorize ours?')) return;
        const b = $('nzm-sync'); b.disabled = true; say('Syncing...');
        try { const out = await send(`${API}/groups/sync`, 'POST'); say('Done.'); $('nzm-last').textContent = lastLine(out); $('nzm-plan').hidden = true; }
        catch (e) { say(e.message, true); b.disabled = false; }
      });
      say('');
    } catch (e) { say(e.message, true); } finally { btn.disabled = false; }
  });
})();
