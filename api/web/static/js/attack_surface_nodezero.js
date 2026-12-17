// External IP Addresses > Edit settings > NodeZero cleanup (api/core/nodezero_cleanup.py). Shown only when the server says
// the Horizon3 integration is on; the server checks the permission, decides what is stale and audits every change.
(() => {
  'use strict';
  const API = '/api/v1/attack-surface/nodezero';
  const $ = id => document.getElementById(id);
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const when = v => (v ? new Date(v).toLocaleString() : '');
  const n = v => esc(String(v ?? 0));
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
    if (l.error) return `Last run ${when(l.at)}${l.daily || l.timed ? ' (timer)' : ''}: skipped. ${l.error}`;
    if (l.removed_from_scopes === undefined) return `Last run ${when(l.at)} by ${l.by} (the earlier one-group cleanup).`;
    return `Last run ${when(l.at)} by ${l.by}: ${l.removed_from_scopes} stale entries removed from scopes, ${l.deauthorized} deauthorized, `
      + `${l.deleted} deleted from the inventory, ${l.authorized} current authorized.` + ((l.notes || []).length ? ' ' + l.notes.join(' ') : '');
  }

  // Save and run stay off until the saved settings are on the form: a form shown blank must never be saved over them
  const ready = on => ['nz-save', 'nz-preview'].forEach(id => { $(id).disabled = !on; });
  ready(false);

  async function load() {
    const d = await send(API, 'GET');
    available = !!d.available;
    $('as-nz').hidden = !available;
    if (!available) return;
    if (window.NodeZeroGroups) window.NodeZeroGroups.fill(d);
    const s = d.settings || {};
    $('nz-enabled').checked = !!s.enabled;
    $('nz-unknown').checked = !!s.unknown_stale;
    $('nz-inventory').checked = !!s.inventory;
    const picked = new Set(s.groups || []);
    $('nz-groups').innerHTML = (d.groups || []).map(g => `<label class="text-sm"><input type="checkbox" class="nz-group" value="${esc(g.uuid)}"`
      + `${picked.has(g.uuid) ? ' checked' : ''}> ${esc(g.name)} <span class="text-muted">(${n(g.ips)})</span></label>`).join('')
      || '<span class="text-sm text-muted">NodeZero shows no asset groups besides CTEM\'s own.</span>';
    syncAll();
    $('nz-every').value = String(s.every || 0);
    $('nz-hour').value = String(s.hour ?? 5);
    $('nz-last').textContent = lastLine(d.last);
    if (d.groups_error) {   // without NodeZero's groups, a save would drop the groups ticked before
      loaded = false;
      say(`${d.groups_error}. The cleanup can't be changed until NodeZero lists its groups; reopen Edit settings to try again.`, true);
      return;
    }
    ready(true);
  }

  const boxes = () => [...document.querySelectorAll('#nz-groups .nz-group')];
  function syncAll() {
    const b = boxes();
    $('nz-all').checked = b.length > 0 && b.every(x => x.checked);
    $('nz-all').indeterminate = b.some(x => x.checked) && !$('nz-all').checked;
  }
  $('nz-all').addEventListener('change', e => { boxes().forEach(x => { x.checked = e.target.checked; }); });
  $('nz-groups').addEventListener('change', syncAll);

  function plan(p) {
    const stale = p.stale || [], unknown = p.unknown || [], auth = p.authorize || [];
    const where = x => [x.inventory ? 'Assets > IPs' : '', ...(x.groups || [])].filter(Boolean).join(', ');
    const row = (x, box) => `<tr>${box ? `<td>${x.via_domain ? '' : `<input type="checkbox" class="nz-pick" value="${esc(x.entry)}" aria-label="Remove ${esc(x.entry)}"${p.unknown_stale ? ' checked disabled' : ''}>`}</td>` : ''}
      <td class="text-mono">${esc(x.entry)}</td><td>${esc(x.via_domain ? 'Found through a domain: kept' : (x.was || x.why || ''))}</td>
      <td>${esc(x.last_seen ? when(x.last_seen) : '')}</td><td class="text-sm">${esc(where(x))}</td></tr>`;
    const head = box => `<thead><tr>${box ? '<th><input type="checkbox" id="nz-pick-all" aria-label="Tick all"></th>' : ''}<th>Address</th><th>Was</th><th>Last ours</th><th>In NodeZero</th></tr></thead>`;
    $('nz-plan').innerHTML = `
      <p class="text-sm">The ticked parts of NodeZero hold <strong>${n(p.total)}</strong> addresses (${p.with_inventory ? `${n(p.inventory)} in Assets &gt; IPs, ` : ''}scopes of ${n(p.groups)} groups).
        ${n(p.current)} are ours now. <strong>${n(stale.length)} stale</strong> (removed, deauthorized and deleted).
        ${n(unknown.length)} CTEM has never known (${p.unknown_stale ? 'counted as stale, except those found through a domain' : 'kept unless you tick them'}).
        ${n(auth.length)} of ours will be authorized${p.not_allowed ? `; ${n(p.not_allowed)} can't be, by NodeZero's rules` : ''}.</p>
      ${stale.length ? `<details open><summary class="text-sm">Stale (${n(stale.length)})</summary>
        <table class="data-table no-cards">${head(false)}<tbody>${stale.map(x => row(x, false)).join('')}</tbody></table></details>` : ''}
      ${unknown.length ? `<details${p.unknown_stale ? ' open' : ''}><summary class="text-sm">Never known to CTEM (${n(unknown.length)})</summary>
        <p class="text-sm text-muted">These may be systems CTEM doesn't track. Remove only addresses you know are no longer yours.</p>
        <table class="data-table no-cards">${head(true)}<tbody>${unknown.map(x => row(x, true)).join('')}</tbody></table></details>` : ''}
      <div style="display:flex;gap:8px;align-items:center;margin-top:8px">
        <button type="button" class="btn btn--primary" id="nz-apply"${p.will_remove || auth.length ? '' : ' disabled'}>Clean up and authorize</button>
        <span class="text-sm text-muted" id="nz-apply-note"></span></div>`;
    $('nz-plan').hidden = false;
    const note = picked => {   // say why the button is off instead of leaving it greyed out
      const busy = p.will_remove || auth.length || picked;
      $('nz-apply').disabled = !busy;
      $('nz-apply-note').textContent = busy ? 'NodeZero is changed only when you click this.'
        : unknown.length ? 'Nothing to do yet: tick any addresses above that are no longer yours.'
          : 'Nothing to do: every address in NodeZero is current and already authorized.';
    };
    note(0);
    $('nz-plan').onchange = e => {   // one handler, however many times the preview runs
      if (e.target.id === 'nz-pick-all') $('nz-plan').querySelectorAll('.nz-pick:not(:disabled)').forEach(b => { b.checked = e.target.checked; });
      note($('nz-plan').querySelectorAll('.nz-pick:checked:not(:disabled)').length);
    };
    $('nz-apply').addEventListener('click', async () => {
      const picked = [...$('nz-plan').querySelectorAll('.nz-pick:checked:not(:disabled)')].map(b => b.value);
      const gone = p.will_remove + picked.length;
      if (!confirm(`Remove ${gone} address${gone === 1 ? '' : 'es'} from NodeZero (scopes, authorization and Assets > IPs) and authorize ${auth.length}?`)) return;
      const btn = $('nz-apply');
      btn.disabled = true;
      say('Cleaning up NodeZero...');
      try {
        const out = await send(`${API}/apply`, 'POST', { remove: picked });
        say('Done.');
        $('nz-last').textContent = lastLine(out);
        $('nz-plan').hidden = true;
      } catch (e) { say(e.message, true); btn.disabled = false; }
    });
  }

  const save = () => send(API, 'PUT', { enabled: $('nz-enabled').checked, unknown_stale: $('nz-unknown').checked, inventory: $('nz-inventory').checked,
        groups: boxes().filter(x => x.checked).map(x => x.value),
        every: Number($('nz-every').value), hour: Number($('nz-hour').value) });
  $('nz-save').addEventListener('click', async () => {
    try {
      await save();
      say('Saved.');
    } catch (e) { say(e.message, true); }
  });
  $('nz-preview').addEventListener('click', async () => {
    const btn = $('nz-preview');
    btn.disabled = true; say('Saving and reading NodeZero...');
    try { await save(); plan(await send(`${API}/preview`, 'GET')); say(''); } catch (e) { say(e.message, true); }
    finally { btn.disabled = false; }
  });

  window.NodeZeroSync = {
    toggle(open) {
      if (!open) { $('as-nz').hidden = true; return; }
      if (loaded) { $('as-nz').hidden = !available; return; }
      loaded = true;
      load().catch(e => { $('as-nz').hidden = false; loaded = false; say(`${e.message}. Reopen Edit settings to try again.`, true); });
    },
  };
})();

// CTEM's own groups in NodeZero, one per source (api/core/nodezero_sync.py managed_*)
(() => {
  'use strict';
  const API = '/api/v1/attack-surface/nodezero';
  const $ = id => document.getElementById(id);
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const LABEL = { fortigate: 'FortiGate WANs', cloud: 'Cloud', range: 'Public ranges', office: 'Offices', site: 'Web sites' };
  async function send(url, method, body) {
    const r = await fetch(url, { method, credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: body ? JSON.stringify(body) : undefined });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) { const d = data.detail; throw new Error(Array.isArray(d) ? d.map(x => x.msg).join('; ') : (d || `Request failed (${r.status})`)); }
    return data;
  }
  const say = (t, bad) => { const m = $('nzm-msg'); m.style.color = bad ? 'var(--severity-critical)' : ''; m.textContent = t; };
  const lastLine = l => (!l || !l.at) ? (l && l.error ? `Last sync failed: ${l.error}` : 'Not synced yet.')
    : (l.error_at && l.error_at > l.at ? `Sync ${new Date(l.error_at).toLocaleString()} by ${l.error_by} failed: ${l.error}. ` : '') + `Last sync ${new Date(l.at).toLocaleString()} by ${l.by}: ` + (l.groups || []).map(g => `${g.group} +${g.added} -${g.removed}`
      + (g.verified ? ', matches NodeZero' : '') + (g.note ? ` (${g.note})` : '')).join('; ') + `; ${l.authorized || 0} authorized` + (l.authorize_note ? ` (${l.authorize_note})` : '') + '.';
  const num = v => esc(Number(v || 0).toLocaleString());
  const daily = c => { const m = /^0 (\d+) /.exec(c || ''); return m ? `daily ${String(m[1]).padStart(2, '0')}:00 UTC` : 'not scheduled'; };

  ['nzm-save', 'nzm-preview'].forEach(id => { $(id).disabled = true; });   // until the saved settings are on the form
  window.NodeZeroGroups = {
    fill(d) {
      const m = d.managed || {};
      ['nzm-save', 'nzm-preview'].forEach(id => { $(id).disabled = false; });
      $('nzm-enabled').checked = !!m.enabled;
      $('nzm-every').value = String(m.every || 0);
      $('nzm-hour').value = String(m.hour ?? 5);
      $('nzm-discovery').value = m.discovery_hour == null ? '' : String(m.discovery_hour);
      $('nzm-sources').innerHTML = Object.keys(LABEL).map(k => `<label class="text-sm" style="display:flex;gap:6px;align-items:center">
        <input type="checkbox" class="nzm-src" value="${esc(k)}"${(m.sources || []).includes(k) ? ' checked' : ''}> ${esc(LABEL[k])}
        <span class="text-muted">(${esc((m.names || {})[k] || '')})</span></label>`).join('');
      $('nzm-last').textContent = lastLine(d.managed_last);
    },
  };
  $('nzm-save').addEventListener('click', async () => {
    try {
      const dh = $('nzm-discovery').value;
      await send(`${API}/groups`, 'PUT', { enabled: $('nzm-enabled').checked, every: Number($('nzm-every').value), hour: Number($('nzm-hour').value),
        discovery_hour: dh === '' ? null : Number(dh),
        sources: [...document.querySelectorAll('.nzm-src:checked')].map(b => b.value) });
      say('Saved.');
    } catch (e) { say(e.message, true); }
  });
  $('nzm-preview').addEventListener('click', async () => {
    const btn = $('nzm-preview'); btn.disabled = true; say('Reading NodeZero...');
    try {
      const p = await send(`${API}/groups/preview`, 'GET');
      const any = p.groups.some(g => !g.skip && (!g.exists || g.add.length || g.remove.length));
      const k = p.check || {};
      const inStep = !k.missing && !k.extra;
      const left = [k.no_address ? `${num(k.no_address)} without an address (a name only)` : '',
        k.shared ? `${num(k.shared)} sharing an address with another row` : '', k.not_public ? `${num(k.not_public)} not public` : '',
        k.too_wide ? `${num(k.too_wide)} ranges wider than /16` : '', k.other_source ? `${num(k.other_source)} from a source with no group` : '',
        k.cdn ? `${num(k.cdn)} web site addresses on a CDN (NodeZero tests those sites by name)` : ''].filter(Boolean);
      $('nzm-plan').innerHTML = `<div class="text-sm" style="margin-bottom:8px"><strong>Check:</strong> CTEM lists ${num(k.rows)} external IP addresses as ours;
        ${num(k.addresses)} distinct addresses go to NodeZero${left.length ? ` (${esc(left.join(', '))})` : ''}.
        ${(k.unpicked || []).length ? `Not synced: ${esc(k.unpicked.join(', '))}. ` : ''}NodeZero holds ${num(k.held)} of the ${num(k.picked)} picked
        <span class="chip ${inStep ? 'chip--low' : 'chip--high'}">${inStep ? 'in step' : `${num(k.missing)} missing, ${num(k.extra)} not ours`}</span></div>
        <table class="data-table no-cards"><thead><tr><th>Group</th><th>Ours now</th><th>In NodeZero</th><th>Add</th><th>Remove</th><th>Found by discovery</th><th>Discovery</th><th></th></tr></thead><tbody>
        ${p.groups.map(g => `<tr><td>${esc(g.group)}${g.exists ? '' : ' <span class="chip chip--info">new</span>'}</td><td>${num(g.current)}</td>
          <td>${num(g.in_group)}</td><td>${num(g.add.length)}</td><td>${num(g.remove.length)}</td><td>${g.found == null ? '' : num(g.found)}</td>
          <td class="text-sm">${esc(daily(g.discovery))}${g.last_discovery ? `<div class="text-muted">last ${esc(new Date(g.last_discovery + (/[zZ+]/.test(g.last_discovery.slice(-6)) ? '' : 'Z')).toLocaleString())}</div>` : ''}</td>
          <td class="text-sm text-muted">${esc(g.skip || '')}</td></tr>`).join('')}
        </tbody></table>
        <p class="text-sm text-muted" style="margin-top:4px">In NodeZero is the group's own address list (NodeZero's Scopes page, CIDRs). Found by discovery is NodeZero's Total IPs: the addresses its last discovery found, which is lower until discovery runs again.</p>
        <div style="display:flex;gap:8px;align-items:center;margin-top:8px"><button type="button" class="btn btn--primary" id="nzm-sync">Sync now</button>
        <span class="text-sm text-muted">${any ? 'Creates any new group, updates each to match, then authorizes ours.' : 'Already in step; Sync now still authorizes any newly found addresses.'}</span></div>`;
      $('nzm-plan').hidden = false;
      $('nzm-sync').addEventListener('click', async () => {
        if (!confirm('Update CTEM’s groups in NodeZero to match the current addresses and authorize ours?')) return;
        const b = $('nzm-sync'); b.disabled = true; say('Syncing...');
        try {
          const before = ((await send(`${API}/groups/last`, 'GET')).last || {});
          await send(`${API}/groups/sync`, 'POST');
          $('nzm-plan').hidden = true;
          const started = Date.now();
          say('Syncing with NodeZero in the background; this can take a few minutes...');
          for (;;) {   // the sync runs on a worker: wait for its result, up to 20 minutes
            await new Promise(r => setTimeout(r, 5000));
            const d = await send(`${API}/groups/last`, 'GET');
            const l = d.last || {};
            const fresh = (l.at && l.at !== before.at) || (l.error_at && l.error_at !== before.error_at);
            if (fresh || !d.running) {
              $('nzm-last').textContent = lastLine(l);
              if (l.error_at && l.error_at !== before.error_at) say(l.error, true); else say(fresh ? 'Done.' : 'The sync stopped; see the last sync below.', !fresh);
              break;
            }
            if (Date.now() - started > 20 * 60 * 1000) { say('Still running; check back in a few minutes.'); break; }
            say(`Syncing with NodeZero in the background (${Math.round((Date.now() - started) / 1000)} s)...`);
          }
        } catch (e) { say(e.message, true); b.disabled = false; }
      });
      say('');
    } catch (e) { say(e.message, true); } finally { btn.disabled = false; }
  });
})();
