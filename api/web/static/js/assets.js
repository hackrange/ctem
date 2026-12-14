// Asset Management page (api/routes/assets.py): summary cards, a filtered list of inventory records, received and
// track-now actions. Everything shown goes through esc(); the server re-checks every action.
window.AM = (() => {
  const $ = id => document.getElementById(id);
  const J = { Accept: 'application/json' };
  const VIEWS = [
    ['all', 'All records'], ['shipped', 'Shipped'], ['overdue', 'Shipped, not received in time'],
    ['delivered', 'Delivered, not confirmed received'], ['lost', 'Lost or stolen'], ['awaiting_return', 'Awaiting return'],
    ['pending', 'Pending fulfillment'], ['in_stock', 'In stock'], ['repair', 'In repair'], ['returned', 'Returned'],
    ['retired', 'Retired'], ['in_use', 'In use'], ['unassigned', 'No one assigned'],
  ];
  const CHIP = { shipped: 'info', lost: 'high', stolen: 'critical', awaiting_return: 'medium', pending: 'info',
                 in_stock: 'low', repair: 'medium', returned: 'low', retired: 'low' };
  const CARRIER_CHIP = { delivered: 'low', exception: 'critical', returned: 'high', out_for_delivery: 'info', in_transit: 'info' };
  const PAGE = 100;
  let state = { view: 'all', q: '', offset: 0, carrier: '', vendor: '', sort: '', dir: 'asc' }, summary = null, timer, rowsById = {};
  // [label, sort key]: every column but the buttons sorts; click again to reverse
  const COLS = [['Device', 'device'], ['Assigned to', 'user'], ['Status', 'status'], ['Shipment', 'shipment'],
    ['Location', 'location'], ['Serial', 'serial'], ['Model / vendor', 'model'], ['Warranty', 'warranty'],
    ['Last online', 'last_online'], ['', '']];

  function head() {
    return COLS.map(([l, k]) => {
      if (!k) return '<th></th>';
      const on = state.sort === k, arrow = on ? (state.dir === 'desc' ? ' &#9660;' : ' &#9650;') : '';
      return `<th data-sort="${esc(k)}" style="cursor:pointer;white-space:nowrap;user-select:none" title="Sort by ${esc(l.toLowerCase())}"
        aria-sort="${on ? (state.dir === 'desc' ? 'descending' : 'ascending') : 'none'}">${esc(l)}${arrow}</th>`;
    }).join('');
  }

  // A date, and past the limit a red badge with how many days it's been silent
  function onlineCell(r) {
    if (!r.last_online) return '<span class="text-muted">Never</span>';
    const limit = (summary && summary.offline_days) || 21, days = r.offline_days;
    const badge = days > limit ? ` <span title="Not seen for ${esc(days)} days" style="display:inline-flex;align-items:center;justify-content:center;min-width:1.9em;height:1.9em;padding:0 .35em;border-radius:999px;background:var(--severity-critical, #d33);color:#fff;font-size:.7rem;font-weight:600">${esc(days)}d</span>` : '';
    return `${esc(date(r.last_online))}${badge}`;
  }
  const CARRIER_NAMES = { ups: 'UPS', fedex: 'FedEx', usps: 'USPS', dhl: 'DHL', none: 'No carrier' };

  function filters(p) {
    if (state.carrier) p.set('carrier', state.carrier);
    if (state.vendor) p.set('vendor', state.vendor);
    return p;
  }

  // "UPS 12 (3 late), FedEx 4" for the Shipped card
  function byCarrier(s) {
    const e = Object.entries(s.shipped_by_carrier || {}).sort((a, b) => b[1].shipped - a[1].shipped);
    return e.map(([k, v]) => `${CARRIER_NAMES[k] || k} ${num(v.shipped)}${v.overdue ? ` (${num(v.overdue)} late)` : ''}`).join(', ');
  }

  const date = s => (s ? new Date(s).toLocaleDateString() : '');
  const num = n => Number(n || 0).toLocaleString();

  function card(label, value, view, tone, sub) {
    return `<div class="summary-card summary-card--${tone} stat-card--link" data-view="${esc(view)}" role="link" tabindex="0" aria-pressed="${String(state.view === view)}">
      <p class="summary-card__eyebrow">${esc(label)}</p><p class="summary-card__value">${esc(num(value))}</p>
      <p class="summary-card__label">${esc(sub || '')}</p></div>`;
  }

  async function loadSummary() {
    const res = await fetch('/api/v1/assets/summary', { headers: J });
    if (!res.ok) { $('am-cards').innerHTML = '<p class="text-sm">Couldn\'t load the summary.</p>'; return; }
    summary = await res.json();
    const c = summary.counts || {};
    $('am-cards').innerHTML = [
      card('Records', summary.records, 'all', 'info', `${num(summary.assigned)} assigned to someone`),
      card('Shipped', c.shipped, 'shipped', 'info', byCarrier(summary) || (summary.carriers.length ? `Tracking: ${summary.carriers.join(', ').toUpperCase()}` : 'No carrier tracking set up')),
      card('Not received', summary.overdue, 'overdue', 'high', `Shipped ${summary.overdue_days}+ days ago`),
      card('Delivered', summary.delivered_not_received, 'delivered', 'medium', 'Carrier says delivered, not confirmed'),
      card('Lost or stolen', (c.lost || 0) + (c.stolen || 0), 'lost', 'critical', `${num(c.stolen)} stolen`),
      card('Awaiting return', c.awaiting_return, 'awaiting_return', 'medium', ''),
    ].join('');
    $('am-danger').hidden = !summary.can_truncate;
  }

  function carrierCell(r) {
    if (!r.tracking_number) return '';
    const link = DeviceAssign.statusChip ? DeviceAssign.CARRIERS[r.carrier] : null;
    const a = link ? `<a class="dt-link" href="${esc(link[1](r.tracking_number))}" target="_blank" rel="noopener noreferrer">${esc(link[0])} ${esc(r.tracking_number)}</a>`
      : esc(r.tracking_number);
    const st = r.carrier_code ? ` <span class="chip chip--${CARRIER_CHIP[r.carrier_code] || 'info'}" style="font-size:.68rem" title="${esc(r.carrier_status || '')}">${esc(r.carrier_code.replace(/_/g, ' '))}</span>` : '';
    const eta = r.carrier_eta && r.carrier_code !== 'delivered' ? ` <span class="text-muted">ETA ${esc(date(r.carrier_eta))}</span>` : '';
    const del = r.delivered_at ? ` <span class="text-muted">${esc(date(r.delivered_at))}</span>` : '';
    return a + st + eta + del;
  }

  function statusCell(r) {
    const chip = r.status ? `<span class="chip chip--${CHIP[r.status] || 'info'}" style="font-size:.7rem" title="${esc(r.status_note || '')}">${esc(r.status_label)}</span>`
      : '<span class="text-muted text-sm">In use</span>';
    const since = r.status && r.status_at ? `<div class="text-muted" style="font-size:.72rem">${esc(date(r.status_at))}${r.shipped_days != null ? `, ${esc(r.shipped_days)} days` : ''}${r.status_by ? ` by ${esc(r.status_by)}` : ''}</div>` : '';
    const late = r.overdue ? ' <span class="chip chip--high" style="font-size:.68rem">overdue</span>' : '';
    const online = r.online_since_shipped ? ' <span class="chip chip--low" style="font-size:.68rem" title="It checked in after it shipped">online</span>' : '';
    return chip + late + online + since;
  }

  // The inventory's own location first; where CTEM places the device under it when that adds something
  function locCell(r) {
    const det = r.detected_location && r.detected_location !== r.location
      ? `<div class="text-muted" style="font-size:.72rem" title="Where CTEM places it (directory site, office, network)">${esc(r.detected_location)}</div>` : '';
    return esc(r.location || '') + det;
  }

  function actions(r) {
    const edit = `<button type="button" class="btn btn--ghost btn--sm" data-act="edit" data-id="${esc(r.device_id)}">Edit</button> `;
    if (r.status !== 'shipped') return edit;
    return edit + `<button type="button" class="btn btn--ghost btn--sm" data-act="received" data-id="${esc(r.device_id)}">Received</button>`
      + (r.tracking_number && summary && summary.carriers.includes(r.carrier)
        ? ` <button type="button" class="btn btn--ghost btn--sm" data-act="track" data-id="${esc(r.device_id)}">Track</button>` : '');
  }

  async function load() {
    const p = filters(new URLSearchParams({ view: state.view, offset: state.offset, limit: PAGE }));
    if (state.sort) { p.set('sort', state.sort); p.set('dir', state.dir); }
    if (state.q) p.set('q', state.q);
    const res = await fetch(`/api/v1/assets/records?${p}`, { headers: J });
    if (!res.ok) { $('am-table').innerHTML = '<p class="text-sm" style="padding:14px">Couldn\'t load records.</p>'; return; }
    const d = await res.json();
    rowsById = Object.fromEntries(d.records.map(r => [r.device_id, r]));
    $('am-total').textContent = `${num(d.total)} records`;
    $('am-prev').disabled = state.offset === 0;
    $('am-next').disabled = state.offset + PAGE >= d.total;
    $('am-table').innerHTML = !d.records.length
      ? '<p class="text-sm text-muted" style="padding:14px">Nothing here. Import a file, or assign devices and set their status from each device\'s page.</p>'
      : `<table class="data-table"><thead><tr>${head()}</tr></thead><tbody>
        ${d.records.map(r => `<tr>
          <td class="text-sm"><a class="dt-link" href="/devices/${encodeURIComponent(r.device_id)}">${esc((r.hostname || '').toUpperCase())}</a></td>
          <td class="text-sm">${r.user ? `${esc(r.user.name)} <span class="text-muted">${esc(r.user.username)}</span>` : '<span class="text-muted">-</span>'}</td>
          <td class="text-sm">${statusCell(r)}</td><td class="text-sm">${carrierCell(r)}</td>
          <td class="text-sm">${locCell(r)}</td>
          <td class="text-sm text-mono">${esc(r.serial_number || '')}</td><td class="text-sm">${esc(r.asset_model || '')}${r.vendor ? `<div class="text-muted" style="font-size:.72rem">${esc(r.vendor)}</div>` : ''}</td>
          <td class="text-sm">${esc(date(r.warranty_expires))}</td><td class="text-sm" style="white-space:nowrap">${onlineCell(r)}</td>
          <td class="text-sm" style="white-space:nowrap">${actions(r)}</td></tr>`).join('')}
        </tbody></table>`;
  }

  async function act(kind, id) {
    const res = await fetch(`/api/v1/assets/${encodeURIComponent(id)}/${kind === 'received' ? 'received' : 'track'}`, { method: 'POST', headers: J });
    const d = await res.json().catch(() => ({}));
    if (!res.ok) { toast(typeof d.detail === 'string' ? d.detail : 'That didn\'t work', 'error'); return; }
    if (kind === 'track' && d.error) toast(d.error, 'error');
    else toast(kind === 'received' ? 'Marked received' : 'Tracking updated', 'success');
    refresh();
  }

  function refresh() { loadSummary(); load(); }

  document.addEventListener('DOMContentLoaded', () => {
    $('am-view').innerHTML = VIEWS.map(([k, l]) => `<option value="${esc(k)}">${esc(l)}</option>`).join('');
    const want = new URLSearchParams(location.search).get('view');
    if (VIEWS.some(([k]) => k === want)) state.view = want;
    const asked = (new URLSearchParams(location.search).get('q') || '').slice(0, 100);   // from the search in the menu
    if (asked) { state.q = asked; $('am-q').value = asked; }
    $('am-view').value = state.view;
    $('am-view').addEventListener('change', () => { state = { ...state, view: $('am-view').value, offset: 0 }; load(); });
    $('am-q').addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(() => { state = { ...state, q: $('am-q').value.trim(), offset: 0 }; load(); }, 300); });
    $('am-prev').addEventListener('click', () => { state.offset = Math.max(0, state.offset - PAGE); load(); });
    $('am-next').addEventListener('click', () => { state.offset += PAGE; load(); });
    $('am-cards').addEventListener('click', e => {
      const c = e.target.closest('[data-view]');
      if (!c) return;
      state = { ...state, view: c.dataset.view, offset: 0 };
      $('am-view').value = state.view;
      load();
    });
    $('am-table').addEventListener('click', e => {
      const th = e.target.closest('th[data-sort]');
      if (th) {
        const k = th.dataset.sort;
        // first click ascending: A to Z, longest silent first, soonest warranty end first
        state = { ...state, dir: state.sort === k && state.dir === 'asc' ? 'desc' : 'asc', sort: k, offset: 0 };
        load();
        return;
      }
      const b = e.target.closest('button[data-act]');
      if (!b) return;
      if (b.dataset.act === 'edit') AssetEdit.edit(rowsById[b.dataset.id]);
      else act(b.dataset.act, b.dataset.id);
    });
    $('am-export').addEventListener('click', () => { location.href = `/api/v1/assets/export.csv?${filters(new URLSearchParams({ view: state.view }))}`; });
    $('am-carrier').innerHTML = `<option value="">Any carrier</option>` + Object.entries(CARRIER_NAMES).map(([k, l]) => `<option value="${esc(k)}">${esc(l)}</option>`).join('');
    $('am-carrier').addEventListener('change', () => { state = { ...state, carrier: $('am-carrier').value, offset: 0 }; load(); });
    $('am-vendor').addEventListener('change', () => { state = { ...state, vendor: $('am-vendor').value.trim(), offset: 0 }; load(); });
    $('am-vendor').addEventListener('input', () => { if (!$('am-vendor').value) { state = { ...state, vendor: '', offset: 0 }; load(); } });
    let vendors = [];
    Typeahead.attach($('am-vendor'), () => vendors, null, { pickOnly: true });
    fetch('/api/v1/assets/choices', { headers: J }).then(r => (r.ok ? r.json() : {})).then(c => { vendors = c.vendor || []; });
    refresh();
    const ed = new URLSearchParams(location.search).get('edit');   // from a device page
    if (ed) fetch(`/api/v1/assets/${encodeURIComponent(ed)}`, { headers: J })
      .then(r => (r.ok ? r.json() : null)).then(r => { if (r) AssetEdit.edit(r); });
  });
  return { refresh, $ };
})();
