// Asset Management: add an asset and edit one (api/routes/assets_edit.py for details; the device routes for who has
// it and its status, through DeviceAssign). Everything shown goes through esc(); the server checks every change.
window.AssetEdit = (() => {
  const $ = id => document.getElementById(id);
  const JP = { Accept: 'application/json', 'Content-Type': 'application/json' };
  const TYPES = [['workstation', 'Workstation or laptop'], ['server', 'Server'], ['phone', 'Phone or tablet'],
    ['network_device', 'Network device'], ['printer', 'Printer'], ['storage', 'Storage'], ['unknown', 'Other']];
  const opt = (v, l, cur) => `<option value="${esc(v)}"${v === (cur || '') ? ' selected' : ''}>${esc(l)}</option>`;
  const input = (id, label, val, extra = '') => `<label class="text-sm" style="display:block;margin:6px 0">${esc(label)}
    <input class="form-input" id="${id}" value="${esc(val || '')}" ${extra}></label>`;
  // Pick one already in use or type a new one: the browser filters the list as you type
  let picks = null;
  async function loadPicks() {
    if (picks) return picks;
    const res = await fetch('/api/v1/assets/choices', { headers: { Accept: 'application/json' } });
    picks = res.ok ? await res.json() : {};
    return picks;
  }
  const typeahead = (id, field, label, val, max) => input(id, label, val,
    `maxlength="${max}" data-field="${field}" placeholder="Pick one or type a new one"`);
  async function fillPicks() {
    const p = await loadPicks();
    document.querySelectorAll('#am-modal input[data-field]').forEach(el => {
      Typeahead.attach(el, () => p[el.dataset.field] || []);
    });
  }

  function open(title, body, foot) {
    $('am-modal-title').textContent = title;
    $('am-modal-body').innerHTML = body;
    $('am-modal-foot').innerHTML = foot;
    $('am-modal').style.display = 'flex';
  }
  const close = () => { $('am-modal').style.display = 'none'; };

  function detailFields(r) {
    return `<div style="display:grid;grid-template-columns:1fr 1fr;gap:0 12px">
      ${input('ae-serial', 'Serial number', r.serial_number, 'maxlength="64"')}
      ${typeahead('ae-model', 'asset_model', 'Model', r.asset_model, 128)}
      ${typeahead('ae-location', 'location', 'Location', r.location, 128)}
      ${typeahead('ae-cost', 'cost_center', 'Cost center', r.cost_center, 128)}
      ${typeahead('ae-stock', 'stockroom', 'Stockroom', r.stockroom, 128)}
      ${typeahead('ae-vendor', 'vendor', 'Vendor', r.vendor, 128)}
      ${input('ae-warranty', 'Warranty expires', r.warranty_expires, 'type="date"')}
    </div>`;
  }

  function statusFields(r) {
    const statuses = Object.entries(DeviceAssign.LABELS).map(([k, [l]]) => opt(k, l, r.status)).join('');
    const carriers = Object.entries(DeviceAssign.CARRIERS).map(([k, [l]]) => opt(k, l, r.carrier)).join('');
    return `<div style="display:flex;flex-wrap:wrap;gap:6px;align-items:end;margin:8px 0">
      <label class="text-sm">Status<br><select class="form-input" id="ae-status">${opt('', 'In use', r.status)}${statuses}</select></label>
      <label class="text-sm ae-ship">Carrier<br><select class="form-input" id="ae-carrier">${opt('', 'Carrier...', r.carrier)}${carriers}</select></label>
      <label class="text-sm ae-ship">Tracking number<br><input class="form-input" id="ae-tracking" maxlength="40" value="${esc(r.tracking_number || '')}"></label>
      <label class="text-sm" style="flex:1;min-width:12em">Status note<br><input class="form-input" id="ae-note" maxlength="256" value="${esc(r.status_note || '')}"></label>
    </div>`;
  }

  function syncShip() {
    const ship = $('ae-status').value === 'shipped';
    document.querySelectorAll('.ae-ship').forEach(el => { el.style.display = ship ? '' : 'none'; });
  }

  const details = () => ({
    serial_number: $('ae-serial').value.trim() || null, asset_model: $('ae-model').value.trim() || null,
    location: $('ae-location').value.trim() || null, cost_center: $('ae-cost').value.trim() || null,
    stockroom: $('ae-stock').value.trim() || null, vendor: $('ae-vendor').value.trim() || null, warranty_expires: $('ae-warranty').value || null,
  });

  async function send(method, url, body) {
    const res = await fetch(url, { method, headers: JP, body: JSON.stringify(body) });
    const d = await res.json().catch(() => ({}));
    if (res.ok) return d;
    if (res.status === 422) throw new Error('Check the values: names and numbers use letters, digits and simple punctuation; shipped needs a carrier and tracking number');
    throw new Error(typeof d.detail === 'string' ? d.detail : 'Not saved');
  }

  // Status only when it changed, through the same route as the device page
  async function saveStatus(id, r) {
    const status = $('ae-status').value || null, ship = status === 'shipped';
    const body = { status, note: status ? ($('ae-note').value.trim() || null) : null,
      carrier: ship ? ($('ae-carrier').value || null) : null,
      tracking_number: ship ? ($('ae-tracking').value.replace(/[\s-]+/g, '').toUpperCase() || null) : null };
    const same = (body.status || null) === (r.status || null) && (body.note || null) === (r.status_note || null)
      && (body.carrier || null) === (r.carrier || null) && (body.tracking_number || null) === (r.tracking_number || null);
    if (!same) await send('PUT', `/api/v1/devices/${encodeURIComponent(id)}/status`, body);
  }

  function edit(r) {
    if (!r) return;
    const who = r.user ? `${esc(r.user.name)} <span class="text-muted">${esc(r.user.username)}</span>` : '<span class="text-muted">No one</span>';
    open(`Edit ${(r.hostname || '').toUpperCase()}`, `
      <p class="text-sm" style="margin:0 0 6px">Assigned to: ${who}
        <button type="button" class="btn btn--ghost btn--sm" id="ae-assign">${r.user ? 'Change' : 'Assign'}</button>
        ${r.user ? '<button type="button" class="btn btn--ghost btn--sm" id="ae-unassign">Remove</button>' : ''}</p>
      ${statusFields(r)}${detailFields(r)}
      <p class="text-sm text-muted"><a href="/devices/${encodeURIComponent(r.device_id)}">Open the device page</a></p>`,
      '<button class="btn btn--ghost btn--sm" data-am-close>Cancel</button> <button class="btn btn--primary btn--sm" id="ae-save">Save</button>');
    syncShip();
    fillPicks();
    $('ae-status').addEventListener('change', syncShip);
    const dev = { id: r.device_id, hostname: r.hostname };
    const after = () => { close(); AM.refresh(); };
    $('ae-assign').addEventListener('click', () => { close(); DeviceAssign.open(dev, () => AM.refresh()); });
    if ($('ae-unassign')) $('ae-unassign').addEventListener('click', () => DeviceAssign.remove(dev, after));
    $('ae-save').addEventListener('click', async () => {
      $('ae-save').disabled = true;
      try {
        await send('PUT', `/api/v1/assets/${encodeURIComponent(r.device_id)}`, details());
        await saveStatus(r.device_id, r);
        picks = null;   // a new value joins the list next time
        toast('Saved', 'success');
        after();
      } catch (e) { toast(e.message, 'error'); $('ae-save').disabled = false; }
    });
  }

  function create() {
    open('New asset', `
      <p class="text-sm" style="margin-top:0">If CTEM already knows a device by this name, the record is added to it. Otherwise a new
      device is made (source: manual entry), and when your EDR, scanner or directory reports that name it joins the same device.</p>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:0 12px">
        ${input('ae-host', 'Device name', '', 'maxlength="253" placeholder="desktop001" autocomplete="off"')}
        <label class="text-sm" style="display:block;margin:6px 0">Type
          <select class="form-input" id="ae-type">${TYPES.map(([k, l]) => opt(k, l, 'workstation')).join('')}</select></label>
      </div>
      ${statusFields({})}${detailFields({})}`,
      '<button class="btn btn--ghost btn--sm" data-am-close>Cancel</button> <button class="btn btn--primary btn--sm" id="ae-create">Create and assign...</button>');
    syncShip();
    fillPicks();
    $('ae-status').addEventListener('change', syncShip);
    $('ae-create').addEventListener('click', async () => {
      const hostname = $('ae-host').value.trim();
      if (!hostname) { toast('Enter the device name', 'error'); return; }
      $('ae-create').disabled = true;
      try {
        const d = await send('POST', '/api/v1/assets', { hostname, device_type: $('ae-type').value, ...details() });
        await saveStatus(d.device_id, {});
        close();
        toast(d.new_device ? 'Asset created' : 'Record added to the existing device', 'success');
        AM.refresh();
        DeviceAssign.open({ id: d.device_id, hostname: d.hostname }, () => AM.refresh());   // who gets it; Cancel skips
      } catch (e) { toast(e.message, 'error'); $('ae-create').disabled = false; }
    });
  }

  document.addEventListener('DOMContentLoaded', () => { $('am-new').addEventListener('click', create); });
  return { edit, create, loadPicks };
})();
