// Integrations > Device types (api/routes/device_types.py). Everything shown goes through textContent.
(() => {
  const $ = id => document.getElementById(id);
  let tags = [];
  const LABEL = { workstation: 'Workstation', server: 'Server', network_device: 'Network device', printer: 'Printer',
                  phone: 'Phone', camera: 'Camera', storage: 'Storage (NAS)', mainframe: 'Mainframe', unknown: 'Unknown' };
  function cell(row, text, right) {
    const td = row.insertCell();
    td.textContent = text;
    if (right) td.style.textAlign = 'right';
  }
  function chips() {
    const box = $('dt-chips');
    box.replaceChildren();
    if (!tags.length) {
      const none = document.createElement('span');
      none.className = 'text-sm text-muted';
      none.textContent = 'No agent tags.';
      box.appendChild(none);
    }
    tags.forEach((t, i) => {
      const chip = document.createElement('span');
      chip.className = 'chip';
      chip.textContent = t + ' ';
      const x = document.createElement('button');
      x.type = 'button';
      x.className = 'btn btn--sm';
      x.textContent = '×';
      x.setAttribute('aria-label', 'Remove ' + t);
      x.addEventListener('click', () => { tags.splice(i, 1); chips(); });
      chip.appendChild(x);
      box.appendChild(chip);
    });
  }
  async function load() {
    const r = await fetch('/api/v1/device-types', { headers: { Accept: 'application/json' } });
    if (!r.ok) { $('dt-msg').textContent = 'Couldn\'t load device types.'; return; }
    const d = await r.json();
    tags = d.agent_tags || [];
    chips();
    const list = $('dt-tags');
    list.replaceChildren();
    (d.tags || []).forEach(t => {
      const o = document.createElement('option');
      o.value = t.name;
      o.label = `${t.name} (${Number(t.devices).toLocaleString()} devices)`;
      list.appendChild(o);
    });
    const body = $('dt-summary').tBodies[0];
    body.replaceChildren();
    (d.summary || []).forEach(s => {
      const row = body.insertRow();
      cell(row, LABEL[s.device_type] || s.device_type);
      cell(row, s.confidence || 'not yet classified');
      cell(row, s.agent_capable === true ? 'Yes' : s.agent_capable === false ? 'No' : 'Not known');
      cell(row, Number(s.devices).toLocaleString(), true);
    });
  }
  function add() {
    const v = $('dt-add').value.trim();
    if (v && !tags.includes(v) && tags.length < 50) tags.push(v);
    $('dt-add').value = '';
    chips();
  }
  $('dt-add-btn').addEventListener('click', add);
  $('dt-add').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); add(); } });
  $('dt-form').addEventListener('submit', async e => {
    e.preventDefault();
    const r = await fetch('/api/v1/device-types', { method: 'PUT', headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
                                                    body: JSON.stringify({ agent_tags: tags }) });
    $('dt-msg').textContent = r.ok ? 'Saved. Devices are being reclassified.' : 'Couldn\'t save: tag names are 1-128 characters, up to 50.';
    if (r.ok) load();
  });
  load();
})();
