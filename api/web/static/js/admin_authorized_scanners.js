// Admin > Risk model > Authorized scanners: the vulnerability scanners and pentest hosts allowed to scan the network.
// A vulnerability scanner's scanning, and anything from a pentest host, is filed under Suppressed, labeled; anything else
// from a scanner stays, labeled; nothing that fires ON a scanner, and nothing critical, is touched. Admins only; every change is checked and audited on the server. All text is set as text.
window.AuthorizedScanners = (() => {
  const API = '/api/v1/admin/authorized-scanners';
  const pane = () => document.getElementById('pane-authorized-scanners');

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  async function call(method, body) {
    const r = await fetch(API, { method, credentials: 'same-origin',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
    if (r.status === 422) {
      const d = await r.json().catch(() => ({}));
      throw new Error(typeof d.detail === 'string' ? d.detail : 'Check each scanner: an address or host name, and a label.');
    }
    if (!r.ok) throw new Error('The server refused that change.');
    return r.json();
  }

  function input(value, placeholder, label, width) {
    const i = el('input', 'form-input');
    i.value = value || '';
    i.placeholder = placeholder;
    i.setAttribute('aria-label', label);
    i.style.cssText = `width:${width};padding:4px 8px`;
    return i;
  }

  function kind(value) {
    const s = el('select', 'form-input');
    s.setAttribute('aria-label', 'Type');
    s.style.cssText = 'width:190px;padding:4px 8px';
    [['scanner', 'Vulnerability scanner'], ['pentest', 'Pentest host']].forEach(([v, t]) => {
      const o = el('option', null, t);
      o.value = v;
      o.selected = (value || 'scanner') === v;
      s.appendChild(o);
    });
    return s;
  }

  function line(list, e) {
    const row = el('div');
    row.className = 'as-row';
    row.style.cssText = 'display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin-bottom:4px';
    const x = el('button', 'btn btn--ghost btn--sm', '×');
    x.type = 'button';
    x.setAttribute('aria-label', 'Remove this scanner');
    x.addEventListener('click', () => row.remove());
    row.append(input(e.address, '10.0.0.5 or 10.0.0.0/28', 'Address or range', '200px'),
      input(e.host, 'scanner01', 'Host name', '200px'),
      input(e.label, 'Vulnerability scanner', 'Label', '240px'), kind(e.kind), x);
    list.appendChild(row);
  }

  function render(d) {
    const box = el('div', 'panel');
    box.style.cssText = 'padding:16px';
    box.appendChild(el('h2', 'panel__title', 'Authorized scanners'));
    box.appendChild(el('p', 'text-sm text-muted', 'Vulnerability scanners and pentest hosts allowed to scan your network. '
      + 'A Vulnerability scanner\'s scan and discovery alerts are filed under Suppressed, marked as from your scanner; its other '
      + 'detections stay in front of a person, marked. A Pentest host\'s alerts are all filed under Suppressed: use it only for a '
      + 'machine that does nothing but authorized tests. Only a tool that records the source itself counts (not a SIEM), and '
      + 'alerts that fire on the scanner itself (malware, a shell, stolen credentials) and critical alerts are never moved. '
      + 'Give an internal address or a range of up to 16 addresses (/28), and/or its host name.'));
    const list = el('div');
    (d.scanners || []).forEach(e => line(list, e));
    if (!(d.scanners || []).length) line(list, {});
    const add = el('button', 'btn btn--ghost btn--sm', 'Add a scanner');
    add.type = 'button';
    add.addEventListener('click', () => line(list, {}));
    const msg = el('p', 'text-sm');
    msg.setAttribute('role', 'status');
    msg.style.minHeight = '1.2em';
    const save = el('button', 'btn btn--primary btn--sm', 'Save');
    save.type = 'button';
    save.addEventListener('click', async () => {
      save.disabled = true;
      const scanners = [...list.querySelectorAll('.as-row')].map(r => {
        const [a, h, l] = [...r.querySelectorAll('input')].map(i => i.value.trim());
        return { address: a || null, host: h || null, label: l, kind: r.querySelector('select').value };
      }).filter(s => s.address || s.host || s.label);
      try {
        const got = await call('PUT', { scanners });
        render(got);
        pane().querySelector('[role="status"]').textContent = `Saved ${got.scanners.length} scanner${got.scanners.length === 1 ? '' : 's'}.`;
      } catch (e) {
        msg.textContent = e.message;
        msg.style.color = 'var(--severity-critical)';
        save.disabled = false;
      }
    });
    const bar = el('div');
    bar.style.cssText = 'display:flex;gap:8px;margin-top:8px';
    bar.append(add, save);
    box.append(list, bar, msg);
    pane().replaceChildren(box);
  }

  async function load() {
    try {
      render(await call('GET'));
    } catch (e) {
      pane().replaceChildren(el('p', 'text-sm text-muted', e.message));
    }
  }
  return { load };
})();
