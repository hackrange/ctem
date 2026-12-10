// Admin > Risk model > Trusted networks: the company's own public addresses (office and VPN egress), one per line.
// A sign-in alert from one reads as the person's own, and hunts never call it an attacker. Admins only; every change
// is checked and audited on the server. All text is set as text.
window.TrustedNetworks = (() => {
  const API = '/api/v1/admin/trusted-networks';
  const pane = () => document.getElementById('pane-trusted-networks');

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
      throw new Error(typeof d.detail === 'string' ? d.detail : 'Check the addresses: one per line, like 203.0.113.7 or 203.0.113.0/24.');
    }
    if (!r.ok) throw new Error('The server refused that change.');
    return r.json();
  }

  function render(d) {
    const box = el('div', 'panel');
    box.style.cssText = 'padding:16px';
    box.appendChild(el('h2', 'panel__title', 'Trusted networks'));
    box.appendChild(el('p', 'text-sm text-muted', 'Your own public addresses, such as office and VPN internet addresses. '
      + 'A sign-in alert from one is read as the person\'s own, and a threat hunt is told the address is yours, not an '
      + 'attacker\'s. One address or network per line, /16 or narrower.'));
    const ta = el('textarea', 'form-input');
    ta.rows = 5;
    ta.setAttribute('aria-label', 'Trusted networks, one per line');
    ta.placeholder = '203.0.113.7\n198.51.100.0/24';
    ta.value = (d.networks || []).join('\n');
    const msg = el('p', 'text-sm');
    msg.setAttribute('role', 'status');
    msg.style.minHeight = '1.2em';
    const save = el('button', 'btn btn--primary btn--sm', 'Save');
    save.type = 'button';
    save.addEventListener('click', async () => {
      save.disabled = true;
      try {
        const got = await call('PUT', { networks: ta.value.split(/[\s,]+/).filter(Boolean) });
        ta.value = got.networks.join('\n');
        msg.textContent = `Saved ${got.networks.length} network${got.networks.length === 1 ? '' : 's'}.`;
        msg.style.color = '';
      } catch (e) {
        msg.textContent = e.message;
        msg.style.color = 'var(--severity-critical)';
      } finally {
        save.disabled = false;
      }
    });
    box.append(ta, el('div'), save, msg);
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
