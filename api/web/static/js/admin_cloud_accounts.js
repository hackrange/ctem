// Admin > Risk model > Cloud account classification: rate a cloud account High, Medium or Low, and the Priority
// Calculator gives its resources that criticality ("your account classification"). Admins only; every change is
// audited on the server. All text is set as text.
window.CloudAccounts = (() => {
  const API = '/api/v1/admin/cloud-accounts';
  const pane = () => document.getElementById('pane-cloud-accounts');
  let levels = ['High', 'Medium', 'Low'];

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
      throw new Error(typeof d.detail === 'string' ? d.detail : 'That change was refused.');
    }
    if (!r.ok) throw new Error('The server refused that change.');
    return r.json();
  }

  function row(a, msg) {
    const tr = el('tr');
    const key = a.key;
    const name = el('td');
    name.appendChild(el('div', null, a.account || a.account_id || 'No longer seen'));
    if (a.account && a.account_id) name.appendChild(el('div', 'text-muted text-sm', a.account_id));
    const sel = el('select', 'filter-select');
    sel.setAttribute('aria-label', 'Classification for ' + (a.account || a.account_id || 'this account'));
    [['', 'Not set'], ...levels.map((l) => [l, l])].forEach(([v, t]) => {
      const o = el('option', null, t);
      o.value = v;
      sel.appendChild(o);
    });
    sel.value = a.level || '';
    sel.addEventListener('change', async () => {
      sel.disabled = true;
      msg.style.color = 'var(--text-muted)';
      msg.textContent = 'Saving...';
      try {
        render(await call('PUT', { account: key, level: sel.value || null }));
        pane().querySelector('[role="status"]').textContent = 'Saved. Cloud priorities use it within a few minutes.';
      } catch (e) {
        sel.disabled = false;
        msg.style.color = 'var(--severity-critical)';
        msg.textContent = e.message;
      }
    });
    const cell = el('td');
    cell.appendChild(sel);
    tr.append(name, el('td', null, a.provider || ''), el('td', null, Number(a.resources || 0).toLocaleString()), cell);
    return tr;
  }

  function render(d) {
    levels = d.levels || levels;
    const box = el('div', 'panel');
    box.style.cssText = 'padding:16px;max-width:820px;margin-top:16px';
    box.appendChild(el('h2', 'panel__title', 'Cloud account classification'));
    box.appendChild(el('p', 'text-sm text-muted', 'Rate a cloud account High, Medium or Low. The Priority Calculator gives '
      + 'every Cloud resource in it that criticality, labeled your account classification. A criticality set on an asset '
      + 'still wins. Accounts left unset give a range instead of a guess.'));
    const msg = el('p', 'text-sm');
    msg.setAttribute('role', 'status');
    msg.style.minHeight = '1.2em';
    if (!d.accounts.length) {
      box.appendChild(el('p', 'text-sm text-muted', 'No cloud accounts yet. They appear here after a cloud configuration sync.'));
    } else {
      const t = el('table', 'data-table');
      const head = el('tr');
      ['Cloud account', 'Provider', 'Resources', 'Classification'].forEach((h) => head.appendChild(el('th', null, h)));
      t.appendChild(el('thead')).appendChild(head);
      const body = t.appendChild(el('tbody'));
      d.accounts.forEach((a) => body.appendChild(row(a, msg)));
      const wrap = el('div');
      wrap.style.overflow = 'auto';
      wrap.appendChild(t);
      box.appendChild(wrap);
    }
    box.appendChild(msg);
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
