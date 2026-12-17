// External IP Addresses > Edit settings > Web sites (api/routes/attack_surface_sites.py): sites added by name (cut down
// to the name on the server) and Shodan's names under a domain to pick from. The server checks the permission,
// validates every name and audits each change.
(() => {
  'use strict';
  const API = '/api/v1/attack-surface/websites';
  const $ = id => document.getElementById(id);
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  let loaded = false;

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
  const say = (id, text, bad) => { const m = $(id); m.style.color = bad ? 'var(--severity-critical)' : ''; m.textContent = text; };

  async function load() {
    const d = await send(API, 'GET');
    const rows = d.sites || [];
    $('web-count').textContent = `${rows.length.toLocaleString()} listed`;
    $('web-list').innerHTML = rows.length ? `<table class="table text-sm"><thead><tr><th>Web site</th><th>Addresses</th><th>Added</th><th></th></tr></thead><tbody>`
      + rows.map(s => `<tr><td class="text-mono">${esc(s.host)}</td>
          <td class="text-mono">${(s.ips || []).length ? esc(s.ips.join(' ')) : '<span class="text-muted">not in DNS</span>'}</td>
          <td>${esc(s.added_by || '')}</td>
          <td><button type="button" class="btn btn--ghost btn--sm" data-web-remove="${esc(s.host)}">Remove</button></td></tr>`).join('')
      + '</tbody></table>' : '<p class="text-sm text-muted">None added yet.</p>';
  }

  async function add(text) {
    const d = await send(API, 'POST', { text });
    say('web-msg', `${d.added} added, ${d.already_listed} already listed` + ((d.not_names || []).length ? `; not web site names: ${d.not_names.join(', ')}` : ''));
    await load();
    return d;
  }

  function wire() {
    $('web-add').onclick = async () => {
      const text = $('web-paste').value.trim();
      if (!text) return;
      try { await add(text); $('web-paste').value = ''; } catch (e) { say('web-msg', e.message, true); }
    };
    $('web-list').onclick = async e => {
      const b = e.target.closest('[data-web-remove]');
      if (!b) return;
      try { await send(`${API}/${encodeURIComponent(b.dataset.webRemove)}`, 'DELETE'); await load(); } catch (err) { say('web-msg', err.message, true); }
    };
    $('web-discover').onclick = async () => {
      const domain = $('web-domain').value.trim();
      if (!domain) return;
      $('web-discover').disabled = true;
      say('web-dmsg', 'Asking Shodan...');
      try {
        const d = await send(`${API}/discover`, 'POST', { domain });
        const found = d.found || [];
        say('web-dmsg', `${found.length.toLocaleString()} names under ${d.domain}`);
        $('web-found').innerHTML = found.length ? `<table class="table text-sm"><thead><tr><th><input type="checkbox" id="web-all" aria-label="Pick all"></th><th>Name</th><th>Addresses Shodan has</th></tr></thead><tbody>`
          + found.map(f => `<tr><td>${f.listed ? '' : `<input type="checkbox" class="web-pick" value="${esc(f.host)}" aria-label="Add ${esc(f.host)}">`}</td>
              <td class="text-mono">${esc(f.host)}${f.listed ? ' <span class="text-muted">(listed)</span>' : ''}</td><td class="text-mono">${esc((f.ips || []).join(' '))}</td></tr>`).join('')
          + '</tbody></table><button type="button" class="btn btn--primary btn--sm" id="web-add-picked" style="margin-top:6px">Add the ticked names</button>' : '';
        if ($('web-all')) $('web-all').onchange = ev => document.querySelectorAll('.web-pick').forEach(c => { c.checked = ev.target.checked; });
        if ($('web-add-picked')) $('web-add-picked').onclick = async () => {
          const picked = [...document.querySelectorAll('.web-pick:checked')].map(c => c.value);
          if (!picked.length) return;
          try { await add(picked.join('\n')); $('web-found').innerHTML = ''; } catch (e) { say('web-msg', e.message, true); }
        };
      } catch (e) {
        say('web-dmsg', e.message, true);
      } finally {
        $('web-discover').disabled = false;
      }
    };
  }

  window.WebSites = {
    toggle(open) {
      $('as-web').hidden = !open;
      if (open && !loaded) { loaded = true; wire(); load().catch(e => say('web-msg', e.message, true)); }
    },
  };
})();
