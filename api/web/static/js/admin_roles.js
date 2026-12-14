// Admin > Roles: every role and what it may do. Built-in roles are read only; custom roles are built from the
// permission catalog by section, copied from another role, edited and deleted once nothing uses them. The server
// checks all of it (api/routes/admin_roles.py); this page only shows it. Everything shown goes through esc().
(() => {
  const API = '/api/v1/admin/roles';
  let catalog = null, roles = [];
  const $ = id => document.getElementById(id);
  const call = (url, opts) => window.fetchJson(url, opts);

  function dialog(id) {
    let d = $(id);
    if (d) return d;
    d = document.createElement('dialog');
    d.id = id;
    d.className = 'modal modal--wide';
    d.setAttribute('aria-labelledby', id + '-title');
    d.addEventListener('click', e => { if (e.target === d || e.target.closest('[data-close]')) d.close(); });
    document.body.appendChild(d);
    return d;
  }

  async function load() {
    const body = $('roles-tbody');
    try {
      if (!catalog) catalog = await call(`${API}/catalog`);
      roles = (await call(API)).roles || [];
      body.dataset.loaded = '1';
      body.innerHTML = roles.map(r => `<tr>
        <td><b>${esc(r.display_name)}</b><div class="text-muted text-sm"><code>${esc(r.name)}</code></div></td>
        <td>${r.builtin ? '<span class="chip chip--info">Built-in</span>' : '<span class="chip">Custom</span>'}</td>
        <td>${r.perms.length}</td>
        <td><button type="button" class="dt-link" style="background:none;border:0;padding:0;cursor:pointer"
          data-role-members="${esc(r.name)}" title="See who holds this role">${r.members}</button></td>
        <td style="white-space:nowrap">
          <button type="button" class="btn btn--ghost btn--sm" data-role-open="${esc(r.name)}">${r.builtin ? 'View' : 'Edit'}</button>
          <button type="button" class="btn btn--ghost btn--sm" data-role-copy="${esc(r.name)}">Copy</button>
          ${r.builtin ? '' : `<button type="button" class="btn btn--ghost btn--sm" data-role-delete="${esc(r.name)}">Delete</button>`}
        </td></tr>`).join('') || '<tr><td colspan="5" class="text-muted text-sm">No roles</td></tr>';
    } catch (e) { body.innerHTML = `<tr><td colspan="5" class="text-muted text-sm">${esc(e.message || "Couldn't load roles")}</td></tr>`; }
  }

  function sections(held, readOnly) {
    const locked = new Set(catalog.admin_only || []);
    return catalog.sections.map((s, i) => {
      const n = s.perms.filter(p => held.has(p.key)).length;
      const rows = s.perms.map(p => {
        const off = readOnly || locked.has(p.key);
        return `<label class="text-sm" style="display:flex;gap:8px;align-items:flex-start;padding:3px 0">
          <input type="checkbox" data-perm="${esc(p.key)}" ${held.has(p.key) ? 'checked' : ''} ${off ? 'disabled' : ''}>
          <span>${esc(p.label)}${locked.has(p.key) ? ' <span class="chip chip--info" style="font-size:.65rem">Admin role only</span>' : ''}${p.fleet_wide ? ' <span class="chip chip--info" style="font-size:.65rem" title="Shows data from every device, so it comes with See every device">Every device</span>' : ''}</span></label>`;
      }).join('');
      const all = readOnly ? '' : `<label class="text-sm" style="display:flex;gap:8px;padding:3px 0;font-style:italic"><input type="checkbox" data-section-all="${i}"> Select all in this section</label>`;
      return `<details data-section="${i}" ${n ? 'open' : ''} style="border:1px solid var(--border);border-radius:6px;padding:6px 10px;margin:6px 0">
        <summary style="cursor:pointer;display:flex;gap:8px;align-items:center"><b>${esc(s.section)}</b>
          <span class="text-muted text-sm" data-count>${n} of ${s.perms.length}</span></summary>
        <div style="padding:4px 0 2px 4px">${all}${rows}</div></details>`;
    }).join('');
  }

  function recount(box) {
    box.querySelectorAll('details[data-section]').forEach(d => {
      const boxes = [...d.querySelectorAll('input[data-perm]')], on = boxes.filter(b => b.checked).length;
      d.querySelector('[data-count]').textContent = `${on} of ${boxes.length}`;
      const all = d.querySelector('[data-section-all]');
      const open = boxes.filter(b => !b.disabled);
      if (all) all.checked = open.length > 0 && open.every(b => b.checked);
    });
  }

  // role: an existing role to view or edit; from: a role to copy into a new one; neither: a blank new role
  function editor(role, from) {
    const d = dialog('role-editor');
    const isNew = !role, readOnly = !!(role && role.builtin);
    const locked = catalog.admin_only || [];
    const held = new Set((role || from || { perms: [] }).perms.filter(k => readOnly || !locked.includes(k)));
    const title = readOnly ? role.display_name : isNew ? (from ? `Copy of ${from.display_name}` : 'New role') : `Edit ${role.display_name}`;
    d.innerHTML = `<div style="padding:16px 24px;max-height:88vh;overflow:auto">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:12px">
        <h2 id="role-editor-title" class="panel__title" style="margin:0">${esc(title)}</h2>
        <button type="button" class="btn btn--ghost btn--sm" data-close aria-label="Close">&#10005;</button></div>
      ${readOnly ? `<p class="text-sm text-muted">Built-in roles can't be changed. Copy one to start a custom role from it.</p>` : ''}
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px 12px;margin:10px 0">
        <label class="text-sm">Name<input id="re-name" class="form-input" maxlength="64" autocomplete="off"
          placeholder="e.g. desktop_support" ${isNew ? '' : 'disabled'} value="${esc(isNew ? '' : role.name)}"></label>
        <label class="text-sm">Display name<input id="re-display" class="form-input" maxlength="128" ${readOnly ? 'disabled' : ''}
          value="${esc(isNew ? (from ? `Copy of ${from.display_name}` : '') : role.display_name)}"></label>
        <label class="text-sm" style="grid-column:1/-1">Description<input id="re-desc" class="form-input" maxlength="512" ${readOnly ? 'disabled' : ''}
          value="${esc(isNew ? '' : (role.description || ''))}"></label>
      </div>
      <p class="text-sm text-muted" style="margin:4px 0">${readOnly ? 'What this role may do:' : 'Tick what members may do. They get this and nothing more; the devices they see still follow their tags and assignments unless you tick "See every device".'}</p>
      <div id="re-sections">${sections(held, readOnly)}</div>
      <p id="re-err" class="text-sm" role="alert" style="color:var(--severity-critical);min-height:1em"></p>
      <div style="display:flex;justify-content:flex-end;gap:8px">
        <button type="button" class="btn btn--ghost btn--sm" data-close>${readOnly ? 'Close' : 'Cancel'}</button>
        ${readOnly ? '' : `<button type="button" class="btn btn--primary btn--sm" id="re-save">${isNew ? 'Create role' : 'Save'}</button>`}
      </div></div>`;
    const box = $('re-sections');
    const FLEET = new Set(catalog.sections.flatMap(s => s.perms.filter(p => p.fleet_wide).map(p => p.key)));
    box.addEventListener('change', e => {
      if (e.target.matches('[data-section-all]')) {
        e.target.closest('details').querySelectorAll('input[data-perm]:not(:disabled)').forEach(b => { b.checked = e.target.checked; });
      }
      // A page that shows every device's data comes with "See every device", and goes without it (the server holds the same rule)
      const every = box.querySelector('input[data-perm="devices.all"]');
      const fleet = [...box.querySelectorAll('input[data-perm]')].filter(b => FLEET.has(b.dataset.perm));
      if (every && e.target === every && !every.checked) fleet.forEach(b => { b.checked = false; });
      else if (every && fleet.some(b => b.checked)) every.checked = true;
      recount(box);
    });
    recount(box);
    const save = $('re-save');
    if (save) save.addEventListener('click', async () => {
      const perms = [...box.querySelectorAll('input[data-perm]:checked:not(:disabled)')].map(b => b.dataset.perm);
      const body = { display_name: $('re-display').value.trim(), description: $('re-desc').value.trim() || null, perms };
      const err = $('re-err');
      err.textContent = '';
      if (!body.display_name) { err.textContent = 'Give it a display name.'; return; }
      if (isNew) {
        body.name = $('re-name').value.trim();
        if (!/^[a-z0-9_]{2,64}$/.test(body.name)) { err.textContent = 'Name: 2 to 64 lowercase letters, numbers and underscores.'; return; }
      }
      save.disabled = true;
      try {
        await call(isNew ? API : `${API}/${encodeURIComponent(role.name)}`, {
          method: isNew ? 'POST' : 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
        d.close();
        toast(isNew ? `Role "${body.display_name}" created` : 'Role saved', 'success');
        await load();
        if (typeof window.loadUsers === 'function') window.loadUsers();
      } catch (e) { err.textContent = e.message || "Couldn't save the role."; }
      finally { save.disabled = false; }
    });
    d.showModal();
  }

  async function remove(name) {
    const r = roles.find(x => x.name === name);
    if (!r || !confirm(`Delete the role "${r.display_name}"? This can't be undone.`)) return;
    try {
      await call(`${API}/${encodeURIComponent(name)}`, { method: 'DELETE' });
      toast('Role deleted', 'success');
      await load();
    } catch (e) { toast(e.message || "Couldn't delete the role", 'error'); }
  }

  async function members(name) {
    const m = dialog('role-members'), id = 'role-members-title';
    m.innerHTML = `<div style="padding:16px 24px;max-height:85vh;overflow:auto">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:12px">
        <h2 id="${id}" class="panel__title" style="margin:0">Role members</h2>
        <button type="button" class="btn btn--ghost btn--sm" data-close aria-label="Close">&#10005;</button></div>
      <div id="rm-body" style="margin-top:8px">Loading...</div></div>`;
    m.showModal();
    const body = $('rm-body');
    try {
      const d = await call(`${API}/${encodeURIComponent(name)}/members`);
      $(id).textContent = `${d.role.display_name || d.role.name} (${d.members.length}${d.more ? '+' : ''})`;
      body.innerHTML = `${d.role.description ? `<p class="text-sm text-muted" style="margin:0 0 8px">${esc(d.role.description)}</p>` : ''}${
        d.members.length ? `<table class="data-table" style="width:100%;font-size:13px"><thead><tr><th>Username</th><th>Name</th><th>Email</th>
          <th>Kind</th><th>Status</th><th>Last sign-in</th></tr></thead><tbody>${d.members.map(u => `<tr>
          <td><b>${esc(u.username)}</b></td><td>${esc(u.name || '--')}</td><td class="text-muted">${esc(u.email || '--')}</td><td>${esc(u.kind)}</td>
          <td>${u.active ? '<span class="chip chip--low">Active</span>' : '<span class="chip chip--info">Disabled</span>'}</td>
          <td class="text-muted">${esc(u.last_login ? new Date(u.last_login).toLocaleString() : 'Never')}</td></tr>`).join('')}</tbody></table>`
          : '<p class="text-sm text-muted">No one holds this role.</p>'}
        <p class="text-sm text-muted" style="margin:10px 0 0">Change someone's roles under Users > Edit.</p>`;
    } catch (e) { body.textContent = "Couldn't load this role's members."; }
  }

  document.addEventListener('click', e => {
    const t = e.target.closest('[data-role-members],[data-role-open],[data-role-copy],[data-role-delete],[data-role-new]');
    const pane = $('pane-roles');
    if (!t || !pane || !pane.contains(t)) return;
    const find = n => roles.find(r => r.name === n);
    if (t.dataset.roleMembers) members(t.dataset.roleMembers);
    else if (t.dataset.roleOpen && find(t.dataset.roleOpen)) editor(find(t.dataset.roleOpen), null);
    else if (t.dataset.roleCopy && find(t.dataset.roleCopy)) editor(null, find(t.dataset.roleCopy));
    else if (t.dataset.roleDelete) remove(t.dataset.roleDelete);
    else if ('roleNew' in t.dataset && catalog) editor(null, null);
  });
  window.loadRoles = load;
})();
