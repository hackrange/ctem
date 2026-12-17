// Faceted owner dropdowns (api/core/tag_role_filters.py): each one lists only the values on the devices that match
// the picks in the others and the device type. A dropdown keeps its own pick even when the others don't list it.
// Every option is set as text; the server checks each tag and type again.
window.FilterNarrow = (() => {
  let seq = 0;
  const option = (value, text) => { const el = document.createElement('option'); el.value = value; el.textContent = text; return el; };

  async function load(asset, tags, type) {
    const q = new URLSearchParams();
    if (asset) q.set('asset', asset);
    (tags || []).slice(0, 10).forEach(t => q.append('tag', t));
    if (type) q.set('device_type', type);
    const r = await fetch(`/api/v1/tag-roles/filters?${q}`, { headers: { Accept: 'application/json' }, credentials: 'same-origin' });
    return r.ok ? r.json() : null;
  }

  // New choices for one role dropdown; its first option (the role's name) and its pick stay
  function refill(sel, choices) {
    const keep = sel.value, keepText = keep && sel.selectedOptions[0] ? sel.selectedOptions[0].textContent : '';
    const head = sel.options[0] ? sel.options[0].textContent : '';
    sel.replaceChildren(option('', head));
    (choices || []).forEach(op => sel.appendChild(option(op.tag, String(op.value).toUpperCase())));
    if (keep && ![...sel.options].some(o => o.value === keep)) sel.appendChild(option(keep, keepText));
    sel.value = keep;
  }

  // Hide device types no picked owner has; the chosen type always stays
  function types(sel, list) {
    if (!sel) return;
    [...sel.options].forEach(o => { o.hidden = !!(Array.isArray(list) && o.value && o.value !== sel.value && !list.includes(o.value)); });
  }

  // The Security Overview: its role dropdowns are "filter-role-<key>"
  async function update(asset, sels, typeSel) {
    const n = ++seq;
    let data = null;
    try { data = await load(asset, sels.map(s => s.value).filter(Boolean), typeSel && !typeSel.hidden ? typeSel.value : ''); } catch (e) { return; }
    if (!data || n !== seq) return;
    const byKey = Object.fromEntries((data.filters || []).map(f => [f.key, f.options]));
    sels.forEach(s => { const k = s.id.replace(/^filter-role-/, ''); if (k in byKey) refill(s, byKey[k]); });
    types(typeSel, data.device_types);
  }

  return { load, refill, types, update, option };
})();
