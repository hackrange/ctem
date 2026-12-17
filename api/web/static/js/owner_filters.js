// The owner filter row on the Vulnerabilities page and the Vulnerability Dashboard: one dropdown per tag role marked
// as a filter in Admin > Tag mapping (Executive owner, Technical owner, Application...), and optionally a device
// type. A choice is the tag focus (tag_focus.js), so it follows you between these pages and the device pages.
// Every option is set as text; the server checks each tag and type again.
window.OwnerFilters = (() => {
  const TYPES = [['server', 'Server'], ['workstation', 'Workstation'], ['network_device', 'Network device'], ['printer', 'Printer'],
                 ['phone', 'Phone'], ['camera', 'Camera'], ['storage', 'Storage (NAS)'], ['mainframe', 'Mainframe'],
                 ['cloud_instance', 'Cloud instance'], ['unknown', 'Unknown']];
  let box = null, o = {}, selects = [], typeSel = null, seq = 0, settle;
  const ready = new Promise(ok => { settle = ok; });   // the first set of dropdowns is in place (or couldn't be loaded)

  const option = (value, text) => { const el = document.createElement('option'); el.value = value; el.textContent = text; return el; };
  const picked = () => selects.map(s => s.value).filter(Boolean);
  // Focused tags no dropdown shows (set from a device page link, say): the page keeps its own chips for those
  const uncovered = () => { const have = new Set(selects.flatMap(s => [...s.options].map(op => op.value))); return TagFocus.get().filter(t => !have.has(t)); };
  const deviceType = () => (typeSel && !typeSel.hidden ? typeSel.value : '');
  const query = () => TagFocus.get().map(t => `&tag=${encodeURIComponent(t)}`).join('');

  function sync() {   // the dropdowns follow the focus (a chip removed elsewhere, another page's choice)
    const focus = TagFocus.get();
    selects.forEach(s => { const hit = [...s.options].find(op => op.value && focus.includes(op.value)); s.value = hit ? hit.value : ''; });
    if (o.onSync) o.onSync();
  }
  function showType() {
    if (!typeSel) return;
    const was = deviceType();
    typeSel.hidden = !(o.typesShown ? o.typesShown() : true);
    if (was && typeSel.hidden && o.onType) o.onType();   // a type left over from a tab it doesn't apply to
  }
  function draw(filters) {
    // A pick stays in its dropdown even when the other picks no longer list it
    const prev = Object.fromEntries(selects.filter(s => s.value).map(s => [s.id, [s.value, s.selectedOptions[0] ? s.selectedOptions[0].textContent : s.value]]));
    box.replaceChildren();
    const lead = document.createElement('span');
    lead.className = 'filter-bar__label';
    lead.textContent = 'Filter by';
    box.appendChild(lead);
    selects = [];
    filters.forEach(f => {
      const was = prev[`of-role-${f.key}`];
      if (!/^[a-z0-9_]+$/.test(f.key) || (!(f.options || []).length && !was)) return;   // nothing to pick on these assets
      const sel = document.createElement('select');
      sel.id = `of-role-${f.key}`;
      sel.className = 'filter-select';
      sel.title = f.name;
      sel.setAttribute('aria-label', f.name);
      sel.appendChild(option('', f.name));
      (f.options || []).forEach(op => sel.appendChild(option(op.tag, String(op.value).toUpperCase())));
      if (was && ![...sel.options].some(op => op.value === was[0])) sel.appendChild(option(was[0], was[1]));
      sel.addEventListener('change', () => TagFocus.set([...picked(), ...(o.strict ? [] : uncovered())]));
      box.appendChild(sel);
      selects.push(sel);
    });
    if (typeSel) box.appendChild(typeSel);
    const clear = document.createElement('button');
    clear.type = 'button';
    clear.className = 'btn btn--ghost btn--sm';
    clear.textContent = 'Clear';
    clear.addEventListener('click', () => {
      const hadType = deviceType();
      if (typeSel) typeSel.value = '';
      TagFocus.set([]);
      if (hadType && o.onType) o.onType();
    });
    box.appendChild(clear);
    box.hidden = !selects.length && !typeSel;
  }

  // Only the owners, applications and environments found on this tab's assets (hosts, repositories or sites), and
  // of those only the ones on the devices the other picks and the device type leave (FilterNarrow)
  async function refresh() {
    if (!box) return;
    const n = ++seq, asset = o.asset ? o.asset() : '';
    let data = {};
    try {
      data = (await FilterNarrow.load(asset, TagFocus.get(), deviceType())) || {};
    } catch (e) { /* no dropdowns then */ }
    if (n !== seq) return;   // a newer tab or pick is on its way
    draw(data.filters || []);
    showType();
    FilterNarrow.types(typeSel, data.device_types);
    sync();
    // strict: a page with no chips of its own never filters by a tag it can't show
    if (o.strict && uncovered().length) TagFocus.set(picked());
    settle();
  }

  // el: the row. opts: asset() -> 'hosts' | 'repositories' | 'sites' | '', types (add the device type dropdown),
  // typesShown() -> bool, type (its first value), onType() (the type changed), strict, onSync().
  function mount(el, opts) {
    box = el;
    o = opts || {};
    if (o.types) {
      typeSel = document.createElement('select');
      typeSel.id = 'of-type';
      typeSel.className = 'filter-select';
      typeSel.title = 'Device type';
      typeSel.setAttribute('aria-label', 'Device type');
      typeSel.appendChild(option('', 'All types'));
      TYPES.forEach(([v, t]) => typeSel.appendChild(option(v, t)));
      if (TYPES.some(([v]) => v === o.type)) typeSel.value = o.type;
      typeSel.addEventListener('change', () => { if (o.onType) o.onType(); refresh(); });
    }
    window.addEventListener('tag-focus-changed', refresh);   // a pick here or elsewhere narrows the others
    return refresh();
  }

  return { mount, refresh, ready, query, deviceType, uncovered, clear: () => TagFocus.set([]) };
})();
