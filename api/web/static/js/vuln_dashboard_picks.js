// The Vulnerability Dashboard and SLA Report per-tab picks beyond Code's organization, application and repository (those stay in
// vuln_dashboard.js): Code's category, Web apps' site and Cloud's resource type. They share the dashboard's `code`
// picks object, so they travel in the link and reach the server the same way. Choices come from the server's answer
// (only what this viewer may see) and are set as text.
window.VdPicks = (() => {
  const $ = id => document.getElementById(id);
  const KEYS = { code: ['org', 'app', 'repo', 'category'], web: ['site'], cloud: ['resource_type'] };
  const SEL = { category: 'vd-category', site: 'vd-site', resource_type: 'vd-rtype' };
  const ALL = { category: 'All categories', site: 'All sites', resource_type: 'All resource types' };

  // The link's picks (the server checks each one; a stale one gets a 422 and is dropped)
  function fromLink(init) {
    const out = {};
    ['org', 'app', 'repo', ...Object.keys(SEL)].forEach(k => { out[k] = init.get(k) || ''; });
    return out;
  }

  function show(kind) {
    const row = $('vd-code-row');
    row.hidden = !KEYS[kind];
    row.querySelectorAll('[data-kinds]').forEach(el => { el.hidden = !el.dataset.kinds.split(' ').includes(kind); });
  }

  const labels = {};   // key -> {value: label}, for the subtitle
  function options(key, items, cur) {   // items: [[value, label]]
    labels[key] = Object.fromEntries(items);
    const sel = $(SEL[key]);
    sel.replaceChildren();
    [['', ALL[key]], ...items].forEach(([v, t]) => {
      const o = document.createElement('option');
      o.value = v;
      o.textContent = t;
      sel.appendChild(o);
    });
    sel.value = items.some(([v]) => v === cur) ? cur : '';
  }

  // f: the answer's filters; picks: the dashboard's picks object
  function fill(f, picks) {
    if (!f) return;
    if (f.code) options('category', (f.code.categories || []).map(c => [c.value, c.label]), picks.category);
    if (f.web) options('site', (f.web.sites || []).map(s => [s, s]), picks.site);
    if (f.cloud) options('resource_type', (f.cloud.resource_types || []).map(r => [r.value, r.label]), picks.resource_type);
  }

  // [key, value] pairs for the request: only this tab's picks
  function query(kind, picks) {
    return (KEYS[kind] || []).filter(k => picks[k]).map(k => [k, picks[k]]);
  }

  function clear(picks) {
    Object.keys(picks).forEach(k => { picks[k] = ''; });
    ['vd-org', 'vd-app', 'vd-repo', ...Object.values(SEL)].forEach(id => { if ($(id)) $(id).value = ''; });
  }

  function bind(picks, reload) {
    Object.entries(SEL).forEach(([k, id]) => $(id).addEventListener('change', () => { picks[k] = $(id).value; reload(); }));
  }

  // " (acme/api, application Shop, Secret)" for the subtitle; '' when nothing is picked
  function describe(kind, picks) {
    const name = k => (labels[k] && labels[k][picks[k]]) || picks[k];
    const parts = kind === 'code' ? [picks.repo || picks.org, picks.app && `application ${picks.app}`, picks.category && name('category')]
      : kind === 'web' ? [picks.site] : kind === 'cloud' ? [picks.resource_type && name('resource_type')] : [];
    const got = parts.filter(Boolean);
    return got.length ? ` (${got.join(', ')})` : '';
  }

  return { fromLink, show, fill, query, clear, bind, describe };
})();
