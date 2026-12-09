// What a priority assessment is about: the type switch and that type's picks, the same ones the Vulnerabilities page
// offers. Choices come from /api/v1/tools/priority-matrix/scope (only names this person may see), all set as text.
window.PriorityScope = (() => {
  const $ = (id) => document.getElementById(id);
  const KIND = { infra: 'Infrastructure', code: 'Code', web: 'Web apps', cloud: 'Cloud' };
  const PICKS = { infra: ['asset_type'], code: ['category', 'org', 'app', 'repo'], web: ['site'], cloud: ['resource_type'] };
  const SEL = { asset_type: 'pc-asset-type', category: 'pc-category', org: 'pc-org', app: 'pc-app', repo: 'pc-repo',
    site: 'pc-site', resource_type: 'pc-rtype' };
  const FIRST = { asset_type: 'Any asset type', category: 'All categories', org: 'All organizations', app: 'All applications',
    repo: 'All repositories', site: 'All sites', resource_type: 'All resource types' };
  const LABEL = { asset_type: 'Asset type', category: 'Category', org: 'Organization', app: 'Application', repo: 'Repository',
    site: 'Site', resource_type: 'Resource type' };
  const cache = {};
  const pending = {};   // picks from the link, kept until their list arrives (and dropped if it doesn't hold them)
  let kind = 'infra';
  let opts = {};
  let changed = () => {};

  function fill(key, items) {   // items: [[value, label]]
    const sel = $(SEL[key]);
    const cur = pending[key] ?? sel.value;
    sel.replaceChildren();
    [['', FIRST[key]], ...items].forEach(([v, t]) => {
      const o = document.createElement('option');
      o.value = v;
      o.textContent = t;
      sel.appendChild(o);
    });
    sel.value = items.some(([v]) => v === cur) ? cur : '';
    delete pending[key];
  }

  function repos() {
    const org = $('pc-org').value;
    const app = $('pc-app').value;
    const all = opts.repos || [];
    const list = all.filter((r) => (!org || r.org === org) && (!app || (r.apps || []).includes(app)));
    fill('repo', list.map((r) => [r.name, r.name]));
    $('pc-repo').options[0].textContent = list.length === all.length ? FIRST.repo : 'All ' + list.length + ' matching repositories';
  }

  function show() {
    document.querySelectorAll('#pc-kind [data-kind]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.kind === kind)));
    $('pc-type-label').textContent = KIND[kind];
    document.querySelectorAll('#pc-type-row [data-kinds]').forEach((l) => {
      const on = l.dataset.kinds.split(' ').includes(kind);
      l.hidden = !on;
      if (!on) l.querySelector('select').value = '';   // a hidden pick never describes the assessment
    });
  }

  async function load() {
    const k = kind;
    if (!cache[k]) {
      try {
        const r = await fetch('/api/v1/tools/priority-matrix/scope?type=' + encodeURIComponent(k), { headers: { Accept: 'application/json' } });
        cache[k] = r.ok ? await r.json() : {};
      } catch (_) { cache[k] = {}; }
    }
    if (k !== kind) return;   // switched again while loading
    opts = cache[k];
    const pairs = (list) => (list || []).map((v) => (typeof v === 'string' ? [v, v] : [v.value, v.label]));
    if (k === 'infra') fill('asset_type', pairs(opts.asset_types));
    if (k === 'code') {
      fill('category', pairs(opts.categories));
      fill('org', pairs(opts.orgs));
      fill('app', pairs(opts.apps));
      $('pc-org').closest('label').hidden = !(opts.orgs || []).length;
      $('pc-app').closest('label').hidden = !(opts.apps || []).length;
      $('pc-repo').closest('label').hidden = !(opts.repos || []).length;
      repos();
    }
    if (k === 'web') { fill('site', pairs(opts.sites)); $('pc-site').closest('label').hidden = !(opts.sites || []).length; }
    if (k === 'cloud') { fill('resource_type', pairs(opts.resource_types)); $('pc-rtype').closest('label').hidden = !(opts.resource_types || []).length; }
    changed();
  }

  function setKind(k) {
    if (!KIND[k] || k === kind) return;
    kind = k;
    show();
    changed();
    load();
  }

  // the picks on screen: [key, value, shown label]
  function picks() {
    return PICKS[kind].map((k) => {
      const sel = $(SEL[k]);
      // a link's pick counts only once its list confirms it: until then it labels nothing
      const o = sel.selectedIndex > 0 ? sel.options[sel.selectedIndex] : null;
      return [k, o ? sel.value : '', o ? o.textContent : ''];
    }).filter(([, v]) => v);
  }

  // "Infrastructure: Workstations" or "Code: Repository acme/api, Secret"
  function describe() {
    const got = picks().map(([k, , t]) => (k === 'asset_type' || k === 'category' || k === 'resource_type' ? t : LABEL[k] + ' ' + t));
    return KIND[kind] + (got.length ? ': ' + got.join(', ') : '');
  }

  function query(q) {
    q.set('type', kind);
    picks().forEach(([k, v]) => q.set(k, v));
  }

  function clear() {
    Object.values(SEL).forEach((id) => { $(id).value = ''; });
    Object.keys(pending).forEach((k) => delete pending[k]);
    repos();
  }

  function init(link, onChange) {
    changed = onChange;
    if (KIND[link.get('type')]) kind = link.get('type');
    Object.keys(SEL).forEach((k) => { const v = link.get(k); if (v) pending[k] = v; });
    $('pc-kind').addEventListener('click', (e) => {
      const b = e.target.closest('[data-kind]');
      if (b) setKind(b.dataset.kind);
    });
    $('pc-org').addEventListener('change', () => { repos(); changed(); });
    $('pc-app').addEventListener('change', () => { repos(); changed(); });
    ['pc-asset-type', 'pc-category', 'pc-site', 'pc-rtype'].forEach((id) => $(id).addEventListener('change', () => changed()));
    $('pc-repo').addEventListener('change', () => {
      const r = (opts.repos || []).find((x) => x.name === $('pc-repo').value);
      if (r && r.org && !$('pc-org').value) { $('pc-org').value = r.org; }   // a repository picked first fills in its organization
      changed();
    });
    $('pc-type-clear').addEventListener('click', () => { clear(); changed(); });
    show();
    load();
  }

  return { init, describe, query, clear, setKind, picks, kind: () => kind };
})();
