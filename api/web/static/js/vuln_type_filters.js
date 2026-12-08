// The Vulnerabilities list's filters follow the type picked. Code: category (SAST, open-source package, secret, IaC),
// organization, application and repository. Web apps: site. Cloud: resource type. Infrastructure: KEV, pentest and
// location. The source list holds only the scanners that report that type, and CVSS reads as severity outside
// Infrastructure. Choices come from /api/v1/vulns/filters (only assets this person may see); everything set as text.
window.VulnTypeFilters = (() => {
  const $ = id => document.getElementById(id);
  const PICKS = { category: 'vf-category', org: 'vf-org', app: 'vf-app', repo: 'vf-repo', site: 'vf-site', resource_type: 'vf-rtype' };
  const CVSS = {
    infra: [['', 'Any CVSS'], ['9', '9.0+ critical'], ['7', '7.0+ high'], ['4', '4.0+ medium']],
    other: [['', 'Any severity'], ['9', 'Critical'], ['7', 'High and above'], ['4', 'Medium and above']],
  };
  const SEARCH = {
    infra: 'Title, CVE or scanner ID', code: 'Title, rule, file, package or CVE', web: 'Title or scanner ID',
    cloud: 'Check name or ID', all: 'Title, CVE or scanner ID',
  };
  const cache = {};
  let kind = 'infra', opts = {}, onChange = () => {};
  const pending = {};   // values from the link, applied once their choices arrive

  function fill(sel, first, items) {   // items: [[value, label]]
    const cur = pending[sel.dataset.key] ?? sel.value;
    sel.replaceChildren();
    [['', first], ...items].forEach(([v, t]) => {
      const o = document.createElement('option');
      o.value = v;
      o.textContent = t;
      sel.appendChild(o);
    });
    sel.value = items.some(([v]) => v === cur) ? cur : '';
    delete pending[sel.dataset.key];
  }

  function repos() {
    const org = $('vf-org').value, app = $('vf-app').value;
    const list = (opts.repos || []).filter(r => (!org || r.org === org) && (!app || (r.apps || []).includes(app))).map(r => [r.name, r.name]);
    fill($('vf-repo'), list.length === (opts.repos || []).length ? 'All repositories' : `All ${list.length} matching repositories`, list);
  }

  function show() {
    // Every control marked with the types it serves; hidden ones are cleared so they never filter unseen
    document.querySelectorAll('[data-types]').forEach(el => {
      if (el.tagName === 'OPTION') return;
      const on = kind === 'all' ? el.dataset.types.split(' ').includes('all') : el.dataset.types.split(' ').includes(kind);
      el.hidden = !on;
      if (!on) el.querySelectorAll('select').forEach(s => { if (s.dataset.key && s.value) s.value = ''; });
      if (!on && el.tagName === 'SELECT' && el.value) el.value = '';
    });
    const row = $('vl-type-row');
    row.hidden = !['code', 'web', 'cloud'].includes(kind);
    $('vl-type-label').textContent = { code: 'Code', web: 'Web apps', cloud: 'Cloud' }[kind] || '';
    const cv = $('filter-cvss'), was = cv.value;
    cv.replaceChildren();
    (kind === 'infra' || kind === 'all' ? CVSS.infra : CVSS.other).forEach(([v, t]) => {
      const o = document.createElement('option');
      o.value = v;
      o.textContent = t;
      cv.appendChild(o);
    });
    cv.value = was;
    $('search-input').placeholder = SEARCH[kind] || SEARCH.infra;
  }

  async function load() {
    const k = kind;
    if (!cache[k]) {
      try {
        const r = await fetch(`/api/v1/vulns/filters?type=${encodeURIComponent(k)}`, { headers: { Accept: 'application/json' } });
        cache[k] = r.ok ? await r.json() : {};
      } catch (e) { cache[k] = {}; }
    }
    if (k !== kind) return false;   // switched again while loading
    opts = cache[k];
    const src = $('filter-source'), before = pending.source ?? src.value;
    fill(src, 'All sources', (opts.sources || []).map(s => [s.value, s.label]));
    if (before && src.value !== before) {   // a link's source this list doesn't hold: keep it, labeled plainly
      const o = document.createElement('option');
      o.value = before;
      o.textContent = before;
      src.appendChild(o);
      src.value = before;
    }
    delete pending.source;
    if (k === 'code') {
      fill($('vf-category'), 'All categories', (opts.categories || []).map(c => [c.value, c.label]));
      fill($('vf-org'), 'All organizations', (opts.orgs || []).map(v => [v, v]));
      fill($('vf-app'), 'All applications', (opts.apps || []).map(v => [v, v]));
      $('vf-org').closest('label').hidden = !(opts.orgs || []).length;
      $('vf-app').closest('label').hidden = !(opts.apps || []).length;
      repos();
    } else if (k === 'web') {
      fill($('vf-site'), 'All sites', (opts.sites || []).map(v => [v, v]));
    } else if (k === 'cloud') {
      fill($('vf-rtype'), 'All resource types', (opts.resource_types || []).map(r => [r.value, r.label]));
    }
    return true;
  }

  function init(startKind, initial, changed) {
    kind = startKind;
    onChange = changed;
    Object.entries(PICKS).forEach(([k, id]) => {
      $(id).dataset.key = k;
      const v = initial.get(k);
      if (v) pending[k] = v;
    });
    if (initial.get('source')) pending.source = initial.get('source');
    $('vf-org').addEventListener('change', () => { repos(); onChange(); });
    $('vf-app').addEventListener('change', () => { repos(); onChange(); });
    ['vf-repo', 'vf-category', 'vf-site', 'vf-rtype'].forEach(id => $(id).addEventListener('change', () => onChange()));
    $('vf-clear').addEventListener('click', () => {
      Object.values(PICKS).forEach(id => { $(id).value = ''; });
      repos();
      onChange();
    });
    show();
    return load();
  }

  async function setKind(k) {
    kind = k;
    show();
    return load();
  }

  function params() {
    const out = {};
    Object.entries(PICKS).forEach(([k, id]) => {
      const el = $(id);
      // a link's pick counts before its list has arrived; otherwise only what's on screen
      const v = pending[k] ?? (el.closest('[hidden]') ? '' : el.value);
      if (v) out[k] = v;
    });
    return out;
  }

  return { init, setKind, params };
})();
