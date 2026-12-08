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
  function options(key, items, cur, id = SEL[key], first = ALL[key]) {   // items: [[value, label]]
    labels[key] = Object.fromEntries(items);
    const sel = $(id);
    sel.replaceChildren();
    [['', first], ...items].forEach(([v, t]) => {
      const o = document.createElement('option');
      o.value = v;
      o.textContent = t;
      sel.appendChild(o);
    });
    sel.value = items.some(([v]) => v === cur) ? cur : '';
  }

  // Organization, application and repository, for a page that lets this module run them (bind's lists option);
  // the dashboard and SLA report run their own. Organization and application narrow the repository list.
  let lists = false, repos = [];
  function repoOptions(picks) {
    const list = repos.filter(r => (!picks.org || r.org === picks.org) && (!picks.app || (r.apps || []).includes(picks.app)));
    if (picks.repo && !list.some(r => r.name === picks.repo)) picks.repo = '';   // not under the organization or application picked
    options('repo', list.map(r => [r.name, r.name]), picks.repo, 'vd-repo',
            list.length === repos.length ? 'All repositories' : `All ${list.length} matching repositories`);
  }
  function fillLists(c, picks) {
    repos = c.repos || [];
    options('org', (c.orgs || []).map(v => [v, v]), picks.org, 'vd-org', 'All organizations');
    options('app', (c.apps || []).map(v => [v, v]), picks.app, 'vd-app', 'All applications');
    $('vd-org').closest('label').hidden = !(c.orgs || []).length;
    $('vd-app').closest('label').hidden = !(c.apps || []).length;   // no application tags mapped on any repository
    repoOptions(picks);
  }

  // f: the answer's filters; picks: the page's picks object
  function fill(f, picks) {
    if (!f) return;
    if (f.code && lists) fillLists(f.code, picks);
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

  function bind(picks, reload, opts = {}) {
    Object.entries(SEL).forEach(([k, id]) => $(id).addEventListener('change', () => { picks[k] = $(id).value; reload(); }));
    if (!opts.lists) return;
    lists = true;
    ['org', 'app', 'repo'].forEach(k => $(`vd-${k}`).addEventListener('change', () => {
      picks[k] = $(`vd-${k}`).value;
      if (k !== 'repo') repoOptions(picks);
      else if (picks.repo && !picks.org) {   // a repository picked first fills in its organization
        const r = repos.find(x => x.name === picks.repo);
        if (r && r.org) { picks.org = r.org; $('vd-org').value = r.org; }
      }
      reload();
    }));
    const btn = $('vd-code-clear');
    if (btn) btn.addEventListener('click', () => { clear(picks); repoOptions(picks); reload(); });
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
