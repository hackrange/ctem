// The Priority Calculator's matching vulnerabilities: what in this estate meets the picks on one asset, most affected
// assets first. The server checks every pick and scopes the list to what this person may see; all text set as text.
window.PriorityMatches = (() => {
  const $ = (id) => document.getElementById(id);
  const API = '/api/v1/tools/priority-matrix/matches';
  let seq = 0;
  let timer = 0;
  let lastQ = '';
  let denied = false;   // Tools without vulnerability access: no list at all

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  const num = (v) => Number(v || 0).toLocaleString();
  const plural = (n, one, many) => num(n) + ' ' + (n === 1 ? one : many);

  function row(v) {
    const tr = el('tr');
    const name = el('td');
    const a = el('a', 'dt-link', v.title || 'Vulnerability');
    a.href = '/vulns/' + encodeURIComponent(v.id);
    name.appendChild(a);
    const sig = el('td');
    if (v.kev) sig.appendChild(el('span', 'chip chip--critical pc-sig', 'KEV'));
    if (v.pentest) sig.appendChild(el('span', 'chip chip--high pc-sig', 'Pentest'));
    if (v.exploit) sig.appendChild(el('span', 'chip chip--medium pc-sig', 'Exploit'));
    if (!sig.childNodes.length) sig.textContent = 'None known';
    tr.append(name, el('td', null, v.cve || ''), el('td', null, v.severity || ''),
      el('td', null, v.cvss == null ? '' : Number(v.cvss).toFixed(1)), sig, el('td', null, num(v.assets)));
    return tr;
  }

  function show(d) {
    const sum = $('pc-matches-sum');
    const skipped = d.not_assessable_assets
      ? ' ' + plural(d.not_assessable_assets, 'asset', 'assets') + ' with these picks have no business criticality, so they were left out as not assessable.'
      : '';
    sum.textContent = (d.total_vulns
      ? plural(d.total_vulns, 'vulnerability', 'vulnerabilities') + ' on ' + plural(d.total_assets, 'asset', 'assets') + ' match.'
        + (d.total_vulns > d.vulns.length ? ' The first ' + num(d.vulns.length) + ' are listed; Export CSV has up to 5,000.' : '')
      : 'Nothing in your estate matches these picks right now.') + skipped;
    $('pc-matches-body').replaceChildren(...d.vulns.map(row));
    $('pc-matches-table').hidden = !d.vulns.length;
    $('pc-matches-csv').hidden = !d.vulns.length;
  }

  async function load(q, mine) {
    $('pc-matches-sum').textContent = 'Searching your open findings... broad picks (no known exploit, internal) can take 10 seconds or so.';
    try {
      const r = await fetch(API + '?' + q, { headers: { Accept: 'application/json' } });
      if (mine !== seq) return;
      if (r.status === 404) { denied = true; $('pc-matches').hidden = true; return; }
      if (r.status === 429) { $('pc-matches-sum').textContent = 'The server is busy with other searches. Change a pick to try again.'; return; }
      if (!r.ok) throw new Error(String(r.status));
      show(await r.json());
    } catch (_) {
      if (mine === seq) $('pc-matches-sum').textContent = 'Could not load matching vulnerabilities. Try again.';
    }
  }

  // state: the calculator's picks; complete: the three required ones are set; scopeQuery(q) adds the type and its picks
  function update(state, complete, scopeQuery) {
    $('pc-matches').hidden = !complete || denied;
    if (!complete) { ++seq; clearTimeout(timer); lastQ = ''; return; }
    const q = new URLSearchParams();
    ['exploitation', 'exposure', 'criticality'].forEach((k) => q.set(k, state[k]));
    scopeQuery(q);
    if (String(q) === lastQ) return;   // a refinement changed: the list doesn't depend on it
    lastQ = String(q);
    const mine = ++seq;
    clearTimeout(timer);
    $('pc-matches-csv').href = API + '.csv?' + q;
    timer = setTimeout(() => load(q, mine), 300);   // one search per pause, not per click
  }

  return { update };
})();
