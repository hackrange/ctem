// The Priority Calculator's matching vulnerabilities: what in this estate meets the picks on one asset, most affected
// assets first. The server checks every pick and scopes the list to what this person may see; all text set as text.
window.PriorityMatches = (() => {
  const $ = (id) => document.getElementById(id);
  const API = '/api/v1/tools/priority-matrix/matches';
  let seq = 0;
  let timer = 0;
  let lastQ = '';
  let denied = false;
  let query = '';
  let ticker = 0;   // the picks the list on screen was made from   // Tools without vulnerability access: no list at all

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
    // Code and Web apps: the same CVE on another source's row, and proof on the finding itself
    if (!v.kev && v.kev_elsewhere) sig.appendChild(el('span', 'chip chip--critical pc-sig', 'KEV (another source)'));
    if (!v.exploit && v.exploit_elsewhere) sig.appendChild(el('span', 'chip chip--medium pc-sig', 'Exploit (another source)'));
    if (v.proof) sig.appendChild(el('span', 'chip chip--medium pc-sig', 'Proof: ' + v.proof_source + ' (' + num(v.proof) + ')'));
    if (!sig.childNodes.length) sig.textContent = 'None known';
    // where Automatable and Technical impact came from, so a value is never shown without its source
    const refine = el('div', 'pc-refine');
    [['automatable', 'Automatable'], ['impact', 'Impact']].forEach(([k, label]) => {
      const x = v[k];
      if (!x) return;
      refine.appendChild(el('span', null, label + ': ' + x.value + (x.source ? ' (' + x.source + ')' : '')));
    });
    if (refine.childNodes.length) sig.appendChild(refine);
    const count = el('td');
    const btn = el('button', 'btn btn--ghost btn--sm pc-assets-btn', num(v.assets) + ' of ' + num(v.affected));
    btn.type = 'button';
    btn.setAttribute('aria-expanded', 'false');
    btn.title = 'Show the ' + plural(v.assets, 'asset', 'assets') + ' that meet every pick';
    btn.addEventListener('click', () => toggle(tr, btn, v));
    count.appendChild(btn);
    count.append(...notes(v));
    tr.append(name, el('td', null, v.cve || ''), el('td', null, v.severity || ''),
      el('td', null, v.cvss == null ? '' : Number(v.cvss).toFixed(1)), sig, count);
    return tr;
  }

  // a range badge and what the tools say: shown next to the result, never applied to it
  function notes(v) {
    const out = [];
    if (v.range_assets && v.range) {
      out.push(el('div', 'chip pc-sig pc-range', num(v.range_assets) + ' criticality ' + (v.range.invariant ? 'not needed: ' : 'not set: ') + v.range.label.split(',')[0]));
    }
    if (v.not_exploitable) out.push(el('div', 'text-muted text-sm', 'The tool says not exploitable on ' + num(v.not_exploitable) + ': confirm in the tool'));
    if (v.unlikely_reachable) out.push(el('div', 'text-muted text-sm', 'Unlikely reachable on ' + num(v.unlikely_reachable)));
    if (v.same_fix) out.push(el('div', 'text-muted text-sm', 'Same fix as ' + plural(v.same_fix, 'other listed id', 'other listed ids')));
    return out;
  }

  function levelCell(a) {
    if (a.level) return el('td', null, a.level + (a.level_source ? ' (' + a.level_source + ')' : ''));
    const td = el('td');
    td.appendChild(el('span', 'chip pc-sig pc-range', a.range ? a.range.label : 'Criticality not set'));
    return td;
  }

  // one vulnerability's matching assets, opened under its row: exactly the ones its count counts
  async function toggle(tr, btn, v) {
    const open = tr.nextElementSibling && tr.nextElementSibling.classList.contains('pc-assets-row') ? tr.nextElementSibling : null;
    if (open) { open.remove(); btn.setAttribute('aria-expanded', 'false'); return; }
    const row = el('tr', 'pc-assets-row');
    const cell = el('td', null, 'Loading the matching assets...');
    cell.colSpan = 6;
    row.appendChild(cell);
    tr.after(row);
    btn.setAttribute('aria-expanded', 'true');
    try {
      const r = await fetch(API + '/' + encodeURIComponent(v.id) + '/assets?' + query, { headers: { Accept: 'application/json' } });
      if (!r.ok) throw new Error(String(r.status));
      const d = await r.json();
      if (!d.assets.length) { cell.textContent = 'No asset meets every pick any more. Change a pick to refresh the list.'; return; }
      const list = el('table', 'data-table pc-assets');
      const head = el('tr');
      const derived = d.assets.some((a) => 'level' in a);
      (derived ? ['Asset', 'Type', 'Criticality and its source', 'Exposure from', 'Evidence', 'Last seen']
        : ['Asset', 'Type', 'Criticality', 'Operating system', 'Last seen']).forEach((h) => head.appendChild(el('th', null, h)));
      list.appendChild(el('thead')).appendChild(head);
      const body = list.appendChild(el('tbody'));
      d.assets.forEach((a) => {
        const row2 = el('tr');
        const host = el('td');
        const link = el('a', 'dt-link', a.hostname || 'Asset');
        link.href = '/devices/' + encodeURIComponent(a.id);
        host.appendChild(link);
        const seen = el('td', null, a.last_seen ? new Date(a.last_seen).toLocaleDateString() : '');
        const type = el('td', null, (a.type || '').replace(/_/g, ' '));
        if (derived) {
          const ev = [a.exploit_source ? 'Proof: ' + a.exploit_source : '', a.reach ? 'Reachability: ' + a.reach : '',
            a.not_exploitable ? 'The tool says not exploitable: confirm in the tool' : ''].filter(Boolean).join('. ');
          row2.append(host, type, levelCell(a), el('td', null, a.exposure_source || ''), el('td', null, ev), seen);
        } else {
          row2.append(host, type, el('td', null, a.criticality || ''), el('td', null, a.os || ''), seen);
        }
        body.appendChild(row2);
      });
      cell.replaceChildren(list);
      if (d.more) cell.appendChild(el('p', 'text-muted text-sm', 'The first 500 are shown.'));
    } catch (_) {
      cell.textContent = 'Could not load the matching assets. Try again.';
    }
  }

  function show(d) {
    const sum = $('pc-matches-sum');
    const skipped = d.not_assessable_assets
      ? ' ' + plural(d.not_assessable_assets, 'asset', 'assets') + ' with these picks have no business criticality, so they were left out as not assessable.'
      : '';
    const r = d.range;
    const ranged = d.range_assets && r
      ? ' ' + plural(d.range_assets, 'listed asset has', 'listed assets have') + ' no criticality set: '
        + (r.invariant ? 'at these picks they are ' + r.low_name + ' whatever it is (criticality not needed).'
          : 'at these picks they range from ' + r.low_name + ' to ' + r.high_name + ', and ' + r.low_name + ' is the floor.')
      : '';
    sum.textContent = (d.total_vulns
      ? plural(d.total_vulns, 'vulnerability', 'vulnerabilities') + ' on ' + plural(d.total_assets, 'asset', 'assets') + ' match.'
        + (d.total_vulns > d.vulns.length ? ' The first ' + num(d.vulns.length) + ' are listed; Export CSV has up to 5,000.' : '')
      : 'Nothing in your estate matches these picks right now.') + skipped + ranged;
    $('pc-matches-body').replaceChildren(...d.vulns.map(row));
    $('pc-matches-table').hidden = !d.vulns.length;
    $('pc-matches-csv').hidden = !d.vulns.length;
  }

  // working: shown the moment a pick changes, until that pick's answer (or a newer pick) arrives
  function busy(on) {
    clearInterval(ticker);
    $('pc-matches').setAttribute('aria-busy', on ? 'true' : 'false');
    $('pc-matches-busy').hidden = !on;
    if (!on) return;
    const t0 = Date.now();
    $('pc-matches-secs').textContent = '';
    $('pc-matches-busy-text').textContent = 'Searching your open findings...';
    ticker = setInterval(() => {
      const s = Math.round((Date.now() - t0) / 1000);
      $('pc-matches-secs').textContent = s + 's';
      if (s === 4) $('pc-matches-busy-text').textContent = 'Still searching: broad picks (no known exploit, internal) can take 10 seconds or so.';
    }, 1000);
  }

  async function load(q, mine) {
    try {
      const r = await fetch(API + '?' + q, { headers: { Accept: 'application/json' } });
      if (mine !== seq) return;
      busy(false);
      if (r.status === 404) { denied = true; $('pc-matches').hidden = true; return; }
      if (r.status === 429) { $('pc-matches-sum').textContent = 'The server is busy with other searches. Change a pick to try again.'; return; }
      if (!r.ok) throw new Error(String(r.status));
      const d = await r.json();
      if (mine !== seq) return;
      query = String(q);
      show(d);
    } catch (_) {
      if (mine === seq) { busy(false); $('pc-matches-sum').textContent = 'Could not load matching vulnerabilities. Try again.'; }
    }
  }

  // state: the calculator's picks; complete: the three required ones are set; scopeQuery(q) adds the type and its picks
  function update(state, complete, scopeQuery) {
    $('pc-matches').hidden = !complete || denied;
    if (!complete) { ++seq; clearTimeout(timer); busy(false); lastQ = ''; return; }
    const q = new URLSearchParams();
    ['exploitation', 'exposure', 'criticality'].forEach((k) => q.set(k, state[k]));
    ['automatable', 'impact'].forEach((k) => q.set(k, state[k] || 'Unknown'));   // Unknown lists only what has no value
    scopeQuery(q);
    if (String(q) === lastQ) return;   // nothing the list depends on changed
    lastQ = String(q);
    const mine = ++seq;
    clearTimeout(timer);
    $('pc-matches-csv').href = API + '.csv?' + q;
    busy(true);
    timer = setTimeout(() => load(q, mine), 300);   // one search per pause, not per click
  }

  return { update };
})();
