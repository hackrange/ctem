// Sites page (api/routes/locations.py): each inferred place with its coverage by tool, pentest-only assets and open
// risk; picking one lists its subnets. Both tables sort by any column (click again to reverse) and export to CSV,
// the same rows the page shows. Everything shown goes through esc().
(() => {
  const $ = id => document.getElementById(id);
  const pct = (n, t) => (t ? `${Math.round((n / t) * 100)}%` : '');
  const cell = (n, t) => `<td class="text-sm">${esc(n)}<span class="text-muted" style="font-size:.72rem"> ${esc(pct(n, t))}</span></td>`;
  const params = r => {
    const p = new URLSearchParams();
    [['loc_state', r.state], ['loc_city', r.city], ['loc_office', r.office], ['loc_site', r.site]].forEach(([k, v]) => { if (v) p.set(k, v); });
    return p;
  };
  const place = r => [r.city, r.state].filter(Boolean).join(', ');
  // A coverage column sorts by its share of the place's assets, so a small place and a big one compare fairly
  const share = k => r => (r.assets ? r[k] / r.assets : 0);
  const PLACE_COLS = [['Place', r => place(r).toLowerCase()], ['Office', r => (r.office || '').toLowerCase()],
    ['AD site', r => (r.site || '').toLowerCase()], ['Assets', r => r.assets], ['Scanner', share('scanner')], ['EDR', share('edr')],
    ['Directory', share('directory')], ['Pentest', share('pentest')], ['Pentest only', r => r.pentest_only],
    ['Open', r => r.open_findings], ['KEV', r => r.kev]];
  const NET_COLS = [['Subnet', s => s.subnet], ['Assets', s => s.assets], ['Scanner', share('scanner')], ['EDR', share('edr')],
    ['Directory', share('directory')], ['Pentest', share('pentest')], ['Pentest only', s => s.pentest_only], ['Open findings', s => s.open_findings]];
  const placeSort = { i: 3, desc: true };
  const netSort = { i: 1, desc: true };
  let rows = [];          // places as loaded; row links point into this by index
  let unlocated = 0;
  let nets = [];
  let picked = null;      // the place whose subnets are shown, or null for unlocated

  function sorted(list, cols, st) {
    const key = cols[st.i][1];
    return list.map((r, i) => [r, i]).sort((a, b) => {
      const x = key(a[0]), y = key(b[0]);
      const c = typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true });
      return (st.desc ? -c : c) || a[1] - b[1];
    });
  }

  function head(cols, st) {
    return `<thead><tr>${cols.map(([label], i) => `<th data-col="${i}" class="dt-sortable" tabindex="0" aria-sort="${st.i === i ? (st.desc ? 'descending' : 'ascending') : 'none'}"
      style="cursor:pointer;white-space:nowrap;user-select:none" title="Sort by ${esc(label.toLowerCase())}">${esc(label)}${st.i === i ? (st.desc ? ' &#9660;' : ' &#9650;') : ''}</th>`).join('')}</tr></thead>`;
  }

  function sortable(el, cols, list, st, redraw) {
    el.querySelectorAll('th[data-col]').forEach(th => {
      const go = () => {
        const i = Number(th.dataset.col);
        // A new column starts high-first for numbers, A to Z for names; the same column again reverses
        st.desc = st.i === i ? !st.desc : list.length > 0 && typeof cols[i][1](list[0]) === 'number';
        st.i = i;
        redraw();
      };
      th.addEventListener('click', go);
      th.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
    });
  }

  function drawNets() {
    const body = $('subnets-body');
    body.innerHTML = `<table class="data-table">${head(NET_COLS, netSort)}<tbody>
      ${sorted(nets, NET_COLS, netSort).map(([s]) => {
        const q = picked ? params(picked) : new URLSearchParams();
        if (s.subnet.includes('/')) q.set('subnet', s.subnet);
        return `<tr><td class="text-sm text-mono"><a href="/devices?${q}">${esc(s.subnet)}</a></td><td class="text-sm">${esc(s.assets)}</td>
          ${cell(s.scanner, s.assets)}${cell(s.edr, s.assets)}${cell(s.directory, s.assets)}${cell(s.pentest, s.assets)}
          <td class="text-sm">${s.pentest_only ? `<b style="color:var(--accent)">${esc(s.pentest_only)}</b>` : '0'}</td><td class="text-sm">${esc(s.open_findings)}</td></tr>`;
      }).join('')}</tbody></table>`;
    sortable(body, NET_COLS, nets, netSort, drawNets);
  }

  async function subnets(i) {
    picked = rows[i] || null;
    const r = picked;
    const name = r ? [place(r), r.office, r.site && `AD site ${r.site}`].filter(Boolean).join(' · ') : 'Unlocated assets';
    $('subnets-panel').hidden = false;
    $('subnets-title').textContent = `Subnets: ${name}`;
    $('subnets-export').href = `/api/v1/locations/subnets/export?${r ? params(r) : ''}`;
    $('subnets-body').innerHTML = '<p class="text-muted text-sm" style="padding:14px">Loading...</p>';
    const res = await fetch(`/api/v1/locations/subnets?${r ? params(r) : ''}`, { headers: { Accept: 'application/json' } });
    if (!res.ok) { $('subnets-body').innerHTML = '<p class="text-sm" style="padding:14px">Couldn\'t load.</p>'; return; }
    nets = (await res.json()).subnets;
    drawNets();
  }

  function drawPlaces() {
    const body = $('sites-body');
    body.innerHTML = `<table class="data-table">${head(PLACE_COLS, placeSort)}<tbody>
      ${sorted(rows, PLACE_COLS, placeSort).map(([r, i]) => `<tr><td class="text-sm"><a href="#" data-i="${i}">${esc(place(r) || '(unknown city)')}</a></td>
        <td class="text-sm">${esc(r.office || '')}</td><td class="text-sm">${esc(r.site || '')}</td>
        <td class="text-sm"><a href="/devices?${params(r)}">${esc(r.assets)}</a></td>
        ${cell(r.scanner, r.assets)}${cell(r.edr, r.assets)}${cell(r.directory, r.assets)}${cell(r.pentest, r.assets)}
        <td class="text-sm">${r.pentest_only ? `<b style="color:var(--accent)">${esc(r.pentest_only)}</b>` : '0'}</td>
        <td class="text-sm"><a href="/vulns?${params(r)}">${esc(r.open_findings)}</a></td><td class="text-sm">${esc(r.kev)}</td></tr>`).join('')}
      <tr><td class="text-sm text-muted" colspan="3"><a href="#" data-i="-1">Unlocated</a></td><td class="text-sm text-muted" colspan="8">${esc(unlocated)} assets</td></tr>
      </tbody></table>`;
    body.querySelectorAll('[data-i]').forEach(a => a.addEventListener('click', e => { e.preventDefault(); subnets(Number(a.dataset.i)); }));
    sortable(body, PLACE_COLS, rows, placeSort, drawPlaces);
  }

  async function load() {
    const res = await fetch('/api/v1/locations', { headers: { Accept: 'application/json' } });
    if (!res.ok) { $('sites-body').innerHTML = '<p class="text-sm" style="padding:14px">Couldn\'t load sites.</p>'; return; }
    const d = await res.json();
    rows = d.locations;
    unlocated = d.unlocated;
    if (!rows.length) {
      $('sites-body').innerHTML = `<p class="text-sm" style="padding:14px">No locations yet. They come from the EDR's Active Directory sites and people's offices (from the directory), and spread to neighbors. ${esc(d.unlocated)} assets have none.</p>`;
      return;
    }
    drawPlaces();
  }
  load();
})();
