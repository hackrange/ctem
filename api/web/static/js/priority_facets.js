// Priority Calculator facet counts: each pick button shows how many open vulnerabilities would match if it were
// picked, with every other current pick held. Zero looks disabled but stays clickable: the calculator still answers
// what-if questions. Counts come from the server, scoped like the matching list; without vulnerability access the
// server answers 404 and no counts are shown at all. All text set as text.
window.PriorityFacets = (() => {
  const API = '/api/v1/tools/priority-matrix/facets';
  const GROUPS = ['exploitation', 'exposure', 'criticality', 'automatable', 'impact'];
  const NONE = 'No open vulnerabilities match with your other picks';
  let timer = 0;
  let ctrl = null;
  let denied = false;
  let lastQ = '';

  function badge(host) {
    let b = host.querySelector('.pc-facet');
    if (!b) {
      b = document.createElement('span');
      b.className = 'pc-facet';
      host.appendChild(b);
    }
    return b;
  }
  // every option a count can sit on: [element, group, value]
  function targets() {
    const out = [];
    GROUPS.forEach((g) => document.querySelectorAll('input[name="pc-' + g + '"]').forEach((i) => out.push([i.closest('.pc-opt'), g, i.value])));
    document.querySelectorAll('#pc-kind [data-kind]').forEach((b) => out.push([b, 'type', b.dataset.kind]));
    return out.filter(([e]) => e);
  }
  function clear() {
    targets().forEach(([e]) => {
      const b = e.querySelector('.pc-facet');
      if (b) b.remove();
      e.removeAttribute('aria-disabled');
      e.classList.remove('is-empty');
      if (e.dataset.facetTitle != null) { e.title = e.dataset.facetTitle; delete e.dataset.facetTitle; }
    });
  }
  function loading() {
    targets().forEach(([e]) => { badge(e).textContent = '…'; });
  }
  // Infrastructure's counts come from a snapshot refreshed every few minutes: say when; none yet: say so, never zeros
  function note(text) {
    let n = document.getElementById('pc-facets-note');
    if (!n) {
      n = document.createElement('p');
      n.id = 'pc-facets-note';
      n.className = 'text-muted text-sm';
      document.getElementById('pc-inputs').appendChild(n);
    }
    n.textContent = text || '';
    n.hidden = !text;
  }
  function when(iso) {
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? '' : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }

  function show(d) {
    if (d.preparing) { clear(); note('Counts are being prepared.'); return; }
    note(d.as_of && when(d.as_of) ? 'Counts as of ' + when(d.as_of) : '');
    targets().forEach(([e, g, v]) => {
      const n = (d[g] || {})[v];
      if (n == null) { const b = e.querySelector('.pc-facet'); if (b) b.remove(); return; }
      badge(e).textContent = Number(n).toLocaleString();
      const empty = n === 0;
      e.classList.toggle('is-empty', empty);
      if (e.dataset.facetTitle == null) e.dataset.facetTitle = e.title || '';
      if (empty) { e.setAttribute('aria-disabled', 'true'); e.title = NONE; } else { e.removeAttribute('aria-disabled'); e.title = e.dataset.facetTitle; }
    });
  }

  async function load(q) {
    if (ctrl) ctrl.abort();
    ctrl = new AbortController();
    const mine = ctrl;
    try {
      const r = await fetch(API + '?' + q, { headers: { Accept: 'application/json' }, signal: mine.signal });
      if (r.status === 404) { denied = true; clear(); note(''); return; }
      if (!r.ok) throw new Error(String(r.status));
      const d = await r.json();
      if (mine === ctrl) show(d);
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (mine === ctrl) { lastQ = ''; targets().forEach(([el]) => { const b = el.querySelector('.pc-facet'); if (b) b.textContent = ''; }); }
    }
  }

  // state: the calculator's picks; scopeQuery(q) adds the type and its picks. Same picks the matching list sends.
  function update(state, scopeQuery) {
    if (denied) return;
    const q = new URLSearchParams();
    ['exploitation', 'exposure', 'criticality'].forEach((k) => { if (state[k]) q.set(k, state[k]); });
    ['automatable', 'impact'].forEach((k) => q.set(k, state[k] || 'Unknown'));
    scopeQuery(q);
    if (String(q) === lastQ) return;
    lastQ = String(q);
    clearTimeout(timer);
    loading();
    timer = setTimeout(() => load(q), 250);   // one request per pause, not per click
  }

  return { update };
})();
