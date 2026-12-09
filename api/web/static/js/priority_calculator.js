// Priority Calculator: the rules live on the server (api/scoring/priority_matrix.py); this page only asks and draws.
(() => {
  const $ = (id) => document.getElementById(id);
  const API = '/api/v1/tools/priority-matrix';
  const REQUIRED = ['exploitation', 'exposure', 'criticality'];
  const GROUPS = [
    { key: 'exploitation', label: 'Exploitation', help: 'Is this vulnerability being exploited today?' },
    { key: 'exposure', label: 'Asset exposure', help: 'Where can the affected asset be reached from?' },
    { key: 'criticality', label: 'Asset criticality', help: 'How much does the business depend on the affected asset?' },
    { key: 'automatable', label: 'Automatable', optional: true,
      help: 'Can an attacker reliably automate the steps from finding targets to exploiting them?' },
    { key: 'impact', label: 'Technical impact', optional: true,
      help: 'Total means full control of the software or full disclosure of its data. Partial means anything less.' },
  ];
  const LABELS = { exploitation: 'Exploitation', exposure: 'Exposure', criticality: 'Criticality',
    automatable: 'Automatable', impact: 'Technical impact' };

  let ref = null;        // levels, matrix, targets, wording
  let current = null;    // the last result shown
  let seq = 0;           // drop answers that arrive after a newer pick
  const state = {};
  const groupEls = {};
  const auto = {};       // values the CVE lookup filled (not picked by hand), so another CVE can replace them

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  const lv = (name) => 'pc-lv-' + ref.levels.indexOf(name);
  function chip(name) {
    return el('span', 'chip pc-chip ' + lv(name), name);
  }
  function phrase(name) {
    const t = ref.targets[name];
    return t.kind === 'review' ? 'Review every ' + t.days + ' days' : 'Remediate within ' + t.days + ' days';
  }

  // ── inputs ──
  function buildInputs() {
    const box = $('pc-inputs');
    box.replaceChildren();
    GROUPS.forEach((g, i) => {
      if (i === 3) box.appendChild(el('div', 'pc-divider', 'Optional refinements'));
      const wrap = el('div', 'pc-group');
      const lab = el('div', 'form-label', g.label);
      lab.id = 'pc-lbl-' + g.key;
      const seg = el('div', 'pc-seg');
      seg.setAttribute('role', 'radiogroup');
      seg.setAttribute('aria-labelledby', lab.id);
      ref.inputs[g.key].forEach((v) => {
        const l = el('label', 'pc-opt');
        l.dataset.desc = ref.definitions[g.key][v] || '';
        const inp = document.createElement('input');
        inp.type = 'radio';
        inp.name = 'pc-' + g.key;
        inp.value = v;
        inp.dataset.key = g.key;
        l.append(inp, el('span', null, v));
        seg.appendChild(l);
      });
      const help = el('div', 'pc-help', g.help);
      help.id = 'pc-help-' + g.key;
      const src = el('div', 'pc-src');
      src.id = 'pc-src-' + g.key;
      src.hidden = true;
      seg.setAttribute('aria-describedby', help.id + ' ' + src.id);
      wrap.append(lab, seg, help, src);
      box.appendChild(wrap);
      groupEls[g.key] = { wrap, help, src, group: g };
    });
    box.addEventListener('change', (e) => {
      const t = e.target;
      if (t && t.type === 'radio' && t.dataset.key) { state[t.dataset.key] = t.value; delete auto[t.dataset.key]; fromCve(); update(); }
    });
    const show = (t) => {
      const l = t.closest && t.closest('.pc-opt');
      if (l) l.closest('.pc-group').querySelector('.pc-help').textContent = l.dataset.desc;
    };
    const restore = (t) => {
      const w = t.closest && t.closest('.pc-group');
      if (!w) return;
      const g = Object.values(groupEls).find((x) => x.wrap === w);
      if (g) g.help.textContent = g.group.help;
    };
    box.addEventListener('mouseover', (e) => show(e.target));
    box.addEventListener('mouseout', (e) => restore(e.target));
    box.addEventListener('focusin', (e) => show(e.target));
    box.addEventListener('focusout', (e) => restore(e.target));
  }

  // Code and Web apps rate the data the code or site handles: the same three levels, named for what they measure
  const SENSITIVE_KINDS = ['code', 'web'];
  function relabel() {
    const g = groupEls.criticality;
    if (!g) return;
    const sens = SENSITIVE_KINDS.includes(PriorityScope.kind());
    g.group.label = sens ? 'Data sensitivity' : 'Asset criticality';
    g.group.help = sens ? 'How sensitive is the data the affected code or site handles?'
      : 'How much does the business depend on the affected asset?';
    LABELS.criticality = sens ? 'Data sensitivity' : 'Criticality';
    $('pc-lbl-criticality').textContent = g.group.label;
    g.help.textContent = g.group.help;
    const words = ref.definitions[sens ? 'sensitivity' : 'criticality'] || {};
    g.wrap.querySelectorAll('.pc-opt').forEach((l) => { l.dataset.desc = words[l.querySelector('input').value] || ''; });
    $('pc-empty').querySelector('strong').textContent = 'Pick Exploitation, Asset exposure and ' + g.group.label + ' to see a result.';
  }

  function setPicks(picks) {
    GROUPS.forEach((g) => {
      const v = picks[g.key] || (g.optional ? 'Unknown' : null);
      state[g.key] = v;
      groupEls[g.key].wrap.querySelectorAll('input').forEach((inp) => { inp.checked = inp.value === v; });
      groupEls[g.key].help.textContent = g.help;
    });
  }

  // ── a CVE in the ID box: fill what hasn't been picked, and say where each value came from ──
  let found = null;
  function pick(key, v) {
    state[key] = v;
    groupEls[key].wrap.querySelectorAll('input').forEach((inp) => { inp.checked = inp.value === v; });
  }
  function fromCve() {
    ['exploitation', 'automatable', 'impact'].forEach((key) => {
      const s = groupEls[key].src;
      const f = found && found[key];
      if (!f) { s.hidden = true; s.textContent = ''; return; }
      s.hidden = false;
      const mine = state[key] && state[key] !== 'Unknown' && auto[key] !== state[key];
      s.textContent = found.cve + ': ' + f.value + ', from ' + f.source + (mine && state[key] !== f.value ? '. You picked ' + state[key] + '.' : '');
      s.classList.toggle('is-differ', Boolean(mine && state[key] !== f.value));
    });
  }
  function onCve(got, cve) {
    if (got === undefined) return;   // still looking
    // what the last CVE filled goes back to blank, unless it was changed by hand since
    Object.entries(auto).forEach(([key, v]) => { if (state[key] === v) pick(key, key === 'exploitation' ? null : 'Unknown'); delete auto[key]; });
    found = got && (got.exploitation || got.automatable || got.impact) ? got : null;
    if (found) {
      ['exploitation', 'automatable', 'impact'].forEach((key) => {
        const f = found[key];
        if (f && (!state[key] || state[key] === 'Unknown')) { pick(key, f.value); auto[key] = f.value; }
      });
    }
    $('pc-cve-note').hidden = !(cve && !found);
    fromCve();
    update();
  }

  // ── result ──
  function buildLadder() {
    const box = $('pc-ladder');
    box.replaceChildren();
    ref.levels.forEach((name, i) => {
      const r = el('div', 'pc-rung pc-lv-' + i);
      r.append(el('span', 'pc-rung__tag'), el('div', 'pc-rung__bar', name));
      box.appendChild(r);
    });
  }

  function traceRow(label, ...parts) {
    const li = el('li');
    const v = el('span');
    v.append(...parts);
    li.append(el('b', null, label), v);
    return li;
  }

  function showEmpty(n) {
    current = null;
    $('pc-result').className = 'panel pc-result';
    $('pc-empty').hidden = false;
    $('pc-outcome').hidden = true;
    $('pc-copy').disabled = $('pc-print').disabled = true;
    $('pc-count').textContent = n + ' of 3 required';
  }

  function draw(r) {
    current = r;
    const name = r.final_name;
    const t = r.target;
    $('pc-result').className = 'panel pc-result has-result ' + lv(name);
    $('pc-empty').hidden = true;
    $('pc-outcome').hidden = false;
    $('pc-copy').disabled = $('pc-print').disabled = false;
    $('pc-badge').textContent = name;
    $('pc-about-what').textContent = PriorityScope.describe();
    $('pc-days').textContent = String(t.days);
    $('pc-unit').textContent = t.kind === 'review' ? 'day review' : 'days';
    $('pc-phrase').textContent = phrase(name);
    $('pc-done').textContent = 'Done means: ' + t.done;

    [...$('pc-ladder').children].forEach((rung, i) => {
      rung.classList.toggle('is-out', i < r.low || i > r.high);
      rung.classList.toggle('is-base', i === r.base);
      rung.classList.toggle('is-final', i === r.final);
      rung.firstChild.textContent = i === r.base && i === r.final ? 'Base and final' : i === r.base ? 'Base' : i === r.final ? 'Final' : '';
    });

    const arrow = r.shift > 0 ? '▲ ' : r.shift < 0 ? '▼ ' : '– ';
    $('pc-trace').replaceChildren(
      traceRow('Base priority', chip(r.base_name), document.createTextNode(' from the Priority Matrix')),
      traceRow('Refinement', document.createTextNode(arrow + r.modifier)),
      traceRow('Cap or floor', document.createTextNode(r.limit === 'none' ? 'None applied' : r.limit)),
      traceRow('Final priority', chip(name)),
    );
  }

  async function update() {
    const n = REQUIRED.filter((k) => state[k]).length;
    $('pc-count').textContent = n + ' of 3 required';
    const next = REQUIRED.find((k) => !state[k]);
    Object.entries(groupEls).forEach(([k, g]) => g.wrap.classList.toggle('is-next', k === next));
    PriorityRiskMatrix.mark(state, null);
    saveLink();
    PriorityMatches.update(state, n === 3, PriorityScope.query);
    PriorityFacets.update(state, PriorityScope.query);
    const mine = ++seq;
    if (n < 3) { showEmpty(n); return; }
    const q = new URLSearchParams();
    GROUPS.forEach((g) => q.set(g.key, state[g.key]));
    $('pc-result').setAttribute('aria-busy', 'true');
    try {
      const resp = await fetch(API + '/assess?' + q, { headers: { Accept: 'application/json' } });
      if (!resp.ok) throw new Error(String(resp.status));
      const r = await resp.json();
      if (mine === seq && r.assessable) { draw(r); PriorityRiskMatrix.mark(state, r); }
    } catch (_) {
      if (mine === seq) { showEmpty(n); toast('Could not work out the priority. Try again.', 'error'); }
    } finally {
      if (mine === seq) $('pc-result').setAttribute('aria-busy', 'false');
    }
  }

  // ── the page link carries the picks, so a shared link opens the same assessment ──
  function saveLink() {
    const q = new URLSearchParams();
    PriorityScope.query(q);
    GROUPS.forEach((g) => { if (state[g.key] && !(g.optional && state[g.key] === 'Unknown')) q.set(g.key, state[g.key]); });
    history.replaceState(null, '', location.pathname + '?' + q + location.hash);
    pdfLink(q);
  }
  // the PDF is worked out again on the server from these same picks, plus the ID
  function pdfLink(q) {
    const id = cleanId();
    if (id) q.set('id', id.replace(/[<>]/g, ''));   // the server takes one line of plain text
    $('pc-pdf').href = API + '/report.pdf?' + q;
    $('pc-pdf').hidden = REQUIRED.some((k) => !state[k]);
  }
  function fromLink(link) {
    const picks = {};
    GROUPS.forEach((g) => { const v = link.get(g.key); if (v && ref.inputs[g.key].includes(v)) picks[g.key] = v; });
    return picks;
  }

  // ── how it works: the table, targets, wording ──
  function buildAbout() {
    PriorityRiskMatrix.build(ref, phrase);
    $('pc-targets').replaceChildren(...ref.levels.slice().reverse().flatMap((name) => [el('dt', null, name), el('dd', null, phrase(name))]));
    $('pc-crit').replaceChildren(...ref.inputs.criticality.flatMap((c) => [el('dt', null, c), el('dd', null, ref.definitions.criticality[c])]));
  }

  // ── summary, copy, print ──
  function stamp() {
    const d = new Date();
    const p = (v) => String(v).padStart(2, '0');
    let tz = '';
    try {
      const part = new Intl.DateTimeFormat('en-US', { timeZoneName: 'short' }).formatToParts(d).find((x) => x.type === 'timeZoneName');
      tz = part ? ' ' + part.value : '';
    } catch (_) { /* no Intl time zones: local time without a label */ }
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + ' ' + p(d.getHours()) + ':' + p(d.getMinutes()) + tz;
  }
  // a pasted ID is one line: no line breaks or control characters can forge extra summary lines
  const oneLine = (v) => String(v).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, ' ').trim();
  const cleanId = () => oneLine($('pc-id').value);

  function summary() {
    const r = current;
    return [
      'VULNERABILITY PRIORITY ASSESSMENT',
      'ID: ' + (cleanId() || '(none)'),
      'About: ' + oneLine(PriorityScope.describe()),
      'Assessed: ' + stamp(),
      'Inputs: ' + GROUPS.map((g) => LABELS[g.key] + ' ' + state[g.key]).join(' | '),
      'Trace:',
      '1. Base (Priority Matrix): ' + r.base_name,
      '2. Refinement: ' + r.modifier,
      '3. Cap or floor: ' + (r.limit === 'none' ? 'none applied' : r.limit),
      '4. Final: ' + r.final_name,
      'Result: ' + r.final_name.toUpperCase() + ' - ' + phrase(r.final_name).toLowerCase(),
      'Model: Priority Matrix with optional refinements.',
    ].join('\n');
  }

  function fallbackCopy(text) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch (_) { ok = false; }
    ta.remove();
    return ok ? Promise.resolve() : Promise.reject(new Error('copy'));
  }

  let copyTimer = 0;
  function wireActions() {
    $('pc-copy').addEventListener('click', () => {
      if (!current) return;
      const text = summary();
      const go = navigator.clipboard && navigator.clipboard.writeText
        ? navigator.clipboard.writeText(text).catch(() => fallbackCopy(text)) : fallbackCopy(text);
      const btn = $('pc-copy');
      go.then(() => { btn.textContent = 'Copied ✓'; }, () => { btn.textContent = 'Copy failed'; })
        .then(() => { clearTimeout(copyTimer); copyTimer = setTimeout(() => { btn.textContent = 'Copy summary'; }, 1600); });
    });
    $('pc-print').addEventListener('click', () => {
      if (!current) return;
      const id = cleanId();
      $('pc-print-id').textContent = (id ? 'ID: ' + id + ' · ' : '') + 'Assessed: ' + stamp();
      window.print();
    });
    $('pc-id').addEventListener('input', saveLink);
    $('pc-reset').addEventListener('click', () => {
      setPicks({});
      PriorityScope.clear();
      $('pc-id').value = '';
      $('pc-id').dispatchEvent(new Event('input'));
      $('pc-copy').textContent = 'Copy summary';
      update();
    });
  }

  // ── tabs: plain links with a hash, so a tab can be bookmarked ──
  function showTab() {
    const tab = { '#matrix': 'matrix', '#about': 'about' }[location.hash] || 'calc';
    $('pc-calc').hidden = tab !== 'calc';
    $('pc-risk').hidden = tab !== 'matrix';
    $('pc-about').hidden = tab !== 'about';
    [['pc-tab-calc', 'calc'], ['pc-tab-matrix', 'matrix'], ['pc-tab-about', 'about']].forEach(([id, t]) => {
      $(id).classList.toggle('is-active', t === tab);
      if (t === tab) $(id).setAttribute('aria-current', 'page'); else $(id).removeAttribute('aria-current');
    });
  }

  async function init() {
    window.addEventListener('hashchange', showTab);
    showTab();
    try {
      const resp = await fetch(API, { headers: { Accept: 'application/json' } });
      if (!resp.ok) throw new Error(String(resp.status));
      ref = await resp.json();
    } catch (_) {
      $('pc-inputs').replaceChildren(el('p', 'text-muted text-sm', 'The calculator could not load. Refresh the page to try again.'));
      return;
    }
    const link = new URLSearchParams(location.search);
    buildInputs();
    buildLadder();
    buildAbout();
    // admins change the days per outcome: everything shown redraws with the saved days
    PriorityDays.init(ref, (targets) => { ref.targets = targets; buildAbout(); update(); });
    wireActions();
    setPicks(fromLink(link));
    // the scope only labels the result: redraw that label and the link, no new answer needed
    PriorityScope.init(link, () => {
      relabel();
      saveLink();
      PriorityMatches.update(state, REQUIRED.every((k) => state[k]), PriorityScope.query);
      PriorityFacets.update(state, PriorityScope.query);
      if (current) $('pc-about-what').textContent = PriorityScope.describe();
    });
    PriorityCve.init($('pc-id'), onCve);   // a CVE in a shared link fills only what the link left blank
    update();
  }

  init();
})();
