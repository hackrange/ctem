// PowerPoint template designer (/vulns/sla/templates, admins): pick or create a template, upload its design, then build the
// deck on the slide itself: each slide drawn from the design (report_designer_canvas.js) with live numbers for a sample
// range, its charts set in the inspector (report_designer_blocks.js). Every value from the server goes through esc().
(() => {
  const $ = id => document.getElementById(id);
  const API = '/api/v1/report-templates';
  const S = { spec: null, list: [], tpl: null, canvas: null, deck: [], layout: null, sel: { kind: 'slide', i: 0, slot: null },
    dirty: false, vals: null, data: new Map(), cves: new Map(), timer: null };

  async function call(url, opts = {}) {
    const res = await fetch(url, { credentials: 'same-origin', ...opts, headers: { Accept: 'application/json', ...(opts.body && !(opts.body instanceof Blob) ? { 'Content-Type': 'application/json' } : {}), ...(opts.headers || {}) } });
    const d = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(typeof d.detail === 'string' ? d.detail : 'The server refused that.');
    if (d.ok === false) throw new Error(d.error || 'The server refused that.');
    return d;
  }
  const media = key => `${API}/${encodeURIComponent(S.tpl.id)}/media/${encodeURIComponent(key)}`;
  const dirty = (on = true) => { S.dirty = on; $('rd-save').disabled = !on; $('rd-dirty').hidden = !on; };

  // ---- templates ----
  async function loadList(pick) {
    S.list = (await call(API)).templates;
    const want = pick || (S.tpl && S.tpl.id) || new URLSearchParams(location.search).get('t') || (S.list[0] || {}).id;
    $('rd-pick').innerHTML = S.list.map(t => `<option value="${esc(t.id)}"${t.id === want ? ' selected' : ''}>${esc(t.name)} (${esc(String(t.slides))} slides)</option>`).join('');
    $('rd-pick').hidden = !S.list.length;
    $('rd-none').textContent = S.list.length ? '' : 'No templates yet. Create one to start from the built-in design, then upload your own PowerPoint.';
    if (want && S.list.some(t => t.id === want)) await open(want);
    else $('rd-main').hidden = true;
  }

  async function open(id) {
    if (S.dirty && !confirm('Leave this template without saving?')) return;
    const [t, c] = await Promise.all([call(`${API}/${encodeURIComponent(id)}`), call(`${API}/${encodeURIComponent(id)}/canvas`)]);
    S.tpl = t; S.canvas = c; S.deck = JSON.parse(JSON.stringify(t.deck)); S.layout = { ...t.layout };
    S.sel = { kind: S.deck.length ? 'slide' : 'first', i: 0, slot: null };
    history.replaceState(null, '', `${location.pathname}?t=${encodeURIComponent(id)}`);
    $('rd-pick').value = id;
    $('rd-kind').value = t.kind || 'report';
    $('rd-main').hidden = false;
    $('rd-name').value = t.name; $('rd-desc').value = t.description;
    $('rd-file').textContent = t.has_file ? `${t.file_name}` : 'The built-in design';
    $('rd-builtin').hidden = !t.has_file;
    dirty(false);
    S.data.clear(); S.cves.clear();
    drawAll();
    preview();
  }

  // ---- drawing ----
  const fileSlide = i => S.canvas.slides[i];
  function current() {
    if (S.sel.kind === 'first') return { src: S.layout.first };
    if (S.sel.kind === 'final') return { src: S.layout.final };
    const s = S.deck[S.sel.i];
    return s ? { src: s.layout, slide: s } : { src: S.layout.first };
  }
  function slotsFor(slide, mini) {
    if (!slide) return [];
    const lay = S.tpl.file_slides[slide.layout] || {};
    return (lay.slots || []).map((sl, n) => {
      const b = (slide.blocks || [])[n] || { type: 'none' };
      const data = b.type === 'none' ? null : S.data.get(JSON.stringify(b)) || (mini ? { kind: 'empty', text: '' } : { loading: true });
      return { data, selected: !mini && S.sel.slot === n, label: b.type === 'none' ? `Chart ${n + 1}: empty` : `Chart ${n + 1}: ${b.title || describe(b)}` };
    });
  }
  function describe(b) {
    if (b.type === 'widget') return ((S.spec.metrics.find(m => m.id === b.metric) || {}).label) || 'dashboard chart';
    return (b.measures || []).map(m => m.label || m.m).join(', ');
  }
  function drawSlide(el, src, slide, mini) {
    DeckCanvas.draw(el, fileSlide(src), { ratio: S.canvas.ratio, widthPt: S.canvas.width_pt, media, mini, vals: S.vals,
      title: slide ? slide.title : null, texts: slide ? slide.texts : [], lists: slide && slide.cves ? { cves: S.cves.get(JSON.stringify(slide.cves)) } : null,
      slots: slotsFor(slide, mini),
      onSlot: n => { S.sel.slot = n; drawStage(); inspector(); },
      onTitle: t => { if (slide && t !== slide.title) { slide.title = t; dirty(); } drawStage(); drawStrip(); inspector(); } });
  }
  function drawStrip() {
    const items = [{ kind: 'first', src: S.layout.first, label: 'First page' },
      ...S.deck.map((s, i) => ({ kind: 'slide', i, src: s.layout, slide: s, label: `${i + 2}. ${s.title || 'Untitled'}` })),
      { kind: 'final', src: S.layout.final, label: 'Final page' }];
    $('rd-strip').innerHTML = items.map((it, k) => `<div class="rd-thumb${S.sel.kind === it.kind && (it.kind !== 'slide' || S.sel.i === it.i) ? ' is-on' : ''}${it.slide && it.slide.hidden ? ' is-hidden' : ''}"
        data-kind="${it.kind}" data-i="${it.i ?? ''}"${it.kind === 'slide' ? ' draggable="true"' : ''} tabindex="0" role="button" aria-label="${esc(it.label)}">
        <div class="rd-mini" data-mini="${k}"></div><div class="rd-thumb__bar"><span>${esc(it.label)}</span>${it.kind === 'slide' ? `
        <span class="rd-thumb__acts"><button type="button" data-act="up" title="Move up" aria-label="Move up">&#8593;</button><button type="button" data-act="down" title="Move down" aria-label="Move down">&#8595;</button><button type="button" data-act="dup" title="Duplicate" aria-label="Duplicate">&#10697;</button><button type="button" data-act="del" title="Remove" aria-label="Remove">&times;</button></span>` : ''}</div></div>`).join('')
      + `<button type="button" class="btn btn--ghost btn--sm rd-add" id="rd-add"${S.deck.length >= S.spec.max_slides ? ' disabled' : ''}>+ Add slide</button>`;
    items.forEach((it, k) => drawSlide($('rd-strip').querySelector(`[data-mini="${k}"]`), it.src, it.slide, true));
  }
  function drawStage() {
    const c = current();
    drawSlide($('rd-canvas'), c.src, c.slide, false);
    $('rd-dup-top').hidden = $('rd-del-top').hidden = S.sel.kind !== 'slide' || !c.slide;
    $('rd-stage-label').textContent = S.sel.kind === 'first' ? 'First page: its {{variables}} are filled for each report'
      : S.sel.kind === 'final' ? 'Final page' : `Slide ${S.sel.i + 2} of ${S.deck.length + 2}, design ${c.src + 1}`;
  }
  function inspector() {
    const el = $('rd-insp'), c = current();
    if (!c.slide) {
      el.innerHTML = `<h3 class="rd-h">${S.sel.kind === 'first' ? 'First page' : 'Final page'}</h3>
        <p class="text-muted text-sm">These come from the design as they are, with their variables filled in: ${S.sel.kind === 'first'
          ? 'for example {{period}} and Data collected: {{data_collected}}.' : 'for example a thank-you or contact page.'}
          Change which template slides they are under <b>Slide roles</b>.</p>`;
      return;
    }
    if (S.sel.slot != null && (S.tpl.file_slides[c.slide.layout].slots || [])[S.sel.slot]) {
      c.slide.blocks = c.slide.blocks || [];
      while (c.slide.blocks.length <= S.sel.slot) c.slide.blocks.push({ type: 'none' });
      el.innerHTML = '<button type="button" class="btn btn--ghost btn--sm" id="rd-back">&larr; Slide settings</button><div id="rd-block"></div>';
      $('rd-back').onclick = () => { S.sel.slot = null; drawStage(); inspector(); };
      DeckBlocks.blockForm($('rd-block'), c.slide.blocks[S.sel.slot], { spec: S.spec, slotIndex: S.sel.slot }, () => { dirty(); schedule(); });
      return;
    }
    DeckBlocks.slideForm(el, c.slide, { fileSlides: S.tpl.file_slides, layout: S.layout }, what => {
      dirty();
      if (what === 'layout') { S.sel.slot = null; drawStage(); drawStrip(); inspector(); preview(); }
      else if (what === 'cves') schedule();
      else { drawStage(); drawStrip(); }
    });
  }
  function drawAll() { drawStrip(); drawStage(); inspector(); roles(); variables(); }

  // ---- live preview: each chart's data for the sample range ----
  function schedule() { clearTimeout(S.timer); S.timer = setTimeout(preview, 500); drawStage(); }
  async function preview() {
    const range = sampleRange();
    const body = { from: range[0], to: range[1], kind: previewKind() };
    const want = [];
    const c = current();
    const slides = c.slide ? [c.slide, ...S.deck.filter(s => s !== c.slide)] : S.deck;
    slides.forEach(s => (s.blocks || []).forEach(b => { if (b.type !== 'none' && !S.data.has(JSON.stringify(b))) want.push(b); }));
    const cv = slides.filter(s => s.cves && !S.cves.has(JSON.stringify(s.cves))).map(s => s.cves);
    if (!S.vals) want.unshift(null);
    for (const b of want.slice(0, 12)) {
      try {
        const d = await call(`${API}/preview`, { method: 'POST', body: JSON.stringify({ ...body, block: b }) });
        S.vals = d.variables;
        if (b) S.data.set(JSON.stringify(b), d.data);
      } catch (e) { if (b) S.data.set(JSON.stringify(b), { kind: 'empty', text: e.message }); }
      drawStage(); variables();
    }
    for (const x of cv) {
      try { S.cves.set(JSON.stringify(x), (await call(`${API}/preview`, { method: 'POST', body: JSON.stringify({ ...body, cves: x }) })).cves); } catch (e) { S.cves.set(JSON.stringify(x), []); }
      drawStage();
    }
    drawStrip();
  }
  const previewKind = () => ($('rd-kind').value === 'report' ? 'infra' : $('rd-kind').value);   // the report's tab: preview Infrastructure
  function sampleRange() {
    const now = new Date(), y = now.getUTCFullYear(), m = now.getUTCMonth();
    const iso = d => d.toISOString().slice(0, 10);
    const r = { last_month: [new Date(Date.UTC(y, m - 1, 1)), new Date(Date.UTC(y, m, 0))], this_month: [new Date(Date.UTC(y, m, 1)), now],
      last_quarter: [new Date(Date.UTC(y, Math.floor(m / 3) * 3 - 3, 1)), new Date(Date.UTC(y, Math.floor(m / 3) * 3, 0))],
      last_year: [new Date(Date.UTC(y - 1, 0, 1)), new Date(Date.UTC(y - 1, 11, 31))] }[$('rd-range').value];
    return r.map(iso);
  }

  // ---- slide roles and variables ----
  function roles() {
    if (!S.tpl.has_file) { $('rd-roles').innerHTML = '<p class="text-muted">The built-in design has fixed roles: a first page, four content designs (one chart, two charts, text and a chart, a CVE list) and a final page. Upload your own PowerPoint to set your own.</p>'; return; }
    const role = i => (i === S.layout.first ? 'first' : i === S.layout.final ? 'final' : S.layout.content.includes(i) ? 'content' : 'none');
    $('rd-roles').innerHTML = `<p class="text-muted text-sm">Each slide of your PowerPoint is the first page, a content design (used for as many deck slides as you like) or the final page.</p>
      <div class="rd-roles">${S.canvas.slides.map((s, i) => `<div class="rd-role"><div class="rd-mini" data-role-mini="${i}"></div>
      <div class="text-sm"><b>${i + 1}.</b> ${esc((S.tpl.file_slides[i] || {}).title || '')}</div>
      <select class="filter-select" data-role="${i}">${[['first', 'First page'], ['content', 'Content design'], ['final', 'Final page'], ['none', 'Not used']]
        .map(([v, l]) => `<option value="${v}"${role(i) === v ? ' selected' : ''}>${l}</option>`).join('')}</select>
      <div class="text-muted text-sm">${esc(((S.tpl.file_slides[i] || {}).slots || []).length)} chart slot(s)${(S.tpl.file_slides[i].repeats || []).length ? `, lists: ${esc(S.tpl.file_slides[i].repeats.join(', '))}` : ''}</div></div>`).join('')}</div>`;
    S.canvas.slides.forEach((s, i) => drawSlide($('rd-roles').querySelector(`[data-role-mini="${i}"]`), i, null, true));
    $('rd-roles').onchange = e => {
      const i = +e.target.dataset.role, v = e.target.value;
      const L = { first: S.layout.first, final: S.layout.final, content: S.layout.content.filter(x => x !== i) };
      if (v === 'first') L.first = i; if (v === 'final') L.final = i; if (v === 'content') L.content.push(i);
      if (L.first === i && v !== 'first') L.first = null; if (L.final === i && v !== 'final') L.final = null;
      if (L.first == null || L.final == null || L.first === L.final || !L.content.length) {
        toast('A template needs one first page, one final page and at least one content design.', 'error'); roles(); return;
      }
      L.content = L.content.filter(x => x !== L.first && x !== L.final).sort((a, b) => a - b);
      S.layout = L;
      S.deck.forEach(s => { if (!L.content.includes(s.layout)) s.layout = L.content[0]; });
      dirty(); drawAll();
    };
  }
  function variables() {
    const v = S.vals || {};
    $('rd-vars').innerHTML = `<p class="text-muted text-sm">Type these anywhere in your PowerPoint's text (any font, size or color). Values shown for the sample range.</p>
      <table class="data-table"><thead><tr><th>Variable</th><th>Sample</th></tr></thead><tbody>${S.spec.variables.map(k => `<tr><td><code>{{${esc(k)}}}</code></td><td>${esc(v[k] ?? (k.startsWith('slide.') || k.startsWith('text') ? '(per slide)' : ''))}</td></tr>`).join('')}</tbody></table>
      <h3 class="rd-h" style="margin-top:14px">Slots and lists</h3>
      <ul class="text-sm"><li>A chart in a content design is a slot: the deck puts its data in it and keeps its look (colors, 3D, fonts).</li>
      <li>A text box holding only <code>{{chart}}</code> is a slot drawn anew (any chart type, a table or a big number).</li>
      <li>A text box with <code>{{text}}</code>, <code>{{text2}}</code> or <code>{{text3}}</code> takes the slide's own text.</li>
      <li>CVE list: a paragraph <code>{{#cves}}</code>, then lines using ${S.spec.cve_fields.map(f => `<code>{{cves.${esc(f)}}}</code>`).join(' ')}, then a paragraph <code>{{/cves}}</code>. The lines repeat for each CVE with their own formatting.</li></ul>`;
  }

  // ---- actions ----
  function strip(e) {
    const th = e.target.closest('.rd-thumb');
    if (e.target.id === 'rd-add') return addSlide();
    if (!th) return;
    const act = e.target.closest('[data-act]');
    const i = th.dataset.i === '' ? null : +th.dataset.i;
    if (act) {
      const a = act.dataset.act;
      if (a === 'up' && i > 0) [S.deck[i - 1], S.deck[i]] = [S.deck[i], S.deck[i - 1]];
      if (a === 'down' && i < S.deck.length - 1) [S.deck[i + 1], S.deck[i]] = [S.deck[i], S.deck[i + 1]];
      if (a === 'dup' && S.deck.length < S.spec.max_slides) S.deck.splice(i + 1, 0, JSON.parse(JSON.stringify(S.deck[i])));
      if (a === 'del') { if (!confirm(`Delete slide ${i + 2}, "${S.deck[i].title || 'Untitled'}"? It stays in the template until you save.`)) return; S.deck.splice(i, 1); }
      S.sel = { kind: S.deck.length ? 'slide' : 'first', i: Math.max(0, Math.min(a === 'up' ? i - 1 : a === 'down' ? i + 1 : i, S.deck.length - 1)), slot: null };
      dirty(); drawAll(); return;
    }
    S.sel = { kind: th.dataset.kind, i: i ?? 0, slot: null };
    drawStrip(); drawStage(); inspector();
  }
  function addSlide() {
    const c = S.layout.content;
    const pick = document.createElement('div');
    pick.className = 'modal-overlay';
    pick.innerHTML = `<div class="modal-box" style="max-width:860px" role="dialog" aria-modal="true" aria-label="Pick a design"><div class="modal-header"><h2 class="modal-title">Add a slide: pick a design</h2>
      <button type="button" class="modal-close" aria-label="Close" data-close>&times;</button></div><div class="modal-body"><div class="rd-roles">${c.map(i => `<button type="button" class="rd-role rd-pick" data-pick="${i}">
      <div class="rd-mini" data-pick-mini="${i}"></div><span class="text-sm">${esc((S.tpl.file_slides[i] || {}).title || `Design ${i + 1}`)}</span></button>`).join('')}</div></div></div>`;
    document.body.appendChild(pick);
    c.forEach(i => drawSlide(pick.querySelector(`[data-pick-mini="${i}"]`), i, null, true));
    pick.addEventListener('click', e => {
      const b = e.target.closest('[data-pick]');
      if (b) {
        const lay = +b.dataset.pick;
        const n = ((S.tpl.file_slides[lay] || {}).slots || []).length;
        // right after the slide being edited (first if the first page is), else before the final page
        const at = S.sel.kind === 'slide' ? S.sel.i + 1 : S.sel.kind === 'first' ? 0 : S.deck.length;
        S.deck.splice(at, 0, { layout: lay, title: 'New slide', texts: [], notes: '', hidden: false, blocks: Array.from({ length: n }, () => ({ type: 'none' })), cves: null });
        S.sel = { kind: 'slide', i: at, slot: n ? 0 : null };
        dirty(); drawAll();
      }
      if (b || e.target === pick || e.target.closest('[data-close]')) pick.remove();
    });
  }
  async function save() {
    try {
      const d = await call(`${API}/${encodeURIComponent(S.tpl.id)}`, { method: 'PUT', body: JSON.stringify({ name: $('rd-name').value, description: $('rd-desc').value,
        layout: S.tpl.has_file ? S.layout : null, deck: S.deck, kind: $('rd-kind').value, version: S.tpl.version }) });
      S.tpl = d.template; S.deck = JSON.parse(JSON.stringify(d.template.deck)); S.layout = { ...d.template.layout };
      dirty(false); toast('Template saved', 'ok'); drawAll();
      loadList(S.tpl.id);
    } catch (e) { toast(e.message, 'error'); }
  }
  async function upload(file) {
    if (!file) return;
    if (file.size > 10 * 1024 * 1024) { toast('The file is over 10 MB.', 'error'); return; }
    if (S.dirty) await save();
    // in parts of 512 KB: a proxy in front of CTEM may refuse a request over 1 MB before CTEM sees it
    const headers = { 'Content-Type': 'application/octet-stream', 'X-File-Name': file.name.replace(/[^\x20-\x7e]/g, '_').slice(0, 200) };
    const base = `${API}/${encodeURIComponent(S.tpl.id)}/file`;
    const PART = 512 * 1024, of = Math.max(1, Math.ceil(file.size / PART));
    const id = Array.from(crypto.getRandomValues(new Uint8Array(18)), b => 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'[b % 64]).join('');
    const label = document.querySelector('label[for="rd-upload"], #rd-upload')?.closest('label');
    const was = label ? label.firstChild.textContent : '';
    try {
      for (let n = 0; n < of; n++) {
        if (label) label.firstChild.textContent = `Uploading ${Math.round((100 * n) / of)}%`;
        try {
          await call(`${base}/part?upload=${id}&n=${n}&of=${of}`, { method: 'PUT', body: file.slice(n * PART, (n + 1) * PART), headers });
        } catch (e) {
          if (n === 0 && /needs Redis/.test(e.message)) { await call(base, { method: 'PUT', body: file, headers }); break; }
          throw e;
        }
      }
      toast('Design uploaded', 'ok'); S.dirty = false; await loadList(S.tpl.id);
    } catch (e) { toast(e.message, 'error'); }
    if (label) label.firstChild.textContent = was;
    $('rd-upload').value = '';
  }
  // Move, resize or restyle anything in PowerPoint itself: the design comes down with its {{variables}} and chart slots,
  // and an upload with the same number of slides keeps every slide's settings (a chart's data follows its frame)
  function editInPowerPoint() {
    const m = document.createElement('div');
    m.className = 'modal-overlay';
    m.innerHTML = `<div class="modal-box" style="max-width:560px" role="dialog" aria-modal="true" aria-label="Edit in PowerPoint"><div class="modal-header">
      <h2 class="modal-title">Edit the design in PowerPoint</h2><button type="button" class="modal-close" aria-label="Close" data-close>&times;</button></div>
      <div class="modal-body"><ol class="rd-steps">
        <li>Download the design: your slides with their variables and chart placeholders, not a filled deck.</li>
        <li>In PowerPoint, move, resize or restyle anything: charts, text boxes, pictures, colors. Keep the variables in braces as they are.</li>
        <li>Upload it back here. With the same number of slides, every slide keeps its charts, texts and notes; a chart's data follows its frame wherever you move it.</li></ol>
        <p class="text-muted text-sm">Adding or removing slides in the file resets the slide roles; set them again under Slide roles.</p>
        <div style="display:flex;gap:8px"><a class="btn btn--primary btn--sm" href="${API}/${encodeURIComponent(S.tpl.id)}/file" data-close>${S.tpl.has_file ? 'Download the design' : 'Download the built-in design'}</a>
        <button type="button" class="btn btn--ghost btn--sm" data-up>Upload the changed file</button></div></div></div>`;
    document.body.appendChild(m);
    m.addEventListener('click', e => {
      if (e.target.closest('[data-up]')) { m.remove(); $('rd-upload').click(); return; }
      if (e.target === m || (e.target.closest('[data-close]') && !e.target.closest('a'))) m.remove();
      else if (e.target.closest('a[data-close]')) setTimeout(() => m.remove(), 300);
    });
    m.addEventListener('keydown', e => { if (e.key === 'Escape') m.remove(); });
    m.querySelector('a').focus();
  }

  async function sample() {
    if (S.dirty) await save();
    const [from, to] = sampleRange();
    const p = new URLSearchParams({ template: S.tpl.id, from, to, kind: previewKind() });
    $('rd-sample').disabled = true; $('rd-sample').textContent = 'Building...';
    try {
      const { job } = await call(`/api/v1/sla-report/ppt?${p}`, { method: 'POST' });
      for (let k = 0; k < 400; k++) {
        await new Promise(r => setTimeout(r, 1200));
        const s = await call(`/api/v1/sla-report/ppt/${encodeURIComponent(job)}`);
        if (s.state === 'error') throw new Error(s.error);
        if (s.state === 'done') { const a = document.createElement('a'); a.href = `/api/v1/sla-report/ppt/${encodeURIComponent(job)}/file`; a.download = s.name; document.body.appendChild(a); a.click(); a.remove(); break; }
        $('rd-sample').textContent = s.total ? `Slide ${s.done} of ${s.total}...` : 'Building...';
      }
    } catch (e) { toast(e.message, 'error'); }
    $('rd-sample').disabled = false; $('rd-sample').textContent = 'Download a sample deck';
  }

  async function init() {
    S.spec = await call(`${API}/spec`);
    $('rd-strip').addEventListener('click', strip);
    const act = a => () => { const th = $('rd-strip').querySelector(`.rd-thumb[data-kind="slide"][data-i="${S.sel.i}"] [data-act="${a}"]`); if (th) th.click(); };
    $('rd-dup-top').onclick = act('dup');
    $('rd-del-top').onclick = act('del');
    $('rd-add-top').onclick = () => { if (S.deck.length < S.spec.max_slides) addSlide(); else toast(`A deck has at most ${S.spec.max_slides} slides.`, 'error'); };
    $('rd-strip').addEventListener('keydown', e => { if ((e.key === 'Enter' || e.key === ' ') && e.target.classList.contains('rd-thumb')) { e.preventDefault(); strip(e); } });
    let drag = null;
    $('rd-strip').addEventListener('dragstart', e => { const t = e.target.closest('[draggable]'); drag = t ? +t.dataset.i : null; });
    $('rd-strip').addEventListener('dragover', e => { if (drag != null && e.target.closest('[data-kind="slide"]')) e.preventDefault(); });
    $('rd-strip').addEventListener('drop', e => {
      const t = e.target.closest('[data-kind="slide"]');
      if (drag == null || !t) return;
      e.preventDefault();
      const [m] = S.deck.splice(drag, 1); S.deck.splice(+t.dataset.i, 0, m);
      S.sel = { kind: 'slide', i: +t.dataset.i, slot: null }; drag = null; dirty(); drawAll();
    });
    $('rd-pick').addEventListener('change', e => {
      const prev = S.tpl && S.tpl.id;
      open(e.target.value).catch(x => toast(x.message, 'error')).finally(() => { if (S.tpl && S.tpl.id !== e.target.value && prev) $('rd-pick').value = prev; });
    });
    const full = on => {
      document.body.classList.toggle('rd-full', on);
      $('rd-full').setAttribute('aria-pressed', String(on)); $('rd-full').textContent = on ? 'Leave full screen' : 'Full screen';
      try { localStorage.setItem('ctem.rdFull', on ? '1' : ''); } catch (e) { /* private mode */ }
    };
    $('rd-full').onclick = () => full(!document.body.classList.contains('rd-full'));
    document.addEventListener('keydown', e => { if (e.key === 'Escape' && document.body.classList.contains('rd-full') && !document.querySelector('.modal-overlay') && !e.target.closest('input,textarea')) full(false); });
    try { if (localStorage.getItem('ctem.rdFull')) full(true); } catch (e) { /* private mode */ }
    $('rd-new').onclick = async () => {
      const name = prompt('Name the new template (e.g. Monthly exposure report):');
      if (!name) return;
      try { const d = await call(API, { method: 'POST', body: JSON.stringify({ name }) }); S.dirty = false; await loadList(d.template.id); } catch (e) { toast(e.message, 'error'); }
    };
    $('rd-copy').onclick = async () => {
      const name = prompt('Name the copy:', `${S.tpl.name} (copy)`);
      if (!name) return;
      try { const d = await call(API, { method: 'POST', body: JSON.stringify({ name, copy_from: S.tpl.id }) }); S.dirty = false; await loadList(d.template.id); } catch (e) { toast(e.message, 'error'); }
    };
    $('rd-delete').onclick = async () => {
      if (!confirm(`Delete the template "${S.tpl.name}"? Decks already made are not affected.`)) return;
      try { await call(`${API}/${encodeURIComponent(S.tpl.id)}`, { method: 'DELETE' }); S.tpl = null; S.dirty = false; await loadList(); } catch (e) { toast(e.message, 'error'); }
    };
    $('rd-builtin').onclick = async () => {
      if (!confirm('Go back to the built-in design? Your uploaded PowerPoint is removed from this template.')) return;
      try { await call(`${API}/${encodeURIComponent(S.tpl.id)}/file`, { method: 'DELETE' }); S.dirty = false; await loadList(S.tpl.id); } catch (e) { toast(e.message, 'error'); }
    };
    $('rd-upload').onchange = e => upload(e.target.files[0]);
    $('rd-edit').onclick = editInPowerPoint;
    $('rd-save').onclick = save;
    $('rd-sample').onclick = sample;
    ['rd-name', 'rd-desc'].forEach(id => $(id).addEventListener('input', () => dirty()));
    ['rd-range', 'rd-kind'].forEach(id => $(id).addEventListener('change', () => { if (id === 'rd-kind') dirty(); S.vals = null; S.data.clear(); S.cves.clear(); drawStage(); preview(); }));
    document.querySelectorAll('[data-tab]').forEach(b => b.addEventListener('click', () => {
      document.querySelectorAll('[data-tab]').forEach(x => x.setAttribute('aria-selected', String(x === b)));
      document.querySelectorAll('[data-pane]').forEach(p => { p.hidden = p.dataset.pane !== b.dataset.tab; });
      if (b.dataset.tab === 'deck') drawStage(); else if (b.dataset.tab === 'roles') roles();
    }));
    window.addEventListener('beforeunload', e => { if (S.dirty) { e.preventDefault(); e.returnValue = ''; } });
    new ResizeObserver(() => { if (S.tpl && !$('rd-main').hidden) drawStage(); }).observe($('rd-stage'));
    await loadList();
  }
  init().catch(e => { $('rd-none').innerHTML = `<span class="sr-err">${esc(e.message)}</span>`; });
})();
