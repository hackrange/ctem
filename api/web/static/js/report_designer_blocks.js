// The template designer's inspector: the selected slide's settings (design, title, texts, notes, CVE list) and the
// selected slot's chart (an SLA chart or a dashboard chart). Builds plain objects; the server checks every field again.
window.DeckBlocks = (() => {
  const MEASURE_HINT = {
    new: 'first found in the period', open: 'found in the period, still open', on_track: 'found in the period, open, not due yet',
    due: 'fell due in the period', overdue: 'fell due in the period, still open', breached: 'fell due in the period: open past due or fixed late',
    fixed: 'fixed in the period', met: 'fixed in the period by the due date', late: 'fixed in the period after the due date',
    mttr: 'mean days from found to fixed', exceptions: 'accepted as a risk, first found in the period',
    impacts: 'attack impacts a NodeZero pentest finished in the period proved (whole pentest: device filters do not apply)',
    impacts_open: 'of those impacts, the ones NodeZero still has open now', pentests: 'NodeZero pentests finished in the period' };
  const CHART_LABEL = { template: "The design's own chart (keeps its look)", column: 'Columns', column3d: '3D columns', stacked: 'Stacked columns',
    bar: 'Bars (horizontal)', line: 'Line', area: 'Area', pie: 'Pie', doughnut: 'Doughnut' };
  const GROUP_LABEL = { none: 'Nothing (one bar per period)', severity: 'Severity', source: 'Source', device_type: 'Device type',
    os_family: 'OS family', vulnerability: 'Vulnerability', asset: 'Asset' };
  const opt = (v, label, cur) => `<option value="${esc(v)}"${String(v) === String(cur) ? ' selected' : ''}>${esc(label)}</option>`;
  const field = (label, inner, hint = '') => `<label class="rd-f"><span>${esc(label)}</span>${inner}${hint ? `<small>${esc(hint)}</small>` : ''}</label>`;
  const SEVS = ['critical', 'high', 'medium', 'low'];
  const cap = s => s.charAt(0).toUpperCase() + s.slice(1);

  function slideForm(el, slide, ctx, onChange) {
    const lay = ctx.fileSlides[slide.layout] || {};
    const vars = new Set(lay.variables || []);
    const textKeys = ['text', 'text2', 'text3', 'text4'].filter(k => vars.has(k));
    el.innerHTML = `<h3 class="rd-h">Slide</h3>
      ${field('Design', `<select class="filter-select" data-k="layout">${ctx.layout.content.map(i => opt(i, `${i + 1}. ${(ctx.fileSlides[i] || {}).title || 'Slide'}`, slide.layout)).join('')}</select>`,
        'A content page of the template; its charts and {{chart}} boxes are the slots below.')}
      ${field('Title', `<input class="form-input" data-k="title" maxlength="200" value="${esc(slide.title)}">`, 'Variables work here, e.g. Servers, {{period}}. You can also click the title on the slide.')}
      ${textKeys.map((k, i) => field(`Text ${i + 1} ({{${k}}})`, `<textarea class="form-input" rows="4" data-text="${i}" maxlength="2000">${esc((slide.texts || [])[i] || '')}</textarea>`)).join('')}
      ${!textKeys.length ? '<p class="text-muted text-sm">This design has no {{text}} box; add one in PowerPoint to write free text here.</p>' : ''}
      ${(lay.repeats || []).includes('cves') ? cveForm(slide.cves) : ''}
      ${field('Speaker notes', `<textarea class="form-input" rows="3" data-k="notes" maxlength="4000">${esc(slide.notes || '')}</textarea>`)}
      <label class="rd-check"><input type="checkbox" data-k="hidden"${slide.hidden ? ' checked' : ''}> Leave this slide out of the deck for now</label>
      ${(lay.slots || []).length ? `<p class="text-muted text-sm">Click a chart on the slide to choose what it shows (${lay.slots.length} slot${lay.slots.length > 1 ? 's' : ''}).</p>` : ''}`;
    el.oninput = el.onchange = e => {
      const t = e.target;
      if (t.dataset.k === 'layout') slide.layout = +t.value;
      else if (t.dataset.k === 'hidden') slide.hidden = t.checked;
      else if (t.dataset.k) slide[t.dataset.k] = t.value;
      else if (t.dataset.text != null) { slide.texts = slide.texts || []; slide.texts[+t.dataset.text] = t.value; }
      else if (t.closest('[data-cves]')) slide.cves = readCves(el);
      onChange(t.dataset.k === 'layout' ? 'layout' : t.closest('[data-cves]') ? 'cves' : 'text');
    };
  }

  function cveForm(c) {
    c = c || { mode: 'auto', top: 3, noun: 'devices', items: [] };
    return `<fieldset class="rd-set" data-cves><legend>CVE list ({{#cves}} section)</legend>
      ${field('Which CVEs', `<select class="filter-select" data-c="mode">${opt('auto', 'Automatic: newly known-exploited, most exposed', c.mode)}${opt('manual', 'These CVEs', c.mode)}</select>`)}
      ${field('How many (automatic)', `<input class="form-input" type="number" min="1" max="10" data-c="top" value="${esc(c.top || 3)}">`)}
      ${field('CVEs, one per line: CVE-ID, display name, SLA days', `<textarea class="form-input" rows="3" data-c="items" placeholder="CVE-2021-44228, Log4Shell, 3">${
        esc((c.items || []).map(i => [i.id, i.name, i.sla_days].filter(x => x != null && x !== '').join(', ')).join('\n'))}</textarea>`)}
      ${field('Call the devices', `<input class="form-input" data-c="noun" maxlength="30" value="${esc(c.noun || 'devices')}">`, 'as in "Initial exposure: 64 servers"')}
      ${field('SLA days for all (blank: by severity)', `<input class="form-input" type="number" min="1" max="365" data-c="sla_days" value="${esc(c.sla_days || '')}">`)}</fieldset>`;
  }

  function readCves(el) {
    const v = k => el.querySelector(`[data-c="${k}"]`).value;
    const items = v('items').split('\n').map(l => l.split(',').map(x => x.trim())).filter(p => p[0])
      .map(([id, name, d]) => ({ id: id.toUpperCase(), name: name || '', sla_days: d ? Number(d) : null }));
    return { mode: v('mode'), top: Number(v('top')) || 3, noun: v('noun'), sla_days: v('sla_days') ? Number(v('sla_days')) : null, items };
  }

  function blockForm(el, block, ctx, onChange) {
    const type = block.type || 'none';
    el.innerHTML = `<h3 class="rd-h">Chart ${ctx.slotIndex + 1}</h3>
      ${field('Shows', `<select class="filter-select" data-b="type">${opt('none', 'Nothing (left out)', type)}${opt('sla', 'SLA chart', type)}${opt('widget', 'A dashboard chart', type)}</select>`)}
      <div data-body></div>`;
    const body = el.querySelector('[data-body]');
    if (type === 'sla') slaForm(body, block, ctx, onChange);
    else if (type === 'widget') widgetForm(body, block, ctx, onChange);
    el.querySelector('[data-b="type"]').onchange = e => {
      Object.keys(block).forEach(k => delete block[k]);
      block.type = e.target.value;
      if (block.type === 'sla') Object.assign(block, { chart: 'template', x: 'period', group: 'none', measures: [{ m: 'breached', label: 'Breached', color: '#C62828' }, { m: 'met', label: 'Met', color: '#2E7D32' }] });
      if (block.type === 'widget') Object.assign(block, { metric: (ctx.spec.metrics[0] || {}).id, chart: 'template', params: {} });
      blockForm(el, block, ctx, onChange); onChange();
    };
  }

  function slaForm(el, b, ctx, onChange) {
    const roles = (ctx.spec.filter_options.roles || []).map(r => [`role:${r.key}`, r.name]);
    const groups = [...ctx.spec.groups.map(g => [g, GROUP_LABEL[g] || g]), ...roles];
    b.measures = b.measures && b.measures.length ? b.measures : [{ m: 'breached' }];
    el.innerHTML = `
      ${field('Chart type', `<select class="filter-select" data-s="chart">${ctx.spec.charts.map(c => opt(c, CHART_LABEL[c] || c, b.chart || 'template')).join('')}</select>`)}
      ${field('Along the bottom', `<select class="filter-select" data-s="x">${opt('period', 'Time (each period)', b.x)}${opt('group', 'Groups (the whole range)', b.x)}</select>`)}
      ${field(b.x === 'group' ? 'Groups' : 'Split each period by', `<select class="filter-select" data-s="group">${groups.map(([v, l]) => opt(v, l, b.group || 'none')).join('')}</select>`)}
      <div class="rd-row">${field('Top', `<input class="form-input" type="number" min="1" max="20" data-s="top" value="${esc(b.top || 6)}">`)}
        ${field('Period', `<select class="filter-select" data-s="period">${ctx.spec.periods.map(p => opt(p, p === 'auto' ? 'Automatic' : cap(p), b.period || 'auto')).join('')}</select>`)}</div>
      ${field('Covers', `<select class="filter-select" data-s="span">${opt(0, 'The report\'s dates', b.span || 0)}${[2, 3, 4, 6, 12, 13, 24].map(n => opt(n, `The last ${n} periods to the report's end`, b.span || 0)).join('')}</select>`,
        'e.g. a monthly report that charts the last 4 months')}
      <fieldset class="rd-set"><legend>Series</legend><div data-measures></div>
        <button type="button" class="btn btn--ghost btn--sm" data-add-m${b.measures.length >= ctx.spec.max_measures ? ' disabled' : ''}>Add a series</button></fieldset>
      <fieldset class="rd-set"><legend>Severities counted</legend>${SEVS.map(s => `<label class="rd-check"><input type="checkbox" data-sev="${s}"${!(b.severities || []).length || b.severities.includes(s) ? ' checked' : ''}> ${cap(s)}</label>`).join('')}</fieldset>
      <fieldset class="rd-set"><legend>Only findings from (none ticked: every tool)</legend>${ctx.spec.sources.map(s => `<label class="rd-check"><input type="checkbox" data-src="${esc(s)}"${(b.sources || []).includes(s) ? ' checked' : ''}> ${esc(s.replace(/_/g, ' '))}</label>`).join('')}</fieldset>
      <fieldset class="rd-set"><legend>Only these devices (on top of the report's filters)</legend><div data-filters></div></fieldset>
      ${field('Chart title (optional)', `<input class="form-input" data-s="title" maxlength="120" value="${esc(b.title || '')}">`)}
      <label class="rd-check"><input type="checkbox" data-s="labels"${b.labels !== false ? ' checked' : ''}> Show the numbers on the chart</label>
      <label class="rd-check"><input type="checkbox" data-s="unassigned"${b.unassigned ? ' checked' : ''}> Count devices with no owner as "Unassigned"</label>`;
    const ms = el.querySelector('[data-measures]');
    const drawMeasures = () => {
      ms.innerHTML = b.measures.map((m, i) => `<div class="rd-measure">
        <select class="filter-select" data-mi="${i}" data-mk="m" title="${esc(MEASURE_HINT[m.m] || '')}">${ctx.spec.measures.map(x => opt(x.value, x.label, m.m)).join('')}</select>
        <input class="form-input" data-mi="${i}" data-mk="label" maxlength="40" placeholder="Label" value="${esc(m.label || '')}" aria-label="Series label">
        <input type="color" data-mi="${i}" data-mk="color" value="${esc(m.color || '#4472C4')}" aria-label="Color" title="Color (clear: the design's own)">
        <button type="button" class="btn btn--ghost btn--sm" data-mclear="${i}" title="Use the design's color">Auto</button>
        <button type="button" class="btn btn--ghost btn--sm" data-mx="${i}" aria-label="Remove series">&times;</button>
        <small class="rd-hint">${esc(MEASURE_HINT[m.m] || '')}${m.color ? '' : ' · design color'}</small></div>`).join('');
    };
    drawMeasures();
    const filt = DashFilters.mount(el.querySelector('[data-filters]'), ctx.spec.filter_options, { filters: b.filters || [], match: b.match }, () => {
      const g = filt.get(); b.filters = g.filters; b.match = g.filter_match; onChange();
    });
    el.oninput = el.onchange = e => {
      const t = e.target;
      if (t.dataset.s) {
        const k = t.dataset.s;
        b[k] = t.type === 'checkbox' ? t.checked : ['top', 'span'].includes(k) ? Number(t.value) : t.value;
        if (k === 'x' && e.type === 'change') { slaForm(el, b, ctx, onChange); }
      } else if (t.dataset.mi != null) {
        const m = b.measures[+t.dataset.mi];
        m[t.dataset.mk] = t.value;
        if (t.dataset.mk === 'm' && e.type === 'change') { m.label = (ctx.spec.measures.find(x => x.value === t.value) || {}).label; drawMeasures(); }
      } else if (t.dataset.src) {
        b.sources = ctx.spec.sources.filter(s => el.querySelector(`[data-src="${s}"]`).checked);
      } else if (t.dataset.sev) {
        const on = SEVS.filter(s => el.querySelector(`[data-sev="${s}"]`).checked);
        b.severities = on.length === SEVS.length ? [] : on;
      } else return;
      if (e.type === 'change' || t.tagName === 'INPUT') onChange();
    };
    el.onclick = e => {
      const t = e.target;
      if (t.dataset.mx != null) { b.measures.splice(+t.dataset.mx, 1); if (!b.measures.length) b.measures.push({ m: 'breached' }); slaForm(el, b, ctx, onChange); onChange(); }
      if (t.dataset.mclear != null) { b.measures[+t.dataset.mclear].color = ''; drawMeasures(); onChange(); }
      if (t.hasAttribute('data-add-m')) { b.measures.push({ m: 'new', label: 'New' }); slaForm(el, b, ctx, onChange); onChange(); }
    };
  }

  function widgetForm(el, b, ctx, onChange) {
    const metrics = ctx.spec.metrics;
    const m = metrics.find(x => x.id === b.metric) || metrics[0];
    if (!m) { el.innerHTML = '<p class="text-muted">No dashboard charts are available.</p>'; return; }
    b.metric = m.id;
    b.viz = m.viz.includes(b.viz) ? b.viz : m.viz[0];
    b.params = b.params || {};
    const cats = [...new Set(metrics.map(x => x.category))];
    el.innerHTML = `
      ${field('Dashboard chart', `<select class="filter-select" data-w="metric">${cats.map(c => `<optgroup label="${esc(c)}">${metrics.filter(x => x.category === c).map(x => opt(x.id, x.label, m.id)).join('')}</optgroup>`).join('')}</select>`, m.description || '')}
      ${field('Shown as', `<select class="filter-select" data-w="viz">${m.viz.map(v => opt(v, v, b.viz)).join('')}</select>`)}
      ${m.params.map(p => paramField(p, b.params[p.key])).join('')}
      ${field('Chart type in the deck', `<select class="filter-select" data-w="chart">${ctx.spec.charts.map(c => opt(c, CHART_LABEL[c] || c, b.chart || 'template')).join('')}</select>`)}
      ${m.filterable ? '<fieldset class="rd-set"><legend>Only these devices</legend><div data-filters></div></fieldset>' : ''}
      ${field('Chart title (optional)', `<input class="form-input" data-w="title" maxlength="120" value="${esc(b.title || '')}">`)}
      <p class="text-muted text-sm">Dashboard charts show live data with their own filters; the report's dates and filters apply to SLA charts.</p>`;
    if (m.filterable) {
      const filt = DashFilters.mount(el.querySelector('[data-filters]'), ctx.spec.filter_options, { filters: b.filters || [], match: b.match }, () => {
        const g = filt.get(); b.filters = g.filters; b.match = g.filter_match; onChange();
      });
    }
    el.onchange = e => {
      const t = e.target;
      if (t.dataset.w === 'metric') { b.metric = t.value; b.params = {}; b.viz = null; widgetForm(el, b, ctx, onChange); }
      else if (t.dataset.w) b[t.dataset.w] = t.value;
      else if (t.dataset.p) {
        const p = m.params.find(x => x.key === t.dataset.p);
        b.params[p.key] = p.type === 'multi' ? [...el.querySelectorAll(`[data-p="${p.key}"]:checked`)].map(x => x.value)
          : p.type === 'int' ? Number(t.value) : p.type === 'bool' ? t.checked : t.value;
      } else return;
      onChange();
    };
  }

  function paramField(p, cur) {
    if (p.type === 'multi') {
      const on = new Set(cur || []);
      return `<fieldset class="rd-set"><legend>${esc(p.label)}</legend>${p.choices.map(c => `<label class="rd-check"><input type="checkbox" data-p="${esc(p.key)}" value="${esc(c.value)}"${on.has(c.value) ? ' checked' : ''}> ${esc(c.label)}</label>`).join('')}</fieldset>`;
    }
    if (p.choices) return field(p.label, `<select class="filter-select" data-p="${esc(p.key)}">${p.choices.map(c => opt(c.value, c.label, cur ?? p.default)).join('')}</select>`);
    if (p.type === 'int') return field(p.label, `<input class="form-input" type="number" data-p="${esc(p.key)}" min="${p.min}" max="${p.max}" value="${esc(cur ?? p.default ?? '')}">`);
    if (p.type === 'bool') return `<label class="rd-check"><input type="checkbox" data-p="${esc(p.key)}"${(cur ?? p.default) ? ' checked' : ''}> ${esc(p.label)}</label>`;
    return field(p.label, `<input class="form-input" data-p="${esc(p.key)}" maxlength="128" value="${esc(cur ?? '')}" placeholder="${esc(p.hint || '')}">`);
  }

  return { slideForm, blockForm };
})();
