// The widget editor (pick a metric, chart type and options, with a live preview) and the AI "describe a widget" box.
(function () {
  const VIZ = { kpi: 'Number', gauge: 'Gauge', line: 'Line', area: 'Area', bar: 'Bars', stacked: 'Stacked bars', column: 'Columns',
               donut: 'Donut', pie: 'Pie', table: 'Table', bubble: 'Bubbles', scatter: 'Scatter' };
  const COLORS = ['blue', 'green', 'red', 'orange', 'yellow', 'purple', 'teal', 'gray'];
  const uid = () => Math.random().toString(36).slice(2, 14);

  async function preview(el, w) {
    DashRender.render(el, w, null, false);
    const r = await DashRender.api('POST', '/api/v1/dashboards/data', { widgets: [{ ...w, id: 'preview' }] });
    DashRender.render(el, w, (r.data || {}).preview || { error: r.error || 'No preview' }, false);
  }

  // opts: { catalog: [metric specs], widget?: existing, onSave(widget) }
  function open(opts) {
    const cat = opts.catalog;
    const byId = Object.fromEntries(cat.map(m => [m.id, m]));
    const PCT = 'Percentages';   // every metric that answers as a %, whatever its own category
    const cats = [...new Set(cat.map(m => m.category)), ...(cat.some(m => m.percent) ? [PCT] : [])];
    const w = opts.widget ? JSON.parse(JSON.stringify(opts.widget)) : null;
    const d = DashRender.dialog('dw-editor', w && !opts.isNew ? 'Edit widget' : 'Add a widget', 820);
    d.body.innerHTML = `<div class="dw-edit">
      ${opts.note ? `<div class="tk-note" style="grid-column:1/-1">The AI noted: ${esc(opts.note)}</div>` : ''}
      <div class="dw-edit__form">
        <label class="form-label" for="dwe-cat">Data</label>
        <select id="dwe-cat" class="form-input">${cats.map(c => `<option>${esc(c)}</option>`).join('')}</select>
        <label class="form-label" for="dwe-metric" style="margin-top:8px">Metric</label>
        <select id="dwe-metric" class="form-input"></select>
        <div id="dwe-about" class="text-sm text-muted" style="margin-top:4px"></div>
        <label class="form-label" for="dwe-viz" style="margin-top:8px">Show as</label>
        <select id="dwe-viz" class="form-input"></select>
        <div id="dwe-params"></div>
        <div id="dwe-filters" style="margin-top:12px"></div>
        <label class="form-label" for="dwe-title" style="margin-top:8px">Title</label>
        <input id="dwe-title" class="form-input" maxlength="120">
        <div class="form-label" style="margin-top:12px">Style</div>
        <label class="form-label text-sm" for="dwe-color" style="margin-top:4px">Color</label>
        <select id="dwe-color" class="form-input"><option value="">Automatic</option>${COLORS.map(c =>
          `<option value="${c}">${c[0].toUpperCase() + c.slice(1)}</option>`).join('')}</select>
        <label class="form-label text-sm" for="dwe-op" style="margin-top:6px">Transparency</label>
        <select id="dwe-op" class="form-input">${[100, 85, 70, 55, 40, 25].map(o => `<option value="${o}">${o === 100 ? 'Solid' : `${o}% (see-through)`}</option>`).join('')}</select>
        <div id="dwe-thresholds" style="margin-top:6px">
          <div style="display:flex;gap:8px">
            <div style="flex:1"><label class="form-label text-sm" for="dwe-warn">Amber at</label><input id="dwe-warn" type="number" class="form-input" placeholder="e.g. 10"></div>
            <div style="flex:1"><label class="form-label text-sm" for="dwe-bad">Red at</label><input id="dwe-bad" type="number" class="form-input" placeholder="e.g. 50"></div>
          </div>
          <label class="tk-radio" style="margin-top:6px"><input type="checkbox" id="dwe-higher" checked> Higher is worse</label>
        </div>
      </div>
      <div class="dw-edit__preview"><div class="text-sm text-muted" style="margin-bottom:4px">Preview (your data)</div>
        <div id="dwe-preview" class="dw-body" style="height:260px;border:1px solid var(--border);border-radius:8px"></div></div>
    </div>`;
    const $ = id => document.getElementById(id);
    let titleTouched = !!w;

    function fillMetrics(sel) {
      const pick = $('dwe-cat').value;
      const list = cat.filter(m => (pick === PCT ? m.percent : m.category === pick));
      $('dwe-metric').innerHTML = list.map(m => `<option value="${esc(m.id)}">${esc(m.label)}</option>`).join('');
      if (sel) $('dwe-metric').value = sel;
      fillMetric();
    }
    function fillMetric(params) {
      const m = byId[$('dwe-metric').value];
      $('dwe-about').textContent = m.description || '';
      $('dwe-viz').innerHTML = m.viz.map(v => `<option value="${v}">${VIZ[v] || v}</option>`).join('');
      if (w && w.metric === m.id) $('dwe-viz').value = w.viz;
      $('dwe-params').innerHTML = m.params.map(p => {
        const id = `dwp-${p.key}`, cur = params && params[p.key] != null ? params[p.key] : p.default;
        if (p.type === 'multi') {   // several at once; none ticked means all
          const on = new Set(Array.isArray(cur) ? cur : cur && cur !== 'any' ? [cur] : []);
          return `<span class="form-label" style="margin-top:8px;display:block">${esc(p.label)} <span class="text-muted">(none ticked: ${esc(String(p.all_label || 'all').toLowerCase())})</span></span>
            <div data-multi="${esc(p.key)}" style="display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:2px 12px;max-height:160px;overflow:auto;border:1px solid var(--border);border-radius:6px;padding:6px 8px">${
              p.choices.map(c => `<label class="tk-radio"><input type="checkbox" value="${esc(c.value)}"${on.has(c.value) ? ' checked' : ''}> ${esc(c.label)}</label>`).join('')}</div>`;
        }
        if (p.choices) return `<label class="form-label" for="${id}" style="margin-top:8px">${esc(p.label)}</label>
          <select id="${id}" class="form-input" data-p="${esc(p.key)}">${p.choices.map(c =>
            `<option value="${esc(c.value)}"${String(c.value) === String(cur) ? ' selected' : ''}>${esc(c.label)}</option>`).join('')}</select>`;
        if (p.type === 'text') return `<label class="form-label" for="${id}" style="margin-top:8px">${esc(p.label)}</label>
          <input id="${id}" type="text" class="form-input" data-p="${esc(p.key)}" maxlength="128" placeholder="${esc(p.hint || '')}" value="${esc(cur || '')}">`;
        if (p.type === 'int') return `<label class="form-label" for="${id}" style="margin-top:8px">${esc(p.label)}</label>
          <input id="${id}" type="number" class="form-input" data-p="${esc(p.key)}" min="${p.min}" max="${p.max}" value="${esc(cur)}">`;
        return `<label class="tk-radio" style="margin-top:10px"><input id="${id}" type="checkbox" data-p="${esc(p.key)}"${cur ? ' checked' : ''}> ${esc(p.label)}</label>`;
      }).join('');
      if (!titleTouched) $('dwe-title').value = m.label;
      $('dwe-thresholds').hidden = !isNumber(m);
      $('dwe-filters').hidden = m.filterable === false;
      refresh();
    }
    // A single number: a number metric, or a chart metric shown as Number
    const isNumber = m => m.shape === 'value' || (m.number && $('dwe-viz').value === 'kpi');
    function current() {
      const m = byId[$('dwe-metric').value];
      const params = {};
      d.body.querySelectorAll('[data-multi]').forEach(box => {
        params[box.dataset.multi] = [...box.querySelectorAll('input:checked')].map(x => x.value);
      });
      d.body.querySelectorAll('[data-p]').forEach(el => {
        const p = m.params.find(x => x.key === el.dataset.p);
        params[p.key] = el.type === 'checkbox' ? el.checked : p.type === 'int' ? Number(el.value) : el.value;
      });
      const small = isNumber(m);
      const style = {};
      if ($('dwe-color').value) style.color = $('dwe-color').value;
      if (Number($('dwe-op').value) < 100) style.opacity = Number($('dwe-op').value);
      if (small) {
        if ($('dwe-warn').value !== '') style.warn_at = Number($('dwe-warn').value);
        if ($('dwe-bad').value !== '') style.bad_at = Number($('dwe-bad').value);
        if (style.warn_at != null || style.bad_at != null) style.higher_is_worse = $('dwe-higher').checked;
      }
      const fl = m.filterable === false ? { filters: [], filter_match: 'all' } : filt.get();
      return { id: w ? w.id : uid(), metric: m.id, viz: $('dwe-viz').value, title: $('dwe-title').value.trim() || m.label, params, style, ...fl,
               x: w ? w.x : 0, y: w ? w.y : 0, w: w ? w.w : (small ? 3 : 6), h: w ? w.h : (small ? 2 : 4) };
    }
    let t;
    function refresh() { clearTimeout(t); t = setTimeout(() => preview($('dwe-preview'), current()), 250); }

    const filt = DashFilters.mount($('dwe-filters'), opts.filterOptions, { filters: (w && w.filters) || [], match: w && w.filter_match },
                                   () => refresh());
    $('dwe-cat').onchange = () => fillMetrics();
    $('dwe-metric').onchange = () => fillMetric();
    $('dwe-viz').onchange = () => { $('dwe-thresholds').hidden = !isNumber(byId[$('dwe-metric').value]); refresh(); };
    $('dwe-params').addEventListener('change', refresh);
    $('dwe-title').addEventListener('input', () => { titleTouched = true; });
    ['dwe-color', 'dwe-op', 'dwe-warn', 'dwe-bad', 'dwe-higher'].forEach(id => $(id).addEventListener('change', refresh));
    const st = (w && w.style) || {};
    $('dwe-color').value = st.color || '';
    $('dwe-op').value = String(st.opacity || 100);
    $('dwe-warn').value = st.warn_at != null ? st.warn_at : '';
    $('dwe-bad').value = st.bad_at != null ? st.bad_at : '';
    $('dwe-higher').checked = st.higher_is_worse !== false;
    if (w && byId[w.metric]) {
      $('dwe-cat').value = byId[w.metric].category;
      fillMetrics(w.metric);
      fillMetric(w.params);
      $('dwe-title').value = w.title;
    } else fillMetrics();
    d.button('Cancel', 'btn--ghost', () => { DashRender.dispose($('dwe-preview')); d.close(); });
    d.button(w && !opts.isNew ? 'Update widget' : 'Add to dashboard', 'btn--primary', () => {
      const out = current();
      if (/[<>]/.test(out.title)) return d.msg("Please don't use < or > in the title.", true);
      DashRender.dispose($('dwe-preview'));
      d.close();
      opts.onSave(out);
    });
  }

  // AI: describe a widget in plain words; the result opens in the editor to check before it's added
  function describe(opts) {
    const d = DashRender.dialog('dw-ai', 'Describe a widget', 560);
    d.body.innerHTML = `<p class="text-sm text-muted" style="margin-top:0">For example: "critical KEV findings on servers over the last 90 days" or
      "how many devices are hidden in Falcon".</p>
      <textarea id="dwa-text" class="form-input" rows="3" maxlength="2000"></textarea><div id="dwa-q" hidden></div>`;
    let answers = [];
    document.getElementById('dwa-text').addEventListener('input', () => { answers = []; document.getElementById('dwa-q').hidden = true; });
    d.button('Cancel', 'btn--ghost', d.close);
    const go = d.button('Draft it', 'btn--primary', async () => {
      const text = document.getElementById('dwa-text').value.trim();
      if (text.length < 5) return d.msg('Describe the widget first.', true);
      go.disabled = true;
      d.msg('Asking the AI...');
      const r = await DashRender.api('POST', '/api/v1/dashboards/ai/widget', { text, answers });
      go.disabled = false;
      if (r.question) { d.msg(''); DashRender.clarify(document.getElementById('dwa-q'), r, a => { answers.push(a); go.click(); }); return; }
      if (r.available === false) return d.msg('No AI integration is set up. Use Add widget instead, or add one under Integrations.', true);
      if (!r.widget) return d.msg(r.error || 'The AI had no suggestion. Try rewording it.', true);
      d.close();
      open({ catalog: opts.catalog, filterOptions: opts.filterOptions, widget: r.widget, onSave: opts.onSave, note: r.note, isNew: true });
    });
  }

  window.DashEditor = { open, describe };
})();
