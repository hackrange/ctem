// The template designer's slide view: a template slide drawn from its shapes (api/reports/pptx_canvas.py) at any size,
// with {{variables}} filled from a live preview, {{#cves}} sections expanded, the deck's title editable in place and each
// slot showing its chart (Apache ECharts) the way the deck will. Text only ever goes in through esc() or textContent.
window.DeckCanvas = (() => {
  const VAR = /\{\{\s*([#/]?[A-Za-z][A-Za-z0-9_.]{0,60})\s*\}\}/g;
  const PALETTE = ['#4472C4', '#ED7D31', '#A5A5A5', '#FFC000', '#5B9BD5', '#70AD47', '#264478', '#9E480E'];
  const charts = new Map();

  function fillText(text, vals) {
    if (!vals) return esc(text).replace(/\{\{[^}]*\}\}/g, m => `<span class="dc-var">${m}</span>`);
    return text.split(VAR).map((part, i) => (i % 2 ? (part in vals ? esc(vals[part]) : `<span class="dc-var">{{${esc(part)}}}</span>`) : esc(part))).join('');
  }

  // {{#name}} ... {{/name}} paragraphs repeated per item, as the server does
  function expand(paras, lists) {
    const out = [];
    for (let i = 0; i < paras.length; i++) {
      const m = /^\{\{\s*#([A-Za-z][A-Za-z0-9_]*)\s*\}\}$/.exec(paras[i].text.trim());
      const end = m ? paras.findIndex((p, j) => j > i && p.text.trim() === `{{/${m[1]}}}`) : -1;
      if (!m || end < 0) { out.push({ p: paras[i] }); continue; }
      const tmpl = paras.slice(i + 1, end), items = lists && lists[m[1]];
      if (!items) { tmpl.forEach(p => out.push({ p, item: null, list: m[1] })); }
      else if (!items.length) out.push({ p: { ...tmpl[0], text: 'None in this period.' } });
      else items.forEach(it => tmpl.forEach(p => out.push({ p, item: it, list: m[1] })));
      i = end;
    }
    return out;
  }

  function paraHtml(entry, vals, scale) {
    const p = entry.p;
    let v = vals;
    if (entry.item) { v = { ...(vals || {}) }; Object.entries(entry.item).forEach(([k, x]) => { v[`${entry.list}.${k}`] = x; }); }
    const lines = (p.text || '').split('\n');
    const size = Math.max(4, p.size * scale);
    const align = { ctr: 'center', r: 'right', just: 'justify' }[p.align] || 'left';
    return lines.map(t => `<div class="dc-p" style="font-size:${size.toFixed(1)}px;font-weight:${p.bold ? 700 : 400};color:${esc(p.color || '#222')};
      text-align:${align};padding-left:${(p.level || 0) * 1.6 * size}px">${t ? fillText(t, v) : '&nbsp;'}</div>`).join('');
  }

  function textOf(item) { return (item.paras || []).map(p => p.text).join('\n'); }

  // slide: one canvas slide; o: {widthPt, media(key), vals, title, texts, lists, slots: [{data, look, selected, label}],
  //   onSlot(n), onTitle(text), mini}
  function draw(el, slide, o) {
    const w = el.clientWidth || 800, scale = w / (o.widthPt || 960);
    el.classList.add('dc');
    el.style.aspectRatio = String(o.ratio || 16 / 9);
    const bg = slide.bg || {};
    el.style.background = bg.image ? `#fff url("${o.media(bg.image)}") center/cover no-repeat` : (bg.color || '#fff');
    const vals = o.vals ? { ...o.vals, 'slide.title': o.title || '', ...(o.texts || []).reduce((a, t, i) => ({ ...a, [i ? `text${i + 1}` : 'text']: t }), {}) } : null;
    const html = [];
    for (const it of slide.items) {
      const pos = `left:${it.x * 100}%;top:${it.y * 100}%;width:${it.w * 100}%;height:${it.h * 100}%`;
      if (it.t === 'image') { html.push(`<img class="dc-img" alt="" src="${esc(o.media(it.image))}" style="${pos}">`); continue; }
      if (it.t === 'slot') {
        const s = (o.slots || [])[it.slot] || {};
        html.push(`<div class="dc-slot${s.selected ? ' is-sel' : ''}${s.data ? '' : ' is-empty'}" data-slot="${it.slot}" style="${pos}"
          ${o.mini ? '' : `role="button" tabindex="0" aria-label="${esc(s.label || `Chart ${it.slot + 1}`)}"`}>
          <div class="dc-chart" data-chart="${it.slot}"></div>${o.mini ? '' : `<span class="dc-tag">${esc(s.label || `Chart ${it.slot + 1}`)}</span>`}</div>`);
        continue;
      }
      if (it.t === 'table' || it.t === 'frame') { html.push(`<div class="dc-frame" style="${pos}">${it.t === 'table' ? 'Table' : ''}</div>`); continue; }
      const fill = it.fill ? `background:${esc(it.fill)};` : '';
      const line = it.line ? `border:1px solid ${esc(it.line)};` : '';
      const round = it.geom === 'ellipse' ? 'border-radius:50%;' : it.geom === 'roundRect' ? 'border-radius:8%;' : '';
      let paras = it.paras || [];
      const raw = textOf(it);
      const isTitle = it.title && o.title != null && !raw.includes('{{');
      if (isTitle) paras = [{ ...(paras[0] || { size: 32, bold: true, color: '#000', align: 'l' }), text: o.title }];
      const justify = { ctr: 'center', b: 'flex-end' }[it.anchor] || 'flex-start';
      const body = expand(paras, o.lists).map(e => paraHtml(e, vals, scale)).join('');
      const editable = !o.mini && (isTitle || /\{\{\s*slide\.title\s*\}\}/.test(raw));
      html.push(`<div class="dc-shape${editable ? ' dc-title' : ''}" style="${pos};${fill}${line}${round}justify-content:${justify}"
        ${editable ? 'data-title="1" title="Click to edit the slide title"' : ''}>${body}</div>`);
    }
    el.innerHTML = html.join('');
    if (!o.mini) wire(el, o);
    el.querySelectorAll('[data-chart]').forEach(c => {
      const s = (o.slots || [])[+c.dataset.chart] || {};
      const item = slide.items.find(x => x.t === 'slot' && x.slot === +c.dataset.chart) || {};
      paint(c, s.data, { ...item, ...(s.look || {}) }, scale, o.mini);
    });
  }

  function wire(el, o) {
    el.querySelectorAll('[data-slot]').forEach(s => {
      const go = () => o.onSlot && o.onSlot(+s.dataset.slot);
      s.addEventListener('click', go);
      s.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
    });
    el.querySelectorAll('[data-title]').forEach(t => {
      t.addEventListener('click', () => {
        if (t.querySelector('input')) return;
        const first = t.querySelector('.dc-p');
        const inp = document.createElement('input');
        inp.className = 'dc-edit'; inp.value = o.title || ''; inp.maxLength = 200; inp.setAttribute('aria-label', 'Slide title');
        if (first) { inp.style.fontSize = first.style.fontSize; inp.style.fontWeight = first.style.fontWeight; inp.style.color = first.style.color; }
        t.innerHTML = ''; t.appendChild(inp); inp.focus(); inp.select();
        const done = keep => { if (keep && o.onTitle) o.onTitle(inp.value.trim()); else if (o.onTitle) o.onTitle(o.title || ''); };
        inp.addEventListener('keydown', e => { if (e.key === 'Enter') done(true); if (e.key === 'Escape') done(false); });
        inp.addEventListener('blur', () => done(true));
      });
    });
  }

  function paint(host, data, look, scale, mini) {
    const old = charts.get(host);
    if (old) { old.dispose(); charts.delete(host); }
    if (!data || data.kind === 'none') { host.innerHTML = `<div class="dc-empty">${mini ? '' : 'Click to choose a chart'}</div>`; return; }
    if (data.loading) { host.innerHTML = `<div class="dc-empty">${mini ? '' : '<span class="vd-spin"></span>'}</div>`; return; }
    if (data.kind === 'empty') { host.innerHTML = `<div class="dc-empty">${esc(data.text || 'No data in this period.')}</div>`; return; }
    if (data.kind === 'value') {
      host.innerHTML = `<div class="dc-value"><b style="font-size:${54 * scale}px">${esc(data.value)}</b><span style="font-size:${18 * scale}px">${esc(data.label || '')}</span></div>`;
      return;
    }
    if (data.kind === 'table') {
      host.innerHTML = `<table class="dc-table" style="font-size:${Math.max(6, 12 * scale)}px"><tr>${data.columns.map(c => `<th>${esc(c)}</th>`).join('')}</tr>${
        data.rows.slice(0, 15).map(r => `<tr>${r.map(v => `<td>${esc(typeof v === 'number' ? v.toLocaleString() : v)}</td>`).join('')}</tr>`).join('')}</table>`;
      return;
    }
    if (typeof echarts === 'undefined') return;
    const ch = echarts.init(host, null, { renderer: mini ? 'canvas' : 'svg' });
    charts.set(host, ch);
    ch.setOption(option(data, look, scale, mini));
    if (!mini) new ResizeObserver(() => ch.resize()).observe(host);
  }

  function option(d, look, scale, mini) {
    const kind = d.chart === 'template' ? (/pie|doughnut/i.test(look.chart || '') ? (look.chart.includes('doughnut') ? 'doughnut' : 'pie')
      : /line/i.test(look.chart || '') ? 'line' : /area/i.test(look.chart || '') ? 'area' : look.horizontal ? 'bar' : look.stacked ? 'stacked' : 'column') : d.chart;
    const multi = d.categories.length && Array.isArray(d.categories[0]);
    const cats = multi ? d.categories.flatMap(([top, subs]) => subs.map((s, i) => (i === 0 ? `${s}\n${top}` : s))) : d.categories.map(String);
    const color = (s, i) => s.color || (look.colors && look.colors[i]) || PALETTE[i % PALETTE.length];
    const fs = Math.max(7, 11 * scale);
    const lbl = { show: d.labels !== false && !mini, fontSize: fs, formatter: p => (p.value == null ? '' : Number(p.value).toLocaleString()) };
    if (kind === 'pie' || kind === 'doughnut') {
      const s = d.series[0] || { values: [] };
      return { animation: false, legend: mini ? { show: false } : { right: 0, top: 'middle', orient: 'vertical', textStyle: { fontSize: fs } },
        title: d.title ? { text: d.title, left: 'center', textStyle: { fontSize: fs * 1.3 } } : undefined,
        series: [{ type: 'pie', radius: kind === 'doughnut' ? ['45%', '70%'] : '70%', center: ['40%', '55%'], label: { show: !mini, position: 'inside', fontSize: fs, color: '#fff', formatter: p => Number(p.value).toLocaleString() },
          data: cats.map((c, i) => ({ name: c.replace('\n', ' '), value: s.values[i], itemStyle: (d.point_colors || [])[i] ? { color: `#${d.point_colors[i]}` } : { color: PALETTE[i % 8] } })) }] };
    }
    const horizontal = kind === 'bar';
    const catAxis = { type: 'category', data: horizontal ? [...cats].reverse() : cats, axisLabel: { fontSize: fs, interval: 0, hideOverlap: true } };
    const valAxis = { type: 'value', axisLabel: { fontSize: fs }, splitLine: { lineStyle: { type: 'dashed', color: '#e5e7eb' } } };
    return { animation: false, grid: { left: 6, right: 12, top: d.title ? 34 : 26, bottom: 4, containLabel: true },
      title: d.title ? { text: d.title, left: 'center', textStyle: { fontSize: fs * 1.3 } } : undefined,
      legend: mini ? { show: false } : { top: d.title ? 16 : 0, textStyle: { fontSize: fs }, itemWidth: 10, itemHeight: 8 },
      xAxis: horizontal ? valAxis : catAxis, yAxis: horizontal ? catAxis : valAxis,
      series: d.series.map((s, i) => ({ name: s.name, type: kind === 'line' || kind === 'area' ? 'line' : 'bar', stack: kind === 'stacked' ? 's' : undefined,
        areaStyle: kind === 'area' ? {} : undefined, color: color(s, i), label: { ...lbl, position: horizontal ? 'right' : 'top' },
        data: horizontal ? [...s.values].reverse() : s.values, barMaxWidth: 40 })) };
  }

  return { draw, fillText };
})();
