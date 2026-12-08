// The Priority Calculator's Risk matrix tab: a heat map of the starting priority, likelihood (exploitation, then
// exposure) down the side with the likeliest on top, impact (asset criticality) across with the highest on the right.
// Built from the server's table (api/scoring/priority_matrix.py), never a copy of it; all text set as text.
window.PriorityRiskMatrix = (() => {
  const $ = (id) => document.getElementById(id);
  const cells = [];
  let ref = null;

  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }
  const lv = (name) => 'pc-lv-' + ref.levels.indexOf(name);

  function build(reference, phrase) {
    ref = reference;
    const impact = ref.inputs.criticality.slice().reverse();   // Low, Medium, High: impact grows to the right
    const tbl = el('table', 'pc-heat');
    const head = el('thead');
    const hr = el('tr');
    const corner = el('th', 'pc-heat__corner', 'Exploitation / exposure');
    corner.colSpan = 2;
    hr.appendChild(corner);
    impact.forEach((c) => { const th = el('th', null, c); th.scope = 'col'; hr.appendChild(th); });
    head.appendChild(hr);
    const body = el('tbody');
    ref.inputs.exploitation.forEach((e) => {
      ref.inputs.exposure.forEach((x, xi) => {
        const tr = el('tr');
        if (xi === 0) {
          const th = el('th', 'pc-heat__group', e);
          th.rowSpan = ref.inputs.exposure.length;
          th.scope = 'rowgroup';
          tr.appendChild(th);
        }
        const rh = el('th', 'pc-heat__row', x);
        rh.scope = 'row';
        tr.appendChild(rh);
        impact.forEach((c) => {
          const name = ref.matrix[e][x][ref.inputs.criticality.indexOf(c)];
          const td = el('td', lv(name));
          const moved = el('span', 'pc-heat__moved');
          td.append(el('span', 'pc-heat__name', name), moved);
          td.title = e + ', ' + x + ', ' + c + ' criticality: ' + name;
          tr.appendChild(td);
          cells.push({ td, moved, e, x, c });
        });
        body.appendChild(tr);
      });
    });
    const foot = el('caption', 'pc-heat__caption', 'Impact (asset criticality) →');
    tbl.append(foot, head, body);
    $('pc-matrix').replaceChildren(tbl);

    $('pc-legend').replaceChildren(...ref.levels.slice().reverse().map((name) => {
      const item = el('span', 'pc-heat-legend__item');
      item.append(el('span', 'pc-heat-legend__swatch ' + lv(name)), el('b', null, name), el('span', 'text-muted', ' ' + phrase(name)));
      return item;
    }));
  }

  // state: the picks; result: the server's answer, or null while incomplete
  function mark(state, result) {
    if (!ref) return;
    const any = state.exploitation || state.exposure || state.criticality;
    let here = null;
    cells.forEach((cell) => {
      const hit = (!state.exploitation || state.exploitation === cell.e) && (!state.exposure || state.exposure === cell.x)
        && (!state.criticality || state.criticality === cell.c);
      const exact = !!result && hit;
      cell.td.classList.toggle('is-dim', !!any && !hit);
      cell.td.classList.toggle('is-sel', exact);
      const moved = exact && result.final !== result.base;
      cell.moved.textContent = moved ? (result.final > result.base ? '▲ ' : '▼ ') + result.final_name : '';
      cell.moved.className = 'pc-heat__moved' + (moved ? ' ' + lv(result.final_name) : '');
      if (exact) here = cell;
    });
    $('pc-risk-now').textContent = here
      ? 'Now: ' + result.base_name + (result.final !== result.base ? ', refined to ' + result.final_name : '')
      : '';
  }

  return { build, mark };
})();
