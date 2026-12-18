// A device's Hardening tab: its configuration benchmark result (GET /api/v1/devices/{id}/hardening). Critical rules
// it fails come first, each with why it matters and an exception control; the rest of what it fails sits below.
// Everything goes through esc().
window.AssetHardening = (() => {
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  function row(s, canExcept) {
    const res = s.excepted ? '<span class="chip chip--info">Excepted</span>' : '<span class="chip chip--critical">Fails</span>';
    const exc = s.excepted || canExcept ? (window.PostureExcept ? PostureExcept.cell(s) : '') : '';
    return `<tr><td class="text-sm"><b>${esc(s.title)}</b></td><td class="text-sm text-muted">${esc(s.group || '')}</td>
      <td class="text-sm text-muted">${esc(s.why || '')}</td><td>${res}</td><td class="text-sm">${exc}</td></tr>`;
  }

  function draw(panel, d, id) {
    const crit = d.rules.filter(s => s.critical), rest = d.rules.filter(s => !s.critical);
    const tone = d.critical_failing ? 'chip--critical' : 'chip--low';
    const bench = [d.benchmark, d.version, d.profile].filter(Boolean).join(' · ');
    panel.innerHTML = `<div class="panel__header" style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap">
        <span class="panel__title">Configuration benchmark</span>
        <span class="text-sm text-muted">${d.scanned_at ? `Scanned ${esc(new Date(d.scanned_at).toLocaleDateString())}` : ''}</span></div>
      <div style="display:flex;gap:18px;flex-wrap:wrap;padding:10px 14px;align-items:center" class="text-sm">
        <span>${esc(bench)}</span><span><b>${esc(d.pct)}%</b> of ${esc(d.total)} rules pass</span>
        <span class="chip ${tone}">${esc(d.critical_failing)} critical rule${d.critical_failing === 1 ? '' : 's'} failing</span>
        <a href="/hardening">All rules</a></div>
      <div style="overflow:auto"><table class="data-table"><thead><tr><th>Critical rule</th><th>Guards against</th><th>Why it matters</th><th>Result</th><th>Exception</th></tr></thead><tbody>
      ${crit.map(s => row(s, d.can_except)).join('')
        || '<tr><td colspan="5" class="text-muted text-sm" style="text-align:center;padding:14px">This device fails no critical rule.</td></tr>'}</tbody></table></div>
      <details style="padding:10px 14px"><summary class="text-sm" style="cursor:pointer">${esc(rest.length)} other rule${rest.length === 1 ? '' : 's'} this device fails</summary>
        <ul class="text-sm text-muted" style="margin:8px 0 0;padding-left:18px;columns:2;column-gap:28px">${rest.map(s => `<li>${esc(s.title)}</li>`).join('')}</ul></details>`;
    if (window.PostureExcept) PostureExcept.wire(panel, d, id, async () => { const n = await load(id); if (n && n.available) draw(panel, n, id); });
  }

  async function load(id) {
    try {
      const r = await fetch(`/api/v1/devices/${encodeURIComponent(id)}/hardening`, { headers: { Accept: 'application/json' } });
      return r.ok ? await r.json() : null;
    } catch (err) { return null; }
  }

  async function mount(id) {
    const d = await load(id);
    if (!d || !d.available || !window.AssetEdr) return;
    const panel = AssetEdr.addTab('hardening', 'Hardening');
    if (!panel) return;
    draw(panel, d, id);
    if (location.hash === '#hardening' && window.AssetSoftware) AssetSoftware.show('hardening');
  }
  return { mount };
})();
