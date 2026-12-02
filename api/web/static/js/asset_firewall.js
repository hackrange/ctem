// The asset page's Firewall tab (admins and cyber): every firewall layer on this host in one list, the host
// firewall (CS for CrowdStrike), the cloud firewall (Cloud) and segmentation (GC for Guardicore). A rule two layers
// share is one row carrying both tags. Everything shown goes through esc().
window.AssetFirewall = (() => {
  const $ = id => document.getElementById(id);
  const CHIP = { Allow: 'chip--low', Block: 'chip--critical', Alert: 'chip--medium', Watch: 'chip--medium' };
  let shown = false;

  // The Cloud Firewall tab lists only the cloud layer; once this one shows every layer it goes
  function dropCloudTab() {
    const tab = $('tab-cloud'), panel = $('dev-cloud-panel');
    if (tab) tab.remove();
    if (panel) panel.hidden = true;
  }

  function draw(panel, d) {
    shown = true;
    dropCloudTab();
    const off = new Set();
    let disabled = false, dir = '';
    const tags = d.layers.map(l => l.tag);
    const render = () => {
      const rules = d.rules.filter(r => (disabled || r.enabled) && (!dir || r.direction === dir || r.direction === 'Both')
        && r.tags.some(t => !off.has(t)));
      const hidden = d.rules.filter(r => !r.enabled).length;
      panel.innerHTML = `<div class="panel__header" style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap">
          <span class="panel__title">Firewall rules, every layer</span>
          <span style="display:flex;gap:12px;align-items:center;flex-wrap:wrap">
            ${tags.map(t => `<label class="tk-radio text-sm"><input type="checkbox" data-tag="${esc(t)}"${off.has(t) ? '' : ' checked'}> ${esc(t)}</label>`).join('')}
            <select id="fwx-dir" class="filter-select" aria-label="Direction"><option value="">Both directions</option>
              <option value="Inbound"${dir === 'Inbound' ? ' selected' : ''}>Inbound</option><option value="Outbound"${dir === 'Outbound' ? ' selected' : ''}>Outbound</option></select>
            ${hidden ? `<label class="tk-radio text-sm"><input type="checkbox" id="fwx-off"${disabled ? ' checked' : ''}> Disabled rules (${hidden})</label>` : ''}</span></div>
        <div style="margin:8px 14px">${d.layers.map(l => `<div class="text-sm" style="margin:2px 0"><span class="chip chip--info">${esc(l.tag)}</span>
            <b>${esc(l.label)}</b> <span class="chip ${l.enforced ? 'chip--low' : 'chip--medium'}" style="font-size:.7rem">${esc(l.state)}</span>
            <span class="text-muted">${esc(l.rules)} rule${l.rules === 1 ? '' : 's'}${l.more ? ` (${esc(l.more)} more not listed)` : ''}${l.reported_at ? ` · reported ${esc(new Date(l.reported_at).toLocaleString())}` : ''}</span></div>`).join('')}
          <p class="text-sm text-muted" style="margin:6px 0 0">Traffic gets through only if every layer lets it. A cloud firewall allows only what a rule names; a host firewall takes the first rule that matches (CS numbers show its order); a segmentation tool's override section beats its blocks, which beat its allows. A rule two layers share appears once, with both tags.</p></div>
        <div style="overflow:auto"><table class="data-table"><thead><tr><th>Layers</th><th>Action</th><th>Direction</th><th>Protocol</th>
          <th>Port</th><th>Remote</th><th>On this host</th><th>Rule</th></tr></thead><tbody>
        ${rules.map(r => `<tr${r.enabled ? '' : ' style="opacity:.55"'}>
            <td class="nowrap">${r.tags.map(t => `<span class="chip chip--info" style="font-size:.7rem">${esc(t)}</span>`).join(' ')}</td>
            <td><span class="chip ${CHIP[r.action] || 'chip--info'}">${esc(r.action)}</span></td>
            <td class="text-sm">${esc(r.direction)}</td><td class="text-sm">${esc(r.protocol)}</td>
            <td class="text-sm text-mono">${esc(r.ports)}</td><td class="text-sm text-mono" style="max-width:260px">${esc(r.remote)}${r.rport && r.rport !== 'Any' ? `<div class="text-muted">port ${esc(r.rport)}</div>` : ''}</td>
            <td class="text-sm">${[r.program ? `Program ${esc(r.program)}` : '', r.local ? `Address ${esc(r.local)}` : ''].filter(Boolean).join('<br>') || '<span class="text-muted">Any</span>'}</td>
            <td class="text-sm">${r.names.map(n => `<div><b>${esc(n.tag)}</b>${n.n == null ? '' : ` #${esc(n.n)}`} ${r.default ? `<i>${esc(n.name)}</i>` : esc(n.name)}${
              n.note ? ` <span class="text-muted">(${esc(n.note)})</span>` : ''}</div>`).join('')}${r.enabled ? '' : '<span class="text-muted">(disabled)</span>'}</td></tr>`).join('')
          || '<tr><td colspan="8" class="text-muted text-sm" style="text-align:center;padding:14px">No rules match these filters.</td></tr>'}
        </tbody></table></div>`;
      panel.querySelectorAll('[data-tag]').forEach(b => { b.onchange = () => { b.checked ? off.delete(b.dataset.tag) : off.add(b.dataset.tag); render(); }; });
      $('fwx-dir').onchange = e => { dir = e.target.value; render(); };
      if ($('fwx-off')) $('fwx-off').onchange = e => { disabled = e.target.checked; render(); };
    };
    render();
  }
  return { draw, shown: () => shown };
})();
