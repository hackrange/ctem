// The globe on a device's page: a map drawn here from bundled outlines, so no map service learns where it is
window.AssetLocation = (() => {
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const GLOBE = '<svg viewBox="0 0 24 24" width="16" height="16" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 3.8 5.6 3.8 9s-1.3 6.4-3.8 9c-2.5-2.6-3.8-5.6-3.8-9S9.5 5.6 12 3z"/></svg>';
  let shapes = null;

  function button() {
    return `<button type="button" class="btn btn--ghost btn--sm" data-loc-globe title="Show where this device was last reported" aria-label="Show location" style="padding:2px 6px;vertical-align:middle">${GLOBE}</button>`;
  }

  function ago(h) {
    if (h == null) return 'time unknown';
    if (h < 1) return 'within the hour';
    if (h < 48) return `${Math.round(h)} hour${Math.round(h) === 1 ? '' : 's'} ago`;
    return `${Math.round(h / 24)} days ago`;
  }

  // Equirectangular around the point, squeezed by latitude so shapes look right at city scale
  function svg(lat, lon, office) {
    const W = 560, H = 340, s = H / 7, k = Math.cos(lat * Math.PI / 180);   // about 3.5 degrees of latitude each way
    const px = lo => W / 2 + (lo - lon) * s * k, py = la => H / 2 - (la - lat) * s;
    const paths = (shapes || []).map(sh => sh.r.map(r => 'M' + r.map(p => `${px(p[0]).toFixed(1)},${py(p[1]).toFixed(1)}`).join('L') + 'Z').join(''))
      .map(d => `<path d="${d}" fill="var(--surface-2, #eef1f5)" stroke="var(--border, #9aa5b1)" stroke-width=".8"/>`).join('');
    const pin = `<g transform="translate(${W / 2},${H / 2})"><circle r="11" fill="#d93025" opacity=".18"/><circle r="5" fill="#d93025" stroke="#fff" stroke-width="1.5"/></g>`;
    const off = office && !office.at_office ? `<g transform="translate(${px(office.lon).toFixed(1)},${py(office.lat).toFixed(1)})"><rect x="-4" y="-4" width="8" height="8" fill="#1a73e8" stroke="#fff" stroke-width="1.2"/></g>` : '';
    return `<svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="Map" style="background:var(--surface, #f8fafc);border:1px solid var(--border, #d0d7de);border-radius:6px;display:block">${paths}${off}${pin}</svg>`;
  }

  function where(r) {
    const t = r.town, o = r.nearest_office;
    const lines = [];
    lines.push(t ? `<div style="font-size:16px;font-weight:600">Near ${esc(t.city)}, ${esc(t.state)}</div>`
      : '<div style="font-size:16px;font-weight:600">Outside the US and Canada towns open-ctem knows</div>');
    if (o) lines.push(`<div>${o.at_office ? `At the ${esc(o.city)}${o.state ? ', ' + esc(o.state) : ''} office`
      : `About ${Math.round(o.km).toLocaleString()} km from the nearest office (${esc(o.city)}${o.state ? ', ' + esc(o.state) : ''})`}</div>`);
    lines.push(`<div class="text-sm text-muted">${esc(r.position.source)}, read ${esc(ago(r.position.age_hours))}; shown to about 100 m. `
      + 'Map outlines: Natural Earth. Towns: GeoNames (CC BY 4.0).</div>');
    return lines.join('');
  }

  async function open(deviceId) {
    const dlg = document.createElement('dialog');
    dlg.className = 'modal';
    dlg.style.maxWidth = '620px';
    dlg.innerHTML = '<div style="padding:16px"><h3 style="margin:0 0 10px">Device location</h3><div data-loc-body class="text-muted">Loading…</div>'
      + '<div style="text-align:right;margin-top:12px"><button type="button" class="btn" data-loc-close>Close</button></div></div>';
    document.body.appendChild(dlg);
    dlg.querySelector('[data-loc-close]').onclick = () => dlg.close();
    dlg.addEventListener('close', () => dlg.remove());
    dlg.showModal();
    const body = dlg.querySelector('[data-loc-body]');
    try {
      const [res] = await Promise.all([fetch(`/api/v1/devices/${encodeURIComponent(deviceId)}/location`, { credentials: 'same-origin' }),
        shapes ? null : fetch('/static/geo/us_ca_states.json').then(x => x.json()).then(j => { shapes = j.shapes; })]);
      if (!res.ok) throw new Error(String(res.status));
      const r = await res.json();
      body.classList.remove('text-muted');
      if (r.position) body.innerHTML = svg(r.position.lat, r.position.lon, r.nearest_office) + `<div style="margin-top:10px">${where(r)}</div>`;
      else body.innerHTML = '<div>No position reported for this device (the location service is off, denied or not ready, or it is a virtual machine).</div>'
        + (r.fallback ? `<div style="margin-top:8px">Last public address: <span class="text-mono">${esc(r.fallback.public_ip)}</span> <span class="chip chip--medium">Low confidence</span><div class="text-sm text-muted">An internet provider's address: it shows the provider, not where the device is.</div></div>` : '')
        + (r.office ? `<div style="margin-top:8px">Assigned office: ${esc(r.office.city)}${r.office.state ? ', ' + esc(r.office.state) : ''}</div>` : '');
    } catch (e) {
      body.textContent = 'Could not load the location.';
    }
  }

  function wire(root, deviceId) {
    (root || document).querySelectorAll('[data-loc-globe]').forEach(b => { b.onclick = () => open(deviceId); });
  }

  return { button, wire };
})();
