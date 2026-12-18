// Hardening page: the benchmark's rules with how many devices fail each (GET /api/v1/hardening), the devices behind
// one rule, and, for people who may accept posture checks, which rules count as critical. Everything goes through esc().
(() => {
  const API = '/api/v1/hardening';
  const $ = id => document.getElementById(id);
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  let data = null;

  async function call(url, opts) {
    const r = await fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json', 'Content-Type': 'application/json' }, ...opts });
    if (r.status === 401) { location.href = `/login?next=${encodeURIComponent(location.pathname + location.search)}`; return null; }
    const b = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(typeof b.detail === 'string' ? b.detail : 'The server refused that.');
    return b;
  }

  function stats() {
    const crit = data.rules.filter(r => r.critical);
    const cell = (n, label) => `<div class="hd-stat"><b>${esc(n)}</b><span class="text-sm text-muted">${esc(label)}</span></div>`;
    $('hd-stats').innerHTML = cell(data.devices.toLocaleString(), 'devices assessed')
      + cell(data.with_critical.toLocaleString(), 'fail a critical rule')
      + cell(data.median_pct == null ? '--' : data.median_pct + '%', 'of rules pass on the median device')
      + cell(`${crit.filter(r => r.failing).length} of ${crit.length}`, 'critical rules failing somewhere');
    if (data.at) $('hd-sub').textContent = `Configuration benchmark (CIS) results as of ${new Date(data.at).toLocaleString()}.`;
  }

  function rows() {
    const show = $('hd-show').value, q = $('hd-q').value.trim().toLowerCase();
    const list = data.rules.filter(r => (show === 'all' || (show === 'critical' ? r.critical : r.failing > 0))
      && (!q || r.title.toLowerCase().includes(q) || (r.group || '').toLowerCase().includes(q)));
    $('hd-rows').innerHTML = list.slice(0, 1500).map(r => `<tr>
        <td class="text-sm"><button type="button" class="hd-link" data-rule="${esc(r.key)}">${esc(r.title)}</button>
          ${r.why ? `<div class="text-muted" style="font-size:.78rem">${esc(r.why)}</div>` : ''}</td>
        <td class="text-sm text-muted">${esc(r.group || '')}</td>
        <td class="text-sm">${esc(r.failing.toLocaleString())} <span class="text-muted">of ${esc(r.assessed.toLocaleString())}</span></td>
        <td class="text-sm">${esc(r.pct)}%</td>
        <td>${r.critical ? '<span class="chip chip--critical" style="font-size:.65rem">Critical</span>' : ''}
          ${data.can_edit ? `<button type="button" class="btn btn--ghost btn--sm" data-crit="${esc(r.key)}" data-to="${r.critical ? '0' : '1'}">${r.critical ? 'Unmark' : 'Mark critical'}</button>` : ''}</td>
      </tr>`).join('')
      || `<tr><td colspan="5" class="text-muted text-sm" style="text-align:center;padding:18px">${data.rules.length
        ? 'No rule matches.' : 'No benchmark results yet. Turn on Pull configuration benchmarks on a benchmark tool\'s integration.'}</td></tr>`;
  }

  async function detail(key) {
    const box = $('hd-detail');
    box.hidden = false;
    box.textContent = 'Loading...';
    let d;
    try { d = await call(`${API}/rules/${encodeURIComponent(key)}/devices`); } catch (err) { box.textContent = err.message; return; }
    if (!d) return;
    box.innerHTML = `<div style="display:flex;justify-content:space-between;gap:10px;align-items:flex-start">
        <div><h2>${esc(d.rule.title)}</h2><div class="text-sm text-muted">${esc(d.rule.why || '')}</div></div>
        <button type="button" class="btn btn--ghost btn--sm" id="hd-close">Close</button></div>
      <div class="text-sm" style="margin:10px 0 6px">${esc(d.devices.length.toLocaleString())}${d.more ? '+' : ''} device${d.devices.length === 1 ? '' : 's'} fail this rule</div>
      <div style="max-height:320px;overflow:auto"><table class="data-table"><thead><tr><th>Device</th><th>Type</th><th>OS</th><th>Benchmark passed</th><th></th></tr></thead><tbody>
      ${d.devices.map(x => `<tr><td class="text-sm"><a href="/devices/${encodeURIComponent(x.id)}#hardening">${esc(x.hostname)}</a></td>
        <td class="text-sm text-muted">${esc((x.device_type || '').replace(/_/g, ' '))}</td><td class="text-sm text-muted">${esc(x.os || '')}</td>
        <td class="text-sm">${esc(x.pct)}%</td><td>${x.excepted ? '<span class="chip chip--info" style="font-size:.65rem">Excepted</span>' : ''}</td></tr>`).join('')}
      </tbody></table></div>`;
    $('hd-close').onclick = () => { box.hidden = true; };
    box.scrollIntoView({ block: 'nearest' });
  }

  async function load() {
    try { data = await call(API); } catch (err) {
      $('hd-rows').innerHTML = `<tr><td colspan="5" class="text-sm" style="text-align:center;padding:18px">${esc(err.message)}</td></tr>`;
      return;
    }
    if (!data) return;
    stats();
    rows();
  }

  $('hd-show').onchange = rows;
  $('hd-q').oninput = rows;
  $('hd-rows').addEventListener('click', async e => {
    const open = e.target.closest('[data-rule]'), crit = e.target.closest('[data-crit]');
    if (open) { detail(open.dataset.rule); return; }
    if (!crit) return;
    crit.disabled = true;
    try {
      await call(`${API}/rules/${encodeURIComponent(crit.dataset.crit)}/critical`, { method: 'PUT', body: JSON.stringify({ critical: crit.dataset.to === '1' }) });
      await load();
    } catch (err) { alert(err.message); crit.disabled = false; }
  });
  load();
})();
