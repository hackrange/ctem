// SLA Report > PowerPoint: a deck from a report template for the page's current selection (window.slaParams, the
// same filters the page shows). Built in the background; this shows its progress and downloads it when it's ready.
// Admins and cyber only (the server checks; the button only appears for them). Labels go through esc().
window.SlaPpt = (() => {
  const $ = id => document.getElementById(id);
  let can = {}, overlay = null, polling = null;
  const KEY = 'ctem.pptTemplate';

  function allow(c) {
    can = c || {};
    if ($('sr-ppt')) $('sr-ppt').hidden = !can.ppt;
    if ($('sr-templates')) $('sr-templates').hidden = !can.templates;
  }

  const KINDS = { infra: 'Infrastructure', code: 'Code', web: 'Web apps', cloud: 'Cloud', all: 'All' };

  function describe(t) {
    const p = window.slaParams ? window.slaParams() : new URLSearchParams();
    const tab = p.get('kind') || 'infra';
    const fixed = t && t.kind && t.kind !== 'report';
    const parts = [`${p.get('from')} to ${p.get('to')}`,
      fixed ? `Vulnerabilities: ${KINDS[t.kind]} (set by the template${t.kind !== tab ? `; the report shows ${KINDS[tab] || tab}` : ''})`
        : `Vulnerabilities: ${KINDS[tab] || tab} (the report's tab)`];
    const names = { source: 'Sources', device_type: 'Device types', exec_owner: 'Executive owners', tech_owner: 'Technical owners' };
    Object.entries(names).forEach(([k, label]) => { const v = p.getAll(k); if (v.length) parts.push(`${label}: ${v.join(', ').replace(/_/g, ' ')}`); });
    return parts;
  }

  function close() {
    if (polling) { clearTimeout(polling); polling = null; }
    if (overlay) { overlay.remove(); overlay = null; }
    $('sr-ppt')?.focus();
  }

  async function open() {
    close();
    overlay = document.createElement('div');
    overlay.className = 'modal-overlay';
    overlay.innerHTML = `<div class="modal-box" role="dialog" aria-modal="true" aria-labelledby="ppt-title" style="max-width:560px">
      <div class="modal-header"><h2 class="modal-title" id="ppt-title">Create a PowerPoint deck</h2>
        <button type="button" class="modal-close" aria-label="Close" data-close>&times;</button></div>
      <div class="modal-body" id="ppt-body"><span class="vd-spin" style="display:inline-block"></span> Loading templates...</div>
      <div class="modal-footer"><button type="button" class="btn btn--ghost btn--sm" data-close>Close</button>
        <button type="button" class="btn btn--primary btn--sm" id="ppt-go" disabled>Create deck</button></div></div>`;
    document.body.appendChild(overlay);
    overlay.addEventListener('click', e => { if (e.target === overlay || e.target.closest('[data-close]')) close(); });
    overlay.addEventListener('keydown', e => { if (e.key === 'Escape') close(); });
    let list = [];
    try {
      const res = await fetch('/api/v1/report-templates', { headers: { Accept: 'application/json' } });
      if (!res.ok) throw new Error();
      list = (await res.json()).templates || [];
    } catch (e) {
      $('ppt-body').innerHTML = '<p class="sr-err">The templates could not load. Try again.</p>';
      return;
    }
    if (!list.length) {
      $('ppt-body').innerHTML = `<p>There are no report templates yet.</p>${can.templates
        ? '<p><a class="btn btn--primary btn--sm" href="/vulns/sla/templates">Design a template</a></p>'
        : '<p class="text-muted">Ask an admin to design one (SLA Report &gt; PowerPoint templates).</p>'}`;
      return;
    }
    let last = '';
    try { last = localStorage.getItem(KEY) || ''; } catch (e) { /* private mode */ }
    const pickId = list.some(t => t.id === last) ? last : list[0].id;
    $('ppt-body').innerHTML = `<label class="form-label" for="ppt-tpl">Template</label>
      <select id="ppt-tpl" class="filter-select" style="width:100%">${list.map(t => `<option value="${esc(t.id)}"${t.id === pickId ? ' selected' : ''}>${esc(t.name)} (${esc(String(t.slides))} slides)</option>`).join('')}</select>
      <p class="text-muted text-sm" id="ppt-desc" style="margin:6px 0 12px"></p>
      <div class="text-sm"><b>For this selection</b><ul style="margin:4px 0 0 18px" id="ppt-sel"></ul></div>
      <p class="text-muted text-sm" style="margin-top:10px">Charts and numbers are worked out from live data for the dates above, limited to what you may see.
        ${can.templates ? '<a href="/vulns/sla/templates">Edit templates</a>' : ''}</p>
      <div id="ppt-state" role="status" aria-live="polite" style="margin-top:10px"></div>`;
    const desc = () => {
      const t = list.find(x => x.id === $('ppt-tpl').value);
      $('ppt-desc').textContent = (t && t.description) || '';
      $('ppt-sel').innerHTML = describe(t).map(x => `<li>${esc(x)}</li>`).join('');
    };
    $('ppt-tpl').addEventListener('change', desc);
    desc();
    $('ppt-go').disabled = false;
    $('ppt-go').onclick = () => start($('ppt-tpl').value);
    $('ppt-tpl').focus();
  }

  function state(html) { if ($('ppt-state')) $('ppt-state').innerHTML = html; }

  async function start(tid) {
    try { localStorage.setItem(KEY, tid); } catch (e) { /* private mode */ }
    $('ppt-go').disabled = true;
    state('<span class="vd-spin" style="display:inline-block;vertical-align:middle"></span> Starting...');
    const p = window.slaParams();
    p.set('template', tid);
    try {
      const res = await fetch(`/api/v1/sla-report/ppt?${p}`, { method: 'POST', headers: { Accept: 'application/json' } });
      const d = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(typeof d.detail === 'string' ? d.detail : 'The deck could not be started.');
      poll(d.job, d.name);
    } catch (e) {
      state(`<p class="sr-err">${esc(e.message)}</p>`);
      $('ppt-go').disabled = false;
    }
  }

  async function poll(job, name) {
    if (!overlay) return;
    try {
      const res = await fetch(`/api/v1/sla-report/ppt/${encodeURIComponent(job)}`, { headers: { Accept: 'application/json' } });
      if (!res.ok) throw new Error('The deck went missing; start it again.');
      const d = await res.json();
      if (d.state === 'error') throw new Error(d.error || 'The deck could not be built.');
      if (d.state === 'done') {
        const href = `/api/v1/sla-report/ppt/${encodeURIComponent(job)}/file`;
        state(`<p>Your deck is ready: <b>${esc(name)}</b></p>
          <a class="btn btn--primary btn--sm" href="${esc(href)}" download id="ppt-dl">Download again</a>`);
        $('ppt-dl').click();
        $('ppt-go').disabled = false;
        return;
      }
      const pct = d.total ? Math.round(100 * d.done / d.total) : 0;
      state(`<div class="text-sm" style="margin-bottom:6px">${d.total ? esc(`Building slide ${d.done + (d.done < d.total ? 1 : 0)} of ${d.total}...`) : 'Working out the numbers...'}</div>
        <div style="height:8px;border-radius:4px;background:var(--border);overflow:hidden"><div style="height:100%;width:${pct}%;background:var(--accent);transition:width .3s"></div></div>`);
      polling = setTimeout(() => poll(job, name), 1200);
    } catch (e) {
      state(`<p class="sr-err">${esc(e.message)}</p>`);
      $('ppt-go').disabled = false;
    }
  }

  document.addEventListener('DOMContentLoaded', () => $('sr-ppt')?.addEventListener('click', open));
  if (document.readyState !== 'loading') $('sr-ppt')?.addEventListener('click', open);
  return { allow, open };
})();
