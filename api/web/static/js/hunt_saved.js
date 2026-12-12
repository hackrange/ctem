// Saved hunts on the Threat Hunt page (api/hunt/saved.py): a finished hunt's link (/hunt?h=<id>) opens it again
// later with everything it found, your recent hunts are listed, and a hunt or one of its findings becomes a Cyber
// Incident (/threat/incidents). Loaded after hunt.js and uses its api(), render(), status(), $, API and currentSource.
// Everything shown goes through esc().
(() => {
  let savedId = null;
  const ID = /^[0-9a-f-]{36}$/;
  const canIncident = () => !!(huntStatus && huntStatus.incidents);

  function incidentLink(params) {
    return `/threat/incidents?${new URLSearchParams(params).toString()}`;
  }

  // The hunt finished: remember its saved id and put it in the address bar, so the link can be shared with yourself
  // or bookmarked (only you can open it)
  function done(id) {
    savedId = id && ID.test(id) ? id : null;
    if (savedId) history.replaceState(null, '', `/hunt?h=${encodeURIComponent(savedId)}`);
    recent();
  }

  function issueButton(idx, issue) {
    if (!canIncident() || !savedId || currentSource === 'watch') return '';
    const href = incidentLink({ hunt: savedId, issue: String(idx), title: String(issue.title || '').slice(0, 200),
      severity: ['critical', 'high', 'medium', 'low'].includes(issue.severity) ? issue.severity : 'medium' });
    return `<a class="btn btn--ghost btn--sm" href="${esc(href)}">Make a Cyber Incident</a>`;
  }

  // Above the answer: the whole hunt as a Cyber Incident
  function decorate(r) {
    if (!canIncident() || !savedId || currentSource === 'watch' || r.mode === 'search') return;
    const inv = r.investigation || {};
    const sev = { critical: 'critical', high: 'high', medium: 'medium', low: 'low' }[(inv.impact || {}).severity] || 'medium';
    const bar = document.createElement('div');
    bar.className = 'panel';
    bar.style.cssText = 'display:flex;gap:10px;align-items:center;flex-wrap:wrap';
    bar.innerHTML = `<span class="text-sm" style="flex:1">Needs a response? Open a Cyber Incident with what this hunt found${r.advanced ? ' and its suggested actions as tasks, filed by PICERL phase' : ''}.</span>
      <a class="btn btn--primary btn--sm" href="${esc(incidentLink({ hunt: savedId, title: String(r.question || '').slice(0, 200), severity: sev }))}">Make a Cyber Incident</a>`;
    $('hunt-answer').prepend(bar);
  }

  async function recent() {
    const box = $('hunt-recent');
    if (!box) return;
    try {
      const d = await api(`${API}/hunt/saved`);
      const rows = d.hunts || [];
      box.hidden = !rows.length;
      box.querySelector('ul').innerHTML = rows.map(h => `<li><a class="dt-link" href="/hunt?h=${encodeURIComponent(h.id)}">${esc(h.question || '(no question)')}</a>
        <span class="text-sm text-muted">${h.advanced ? 'HuntStack &middot; ' : ''}${esc(new Date(h.created_at).toLocaleString())}</span></li>`).join('');
    } catch { box.hidden = true; }
  }

  async function open(id) {
    status('Opening the saved hunt...');
    try {
      const d = await api(`${API}/hunt/saved/${encodeURIComponent(id)}`);
      currentSource = d.task_id;
      savedId = id;
      $('hunt-query').value = d.question || '';
      status('');
      render(d.result || {});
    } catch (e) { status(e.message === 'Not Found' ? 'That hunt is gone, or it is not yours to open.' : e.message, true); }
  }

  document.addEventListener('DOMContentLoaded', async () => {
    const h = new URLSearchParams(location.search).get('h');
    recent();
    if (h && ID.test(h)) {
      for (let i = 0; i < 20 && !huntStatus.ai && huntStatus.ai !== false; i++) await new Promise(r => setTimeout(r, 100));   // the header first
      open(h);
    }
  });

  window.HuntSaved = { done, issueButton, decorate, get id() { return savedId; } };
})();
