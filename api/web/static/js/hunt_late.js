// HuntStack searches still running in Splunk when the answer was written (api/hunt/late_jobs.py): each says so under
// its title, the page looks again every 30 seconds until they finish, and once their full rows are in, the hunt's owner
// can have the answer re-assessed from all of them (api/hunt/reassess.py), with the earlier answer kept beside it.
// Loaded after hunt.js and hunt_saved.js and uses their api(), render(), status(), $, API and HuntSaved.
// Everything shown goes through esc().
(() => {
  let timer = null;
  const LOOK_EVERY = 30000, REASSESS_WAIT = 240000;
  const mins = s => { s = Math.max(0, Math.round(Number(s) || 0)); return s >= 60 ? `${Math.floor(s / 60)} min ${s % 60}s` : `${s}s`; };
  const stale = lk => lk.running && lk.running.until && Date.now() / 1000 > Number(lk.running.until) + 120;
  const live = r => (r.lookups || []).filter(lk => lk.running && !stale(lk));

  // Under a result's title
  function note(lk) {
    if (stale(lk)) return '<p class="text-sm text-muted">Splunk was still running this search when open-ctem stopped watching it, so these are only its rows so far.</p>';
    if (lk.running) return `<p class="text-sm"><strong>Still running in Splunk</strong> (${esc(Math.round(100 * (Number(lk.running.progress) || 0)))}% scanned when last checked). These are its rows so far; the full rows replace them when it finishes.</p>`;
    if (lk.late) return `<p class="text-sm">Finished in Splunk ${esc(mins(lk.late.secs))} after it started${lk.late.after_answer ? ', after the answer was written' : ''}.${lk.partial ? ' Splunk stopped it at its limit, so its rows may still be incomplete.' : ''}</p>`;
    return '';
  }

  function banner(r) {
    const running = live(r), late = r.late || {}, again = r.reassessed || {};
    const due = late.count && (!again.at || again.at < late.at);
    let html = '';
    if (running.length) html += `<p class="text-sm"><strong>${esc(running.length)} search${running.length === 1 ? ' is' : 'es are'} still running in Splunk.</strong> This answer used their rows so far; this page updates when they finish.</p>`;
    if (due) html += `<p class="text-sm"><strong>${esc(late.count)} search${late.count === 1 ? '' : 'es'} finished after this answer was written.</strong> Their full rows are below, and the answer may change with them.</p>
      <button type="button" class="btn btn--primary btn--sm" data-reassess>Re-assess the answer with all rows</button>`;
    if (again.error) html += `<p class="text-sm text-muted">${esc(again.error)}</p>`;
    if (again.before) html += `<details class="hunt-details"><summary>Re-assessed with all rows on ${esc(new Date(again.at).toLocaleString())}. Earlier answer: ${esc(again.before.verdict || 'no verdict')}${again.before.severity && again.before.severity !== 'none' ? `, severity ${esc(again.before.severity)}` : ''}</summary>
      <p class="text-sm">${esc(again.before.summary || '')}</p></details>`;
    return html;
  }

  function decorate(r) {
    clearTimeout(timer);
    const html = banner(r);
    if (html) {
      const box = document.createElement('div');
      box.className = 'panel';
      box.innerHTML = html;
      $('hunt-answer').prepend(box);
    }
    const id = window.HuntSaved && HuntSaved.id;
    if (id && live(r).length) timer = setTimeout(() => look(id), LOOK_EVERY);
  }

  async function look(id, until = null) {
    if (!window.HuntSaved || HuntSaved.id !== id) return;   // another hunt is on the page now
    try {
      const d = await api(`${API}/hunt/saved/${encodeURIComponent(id)}`);
      if (HuntSaved.id !== id) return;
      const r = d.result || {};
      if (until && !(r.reassessed && r.reassessed.at !== until.was) && Date.now() < until.by) {
        timer = setTimeout(() => look(id, until), 5000);
        return;
      }
      if (until) status('');
      render(r);
    } catch (e) { if (until) status(e.message, true); }
  }

  document.addEventListener('click', async e => {
    const b = e.target.closest('#hunt-answer [data-reassess]');
    const id = window.HuntSaved && HuntSaved.id;
    if (!b || !id) return;
    b.disabled = true;
    try {
      const was = await api(`${API}/hunt/saved/${encodeURIComponent(id)}`);
      await api(`${API}/hunt/saved/${encodeURIComponent(id)}/reassess`, { method: 'POST' });
      status('Re-assessing the answer with all rows...');
      clearTimeout(timer);
      timer = setTimeout(() => look(id, { was: ((was.result || {}).reassessed || {}).at, by: Date.now() + REASSESS_WAIT }), 5000);
    } catch (err) { status(err.message, true); b.disabled = false; }
  });

  window.HuntLate = { note, decorate };
})();
