// Hunt > Watch: Investigate in Splunk and Close on each finding, for cyber and admin (api/routes/hunt_watch.py). The
// investigation is the alert one (threat_alert_investigate.js) around the finding's first host, user and time.
// Uses API, api(), esc() and showWatch() from hunt.js. Everything shown goes through esc().
window.WatchActions = (() => {
  const CLASSES = [['', 'No classification'], ['false_positive', 'False positive'], ['benign', 'Benign / expected'], ['true_positive', 'True positive']];
  const label = c => (CLASSES.find(([v]) => v === c) || [, ''])[1];
  const self = { canClose: false, showClosed: false };
  const KEY = /^[0-9a-f]{16}$/;

  const closedLine = (c, back) => `<p class="text-sm" style="margin:8px 0 0"><span class="chip ${back ? 'chip--medium' : 'chip--low'}">${back ? 'Came back' : 'Closed'}</span>
    ${back ? 'Closed before' : ''} by ${esc(c.by)} ${esc(String(c.at || '').slice(0, 10))}${c.classification ? ` as ${esc(label(c.classification))}` : ''}${c.reason ? `: ${esc(c.reason)}` : ''}${back ? '; it dropped off the Watch and showed up again.' : ''}</p>`;

  self.html = issue => {
    if (!self.canClose || !issue || !KEY.test(issue.key || '')) return '';
    const k = issue.key;
    if (issue.closed) return `<div class="issue-actions" data-watch="${k}">${closedLine(issue.closed, false)}
      <button type="button" class="btn btn--ghost btn--sm" data-watch-reopen="${k}">Reopen</button> <span class="text-sm" data-watch-msg></span></div>`;
    return `<div data-watch="${k}">${issue.closed_before ? closedLine(issue.closed_before, true) : ''}
      <div class="issue-actions"><button type="button" class="btn btn--ghost btn--sm" data-watch-inv="${k}">Investigate in Splunk</button>
        <button type="button" class="btn btn--ghost btn--sm" data-watch-close="${k}">Close&hellip;</button></div>
      <div data-watch-inv-box hidden style="margin-top:10px"></div><div data-watch-form hidden style="margin-top:10px"></div></div>`;
  };

  self.after = closedCount => {
    if (!self.canClose || !closedCount) return;
    const p = document.createElement('p');
    p.className = 'text-sm';
    p.innerHTML = `<button type="button" class="btn btn--ghost btn--sm" data-watch-toggle>${self.showClosed ? 'Hide' : 'Show'} closed findings (${esc(closedCount)})</button>`;
    document.getElementById('hunt-answer').prepend(p);
  };

  async function post(body, msg) {
    try {
      await api(`${API}/hunt/watch/close`, { method: 'POST', body: JSON.stringify(body) });
      showWatch();
    } catch (e) { if (msg) { msg.textContent = e.message; msg.style.color = 'var(--severity-critical)'; } }
  }

  document.addEventListener('click', e => {
    const b = e.target.closest('button');
    if (!b) return;
    const box = b.closest('[data-watch]');
    if (b.dataset.watchToggle !== undefined) { self.showClosed = !self.showClosed; showWatch(); return; }
    if (!box) return;
    const k = box.dataset.watch;
    if (!KEY.test(k)) return;
    if (b.dataset.watchInv) {
      const inv = box.querySelector('[data-watch-inv-box]');
      inv.hidden = false;
      if (!inv.dataset.on) { inv.dataset.on = '1'; AlertInvestigate.mount(inv, `hunt_watch:${k}`, 'this finding'); }
    } else if (b.dataset.watchClose) {
      const f = box.querySelector('[data-watch-form]');
      f.hidden = false;
      f.innerHTML = `<p class="text-sm text-muted" style="margin:0 0 8px">Closes this finding for the whole team. It stays closed while the Watch keeps
          seeing it; if it drops off and comes back, it shows again.</p>
        <div style="display:flex;gap:10px;align-items:end;flex-wrap:wrap">
          <label class="text-sm">Classification<select class="form-input" data-watch-class style="margin-top:4px">
            ${CLASSES.map(([v, l]) => `<option value="${esc(v)}">${esc(l)}</option>`).join('')}</select></label>
          <label class="text-sm" style="flex:1;min-width:220px">Note (optional)<input class="form-input" data-watch-note maxlength="300" style="margin-top:4px"></label>
          <button type="button" class="btn btn--primary btn--sm" data-watch-go>Close finding</button></div>
        <p class="text-sm" data-watch-msg role="status"></p>`;
    } else if (b.dataset.watchGo !== undefined) {
      const f = box.querySelector('[data-watch-form]');
      const note = f.querySelector('[data-watch-note]').value.trim().replace(/[<>]/g, '') || null;
      post({ key: k, closed: true, classification: f.querySelector('[data-watch-class]').value || null, reason: note }, f.querySelector('[data-watch-msg]'));
    } else if (b.dataset.watchReopen) {
      post({ key: k, closed: false }, box.querySelector('[data-watch-msg]'));
    }
  });
  return self;
})();
