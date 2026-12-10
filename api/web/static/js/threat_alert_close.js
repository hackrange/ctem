// Cyber Threats > alert: close it (CrowdStrike alerts close in CrowdStrike; other tools' alerts close in CTEM, which only
// reads from them) or reopen it. One alert only: unlike accepting, it never hides future alerts. Everything goes through esc().
(function () {
  const $ = id => document.getElementById(id);
  const CLASSES = [['', 'No classification'], ['false_positive', 'False positive'], ['benign', 'Benign / expected'], ['true_positive', 'True positive (handled)']];

  async function post(url, body) {
    const r = await fetch(url, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
                                 body: JSON.stringify(body) }).catch(() => null);
    const d = r ? await r.json().catch(() => ({})) : {};
    if (!r || !r.ok) throw new Error(typeof d.detail === 'string' ? d.detail : 'The server refused that.');
    return d;
  }

  function render(a) {
    const cs = a.source === 'crowdstrike', panel = $('al-close-panel'), body = $('al-close');
    panel.style.display = '';
    const c = a.closed;
    if (c || a.status === 'closed') {
      body.innerHTML = `<p class="text-sm" style="margin:0 0 8px"><span class="chip chip--low">Closed</span>
        ${c ? `by ${esc(c.by)} ${esc(String(c.at || '').slice(0, 10))}${c.classification ? ` as ${esc(c.classification.replace('_', ' '))}` : ''}${c.reason ? `: ${esc(c.reason)}` : ''}${c.pending ? '. Waiting to reach CrowdStrike (a few minutes through the shipper)' : ''}`
            : esc(`in ${cs ? 'CrowdStrike' : 'the tool'}`)}</p>
        <button type="button" class="btn btn--ghost btn--sm" id="al-reopen">Reopen</button> <span id="al-close-msg" class="text-sm"></span>`;
      $('al-reopen').addEventListener('click', async () => {
        try {
          if (cs && (!c || c.pending)) await post('/api/v1/threat/alerts/update', { ids: [a.id], status: 'reopened' });
          else await post('/api/v1/threat/alerts/close', { ids: [a.id], closed: false });
          location.reload();
        } catch (err) { $('al-close-msg').textContent = err.message; }
      });
      return;
    }
    body.innerHTML = `<p class="text-sm text-muted" style="margin:0 0 8px">Closes this alert only. ${cs ? 'It is closed in CrowdStrike too.'
        : 'It is closed in CTEM; the tool that raised it is never changed.'} Use this for alerts you've dealt with.</p>
      <div style="display:flex;gap:10px;align-items:end;flex-wrap:wrap">
        <label class="text-sm">Classification<select id="al-close-class" class="form-input" style="margin-top:4px">
          ${CLASSES.map(([v, l]) => `<option value="${esc(v)}">${esc(l)}</option>`).join('')}</select></label>
        <label class="text-sm" style="flex:1;min-width:220px">Note (optional)<input id="al-close-note" class="form-input" maxlength="300" style="margin-top:4px"></label>
        <button type="button" class="btn btn--primary btn--sm" id="al-close-go">Close alert</button></div>
      <p id="al-close-msg" class="text-sm" role="status"></p>`;
    $('al-close-go').addEventListener('click', async () => {
      const cls = $('al-close-class').value || null, note = $('al-close-note').value.trim().replace(/[<>]/g, '') || null;
      try {
        if (cs) await post('/api/v1/threat/alerts/update', { ids: [a.id], status: 'closed', ...(cls ? { classification: cls } : {}), ...(note ? { comment: note } : {}) });
        else await post('/api/v1/threat/alerts/close', { ids: [a.id], closed: true, classification: cls, reason: note });
        location.reload();
      } catch (err) { $('al-close-msg').textContent = err.message; }
    });
  }

  window.AlertClose = { render };
})();
