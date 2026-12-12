// HuntStack on the Hunt page (api/hunt/agent.py): the live status while it investigates, and the case it ends with:
// verdict, impact, the clues it found, what to do, what to ask next, the hosts that may need containing (with links
// into the EDR console for a person to act on: open-ctem never contains or lifts anything) and a leadership report (PDF). Loaded after
// hunt.js and uses its esc(), table(), lookupBlock(), issueCard(), entityButton(), API, currentSource and startHunt().
// Everything shown goes through esc().
(() => {
  const mmss = s => { s = Math.max(0, Math.round(s)); return s >= 60 ? `${Math.floor(s / 60)} min ${s % 60}s` : `${s}s`; };
  const ICON = {
    running: '<span class="hs-icon hs-run" aria-label="running">&#9679;</span>',
    done: '<span class="hs-icon" aria-label="done" style="color:var(--severity-low)">&#10003;</span>',
    failed: '<span class="hs-icon" aria-label="failed" style="color:var(--severity-critical)">&#10007;</span>',
  };
  const KIND = { search: 'Splunk search', fields: 'Splunk fields', ctem: 'open-ctem', correlate: 'correlation', answer: 'answer' };
  const VERDICT = { malicious: ['Malicious', 'chip--critical'], suspicious: ['Suspicious', 'chip--high'],
    benign: ['Benign', 'chip--low'], inconclusive: ['Inconclusive', 'chip--medium'] };
  const OUTCOME = { blocked: 'Blocked', succeeded: 'Succeeded', mixed: 'Partly blocked', unknown: 'Outcome not established' };
  const CLUE = { host: 'Hosts', user: 'Accounts', ip: 'IP addresses', hash: 'File hashes', domain: 'Domains', process: 'Processes' };
  const PROFILE = { host: 'host', user: 'user', ip: 'ip' };

  function steps(list) {
    return `<ul class="hs-steps">${(list || []).map(st => `<li>${ICON[st.status] || ICON.running}
      <span>#${esc(st.n)} ${esc(st.title)} <span class="text-muted">&middot; ${esc(KIND[st.kind] || st.kind)}${st.rows != null ? ` &middot; ${esc(st.rows)} rows` : ''}${st.secs != null ? ` &middot; ${esc(st.secs)}s` : ''}${st.error ? ` &middot; ${esc(st.error)}` : ''}</span></span></li>`).join('')}</ul>`;
  }

  function clueChip(c) {
    const v = esc(c.value);
    return PROFILE[c.kind] ? entityButton(PROFILE[c.kind], c.value) : `<code title="${esc(c.why || '')}">${v}</code>`;
  }

  function clueBlock(clues) {
    const by = {};
    (clues || []).forEach(c => (by[c.kind] = by[c.kind] || []).push(c));
    return Object.keys(CLUE).filter(k => by[k]).map(k => `<p class="text-sm" style="margin:4px 0"><strong>${esc(CLUE[k])}:</strong>
      ${by[k].map(clueChip).join(', ')}</p>`).join('');
  }

  // While it runs: each action and its state, the clues so far, and elapsed and estimated time left. The server
  // stamps each update (at, in seconds), so the clock keeps moving between updates.
  function live(p) {
    const since = p.at ? Math.max(0, Date.now() / 1000 - Number(p.at)) : 0;
    const elapsed = Number(p.elapsed || 0) + since;
    const left = Math.max(0, Number(p.eta || 0) - since);
    const pct = Math.min(97, Math.round(100 * elapsed / Math.max(1, elapsed + left)));
    const running = (p.steps || []).filter(st => st.status === 'running').length;
    return `<div class="panel" aria-live="polite">
      <div style="display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap"><strong>HuntStack &middot; step ${esc(p.step || 1)} of at most ${esc(p.max_steps)}</strong>
        <span class="text-sm">${esc(mmss(elapsed))} so far &middot; ${left > 0 ? `about ${esc(mmss(left))} left` : 'finishing'}</span></div>
      <div class="hs-bar" role="progressbar" aria-valuenow="${pct}" aria-valuemin="0" aria-valuemax="100"><div style="width:${pct}%"></div></div>
      ${p.thinking ? `<p class="text-sm" style="margin:4px 0"><em>${esc(p.thinking)}</em></p>` : ''}
      <p class="text-sm text-muted" style="margin:4px 0">${running ? `${esc(running)} running at once &middot; ` : ''}Splunk searches used: ${esc(p.searches || 0)} of ${esc(p.max_searches)}${p.clue_count ? ` &middot; ${esc(p.clue_count)} clues found` : ''}</p>
      ${(p.clues || []).length ? `<div class="hs-clues">${clueBlock(p.clues)}</div>` : ''}
      ${steps(p.steps)}</div>`;
  }

  const HUMAN = `<div class="hs-human" role="note"><strong>AI-generated: a person must decide.</strong> These suggestions were
    written by an AI model (LLM) and can be wrong. Review the evidence before acting. open-ctem never contains a host,
    lifts containment or takes any other action on its own.</div>`;

  function link(l) {
    return l ? `<a class="btn btn--ghost btn--sm" href="${esc(l.url)}" target="_blank" rel="noopener noreferrer">${esc(l.label)} (${esc(l.count)})</a>` : '';
  }

  // The affected hosts as open-ctem knows them, only those this person may see (api/hunt/containment.py)
  async function containment(source) {
    const box = $('hs-contain');
    if (!box) return;
    try {
      const c = await api(`${API}/hunt/containment/${encodeURIComponent(source)}`);
      if (!c || !(c.hosts || []).length) { box.remove(); return; }
      const when = v => v ? esc(new Date(v).toLocaleString()) : '<span class="text-muted">never</span>';
      box.innerHTML = `<h3 style="margin:0 0 6px">Hosts that may need containing</h3>${HUMAN}
        <p class="text-sm">${esc(c.to_contain)} not contained, ${esc(c.already_contained)} already contained.</p>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin:6px 0">${link(c.contain_link)}${link(c.lift_link)}</div>
        ${(c.without_sensor || []).length ? `<p class="text-sm text-muted">No CrowdStrike sensor on record, so not in the link: ${c.without_sensor.map(esc).join(', ')}. Contain these another way if needed.</p>` : ''}
        <div class="table-wrap"><table class="data-table"><thead><tr><th>Host</th><th>EDR</th><th>Contained</th><th>Sensor last seen</th><th>Internet-facing</th></tr></thead>
        <tbody>${c.hosts.map(h => `<tr><td>${h.device_id ? `<a href="/devices/${encodeURIComponent(h.device_id)}">${esc(h.hostname)}</a>` : esc(h.hostname)}</td>
          <td>${esc(h.edr || 'none on record')}</td><td>${h.contained ? '<span class="chip chip--low">Contained</span>' : 'No'}</td>
          <td class="text-sm">${when(h.last_seen)}</td><td>${h.internet_facing ? '<span class="chip chip--high">Yes</span>' : 'No'}</td></tr>`).join('')}</tbody></table></div>`;
    } catch { box.remove(); }
  }

  // What the question asked, and the results that measured each part (api/hunt/agent_parts.py)
  function partsBlock(parts) {
    if (!(parts || []).length) return '';
    return `<details class="hunt-details"${parts.some(p => !(p.covered_by || []).length) ? ' open' : ''}><summary>What was checked (${esc(parts.filter(p => (p.covered_by || []).length).length)} of ${esc(parts.length)})</summary>
      <ul class="text-sm" style="margin:6px 0 0 18px">${parts.map(p => `<li>${esc(p.text)}${p.from === 'playbook' ? ' <span class="text-muted">(always checked for this kind of question)</span>' : ''}:
        ${(p.covered_by || []).length ? `measured by ${p.covered_by.map(n => `#${esc(n)}`).join(', ')}` : '<strong>not checked</strong>'}</li>`).join('')}</ul></details>`;
  }

  function render(r) {
    const lookups = r.lookups || [];
    const inv = r.investigation || {};
    const imp = inv.impact || {};
    const ans = r.answer && lookups[r.answer - 1];
    const st = r.stats || {};
    const [vLabel, vCls] = VERDICT[inv.verdict] || VERDICT.inconclusive;
    const sev = imp.severity && imp.severity !== 'none' ? `<span class="chip chip--${esc(imp.severity)}">Severity: ${esc(imp.severity)}</span>` : '';
    const report = currentSource ? `<a class="btn btn--primary btn--sm" href="${API}/hunt/case-report/${encodeURIComponent(currentSource)}/pdf" download>Generate leadership report (PDF)</a>` : '';
    let html = `<div class="panel">
      <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:8px"><span class="chip ${vCls}">${esc(vLabel)}</span>${sev}
        <span class="chip">${esc(OUTCOME[imp.outcome] || OUTCOME.unknown)}</span><span style="flex:1"></span>${report}</div>
      <p class="hunt-summary">${esc(r.summary || 'HuntStack could not reach an answer.')}</p>
      ${imp.summary ? `<p><strong>Impact:</strong> ${esc(imp.summary)}</p>` : ''}
      ${partsBlock(r.parts)}
      ${(imp.hosts || []).length ? `<p class="text-sm"><strong>Affected hosts:</strong> ${imp.hosts.map(h => entityButton('host', h)).join(', ')}</p>` : ''}
      ${(imp.users || []).length ? `<p class="text-sm"><strong>Affected accounts:</strong> ${imp.users.map(u => entityButton('user', u)).join(', ')}</p>` : ''}
      <p class="text-sm text-muted">HuntStack: ${esc(st.steps || 0)} steps, ${esc((r.trail || []).filter(t => t.kind !== 'answer').length)} actions, ${esc(st.searches || 0)} Splunk searches, ${esc(mmss(st.seconds || 0))}. Searched: ${esc((r.sources || []).join(', '))}</p>
      ${ans ? `<h3 style="margin:12px 0 4px">Answer</h3>${table(ans, r.answer)}` : ''}</div>`;
    if ((inv.recommendations || []).length || (inv.next_questions || []).length) {
      html += `<div class="panel"><h3 style="margin:0 0 6px">Suggested actions</h3>${HUMAN}
        ${(inv.recommendations || []).length ? `<ol class="hs-recs">${inv.recommendations.map(x => `<li>${esc(x)}</li>`).join('')}</ol>` : ''}
        ${(inv.next_questions || []).length ? `<p class="text-sm" style="margin:8px 0 4px"><strong>Investigate next:</strong></p>
          <div style="display:flex;gap:6px;flex-wrap:wrap">${inv.next_questions.map(q => `<button type="button" class="pref-chip" data-next="${esc(q)}">${esc(q)}</button>`).join('')}</div>` : ''}</div>`;
    }
    if (['malicious', 'suspicious'].includes(inv.verdict) && (imp.hosts || []).length && currentSource) html += '<div class="panel" id="hs-contain"><p class="text-sm text-muted">Checking the affected hosts...</p></div>';
    if ((r.clues || []).length) html += `<div class="panel"><h3 style="margin:0 0 6px">Clues (${esc(r.clues.length)})</h3>${clueBlock(r.clues)}</div>`;
    html += (r.issues || []).map((i, n) => issueCard(i, lookups, Number.isInteger(i.index) ? i.index : n)).join('');
    const thoughts = Object.fromEntries((r.thoughts || []).map(t => [t.step, t.text]));
    const bySteps = {};
    (r.trail || []).forEach(t => { if (t.kind !== 'answer') (bySteps[t.step] = bySteps[t.step] || []).push(t); });
    html += `<div class="panel"><details class="hunt-details"${ans ? '' : ' open'}><summary>How HuntStack investigated (${esc(Object.keys(bySteps).length)} steps)</summary>
      ${Object.keys(bySteps).map(k => `<h4 style="margin:12px 0 4px">Step ${esc(k)}</h4>${thoughts[k] ? `<p class="text-sm"><em>${esc(thoughts[k])}</em></p>` : ''}
        ${bySteps[k].map(t => lookups[t.n - 1] ? lookupBlock(lookups[t.n - 1], t.n) : '').join('')}`).join('')}</details></div>`;
    if ((r.notes || []).length) html += `<p class="text-sm text-muted">${r.notes.map(esc).join('<br>')}</p>`;
    $('hunt-answer').innerHTML = html;
    if (window.HuntMap) HuntMap.mountAll($('hunt-answer'), currentSource);
    if (currentSource) containment(currentSource);
    if (window.HuntSaved) HuntSaved.decorate(r);
    if (window.HuntLate) HuntLate.decorate(r);
  }

  // "Investigate next": a new HuntStack on that question. data-next, not data-ask: hunt.js and hunt_profile.js
  // already handle data-ask buttons page-wide (as an index into their own list), so both would fire
  document.addEventListener('click', e => {
    const b = e.target.closest('#hunt-answer [data-next]');
    if (!b) return;
    const box = $('hunt-stack');
    if (box && !$('hunt-stack-opt').hidden) box.checked = true;
    startHunt(b.dataset.next);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  });

  window.HuntStack = { live, render };
})();
