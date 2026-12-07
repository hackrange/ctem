// The asset page's AI Agents tab (admins and cyber): the AI agents owned by the people who use this computer
// (assigned, detected or signed in), from GET /api/v1/devices/{id}/ai-agents. The tab appears only when there is at
// least one. Everything goes through esc().
window.AssetAi = (() => {
  const CHIP = { sanctioned: 'chip--low', unsanctioned: 'chip--critical', unreviewed: 'chip--medium' };
  const WORD = { sanctioned: 'Sanctioned', unsanctioned: 'Unsanctioned', unreviewed: 'Not reviewed' };
  const WHY = { assigned: 'assigned user', detected: 'detected user', 'signed in (identity provider)': 'signs in here' };
  const day = s => (s ? esc(new Date(s).toLocaleDateString()) : '--');
  const chip = (cls, text) => `<span class="chip ${cls}" style="font-size:.7rem;margin:0 4px 2px 0">${esc(text)}</span>`;

  async function mount(id) {
    let d;
    try {
      const r = await fetch(`/api/v1/devices/${encodeURIComponent(id)}/ai-agents`, { headers: { Accept: 'application/json' } });
      d = r.ok ? await r.json() : null;   // 404 for anyone without people and AI inventory access: no tab
    } catch (e) { d = null; }
    if (!d || !d.agents || !d.agents.length) return;
    const panel = AssetEdr.addTab('ai', `AI Agents (${d.agents.length})`);
    if (!panel) return;
    panel.innerHTML = `<div class="panel__header"><span class="panel__title">AI agents owned by people on this computer</span>
        <a class="dt-link text-sm" href="/ai#agents">All AI agents &rsaquo;</a></div>
      <table class="data-table"><thead><tr><th>Agent</th><th>Owner</th><th>Reach</th><th>Review</th><th>Concerns</th><th>Last seen</th></tr></thead>
      <tbody>${d.agents.map(a => `<tr>
        <td><b>${esc(a.name)}</b>${a.platform ? `<div class="text-sm text-muted">${esc(a.platform)}</div>` : ''}</td>
        <td>${esc(a.owner || '--')}<div class="text-sm text-muted">${esc(WHY[a.owner_why] || a.owner_why || '')}</div></td>
        <td>${esc([a.sharing, a.internet ? 'internet' : ''].filter(Boolean).join(', ') || '--')}</td>
        <td>${chip(CHIP[a.state] || 'chip--info', WORD[a.state] || a.state)}</td>
        <td>${a.concerns.length ? a.concerns.map(c => chip('chip--high', c)).join('') : '<span class="text-muted">--</span>'}</td>
        <td>${day(a.last_seen)}</td></tr>`).join('')}</tbody></table>`;
    if (location.hash === '#ai') AssetSoftware.show('ai');
  }
  return { mount };
})();
