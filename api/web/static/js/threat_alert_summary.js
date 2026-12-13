// Cyber Threats > alert: who, what, when, where and why (GET /api/v1/threat/alerts/summary), and for a RADIUS
// result one read-only follow-up search for where it came from (GET .../summary/more). Everything goes through esc().
(() => {
  const $ = id => document.getElementById(id);
  const at = s => (s ? new Date(s).toLocaleString() : null);
  const utc = s => (s ? new Date(s).toISOString().replace('T', ' ').slice(0, 16) + ' UTC' : '');
  const chip = (t, kind) => `<span class="chip chip--${kind}" style="font-size:.75rem">${esc(t)}</span>`;
  const row = (label, html) => `<div style="display:grid;grid-template-columns:90px 1fr;gap:12px;padding:8px 0;border-top:1px solid var(--border)">
      <div class="text-sm" style="font-weight:600">${esc(label)}</div><div style="min-width:0;overflow-wrap:anywhere">${html}</div></div>`;
  const none = t => `<span class="text-muted text-sm">${esc(t)}</span>`;

  function who(s) {
    if (!s.who.length) return none('No account or person is named in this alert.');
    const cols = s.people_details ? '<th>Account</th><th>Person</th><th>Title</th><th>Department / location</th><th>State</th><th>Why listed</th>'
                                  : '<th>Account</th><th>In the directory</th><th>Why listed</th>';
    const body = s.who.map(w => {
      const p = w.person;
      const acct = w.device_id ? `<a class="dt-link" href="/devices/${encodeURIComponent(w.device_id)}">${esc(w.account)}</a>` : esc(w.account);
      if (!s.people_details) return `<tr><td class="text-mono text-sm">${acct}</td><td>${p ? 'yes' : none('not found')}</td><td class="text-sm">${esc(w.how)}</td></tr>`;
      if (!p) return `<tr><td class="text-mono text-sm">${acct}</td><td colspan="4">${none('Not in the directory: a guessed or outside name')}</td><td class="text-sm">${esc(w.how)}</td></tr>`;
      const state = [p.disabled && chip('disabled', 'low'), p.locked && chip('locked out', 'high'),
                     p.service_account && chip('service account', 'medium'),
                     p.admin_groups && chip(`${p.admin_groups} admin group${p.admin_groups > 1 ? 's' : ''}`, 'high')].filter(Boolean);
      const last = p.last_logon ? `<div class="text-sm text-muted">last sign-in ${esc(new Date(p.last_logon).toLocaleDateString())}</div>` : '';
      return `<tr><td class="text-mono text-sm">${acct}</td><td>${esc(p.name || '')}</td><td class="text-sm">${esc(p.title || '')}</td>
        <td class="text-sm">${esc([p.department, p.location].filter(Boolean).join(' · '))}</td>
        <td>${state.join(' ') || chip('active', 'low')}${last}</td><td class="text-sm">${esc(w.how)}</td></tr>`;
    }).join('');
    return `<div style="overflow-x:auto"><table class="data-table data-table--striped"><thead><tr>${cols}</tr></thead><tbody>${body}</tbody></table></div>`;
  }

  function place(p) {
    if (p.host) return `<div>${esc(p.role)}: <span class="text-mono">${esc(p.host)}</span>${p.fortigate ? ' ' + chip('our FortiGate', 'info') : ''}</div>`;
    const net = p.network ? ` <span class="text-sm text-muted">${esc(p.network)}${p.asn ? ` (AS${esc(p.asn)})` : ''}</span>` : '';
    const ours = p.fortigate ? ' ' + chip(`our FortiGate ${p.fortigate}${p.interface ? ' ' + p.interface : ''}`, 'info') : '';
    return `<div>${esc(p.role)}: <span class="text-mono">${esc(p.address)}</span> ${p.internet ? chip('internet', 'medium') : chip('private', 'low')}${net}${ours}</div>`;
  }

  function render(s) {
    const w = s.when;
    const when = w.first || w.last
      ? `${esc(at(w.first) || at(w.last))}${w.last && w.last !== w.first ? ` &rarr; ${esc(at(w.last))}` : ''}
         <span class="text-sm text-muted">${esc(utc(w.last || w.first))}</span>${w.count ? ` · ${esc(w.count)} time${w.count > 1 ? 's' : ''}` : ''}`
      : none('The alert has no time.');
    const what = `${esc(s.what.title || '')}${s.what.description && s.what.description !== s.what.title ? `<div class="text-sm text-muted">${esc(s.what.description.slice(0, 400))}</div>` : ''}`;
    $('al-sum').innerHTML = [
      row('Who', who(s)),
      row('What', what),
      row('When', when),
      row('Where', s.where.length ? s.where.map(place).join('') : none('No address or host is named in this alert.')),
      row('Why', s.why.length ? `<ul style="margin:0;padding-left:18px">${s.why.map(x => `<li>${esc(x)}</li>`).join('')}</ul>` : none('The tool gave no reason.')),
      row('Risk', '<div id="al-risk"></div>'),
      s.more ? row('More', '<div id="al-more">' + none('Looking up where it came from in the SIEM...') + '</div>') : '',
    ].join('');
    $('al-sum-panel').style.display = '';
    risk(s.risk);
    if (s.more) more(false);
  }

  // The device signed in to: its name, the RADIUS client it came through (name and its own address, often RFC 1918),
  // and the addresses CTEM knows for that FortiGate (internet ones first).
  function gateCell(x, gates) {
    const g = (x.device && gates[x.device]) || (x.client_ip && gates[x.client_ip]);
    const ips = g ? (g.addresses || []).map(a => `<div class="text-mono text-sm">${esc(a.address)} <span class="text-muted">${esc(a.interface)}</span> ${a.public ? chip('internet', 'medium') : chip('private', 'low')}</div>`).join('') : '';
    const via = x.client || x.client_ip ? `<div class="text-sm text-muted">RADIUS client ${esc(x.client || '')}${x.client_ip ? ` <span class="text-mono">${esc(x.client_ip)}</span>` : ''}</div>` : '';
    return `${esc(x.device || '--')}${g ? ' ' + chip('our FortiGate', 'info') : ''}${via}${ips}`;
  }

  const LEVEL = { Low: 'low', Medium: 'medium', High: 'high', Critical: 'critical' };
  let said = '';
  function risk(k) {
    if (!k) return;
    said = k.say || '';
    const list = (title, items) => (items && items.length ? `<div class="text-sm" style="margin-top:6px"><b>${esc(title)}</b><ul style="margin:2px 0 0;padding-left:18px">${items.map(i => `<li>${i}</li>`).join('')}</ul></div>` : '');
    const effect = e => (e > 0 ? ' <span class="text-muted">(raises it)</span>' : e < 0 ? ' <span class="text-muted">(lowers it)</span>' : '');
    $('al-risk').innerHTML = `<div>${chip(k.level, LEVEL[k.level] || 'medium')} <span class="text-sm text-muted">${esc(k.label || '')}</span></div>
      ${said ? `<p style="margin:6px 0 0">${esc(said)}</p><button type="button" class="btn btn--ghost btn--sm" id="al-risk-copy" style="margin-top:6px">Copy for a message</button>` : ''}
      ${list('An attacker could', (k.could || []).map(esc))}
      ${k.real_if ? `<div class="text-sm" style="margin-top:6px"><b>It becomes real if</b> ${esc(k.real_if)}</div>` : ''}
      ${list('Why this level', (k.reasons || []).map(r => esc(r.text) + effect(r.effect)))}
      ${list('Next steps', (k.next || []).map(esc))}`;
  }

  let current = null;
  async function more(again) {
    const box = $('al-more');
    try {
      const r = await fetch(`/api/v1/threat/alerts/summary/more?id=${encodeURIComponent(current)}${again ? '&again=1' : ''}`, { headers: { Accept: 'application/json' } });
      const m = r.ok ? await r.json() : { ok: false, reason: 'The lookup failed.' };
      if (!m.ok) { box.innerHTML = none(m.reason || 'Nothing more was found.'); return; }
      if (m.risk) risk(m.risk);
      const nets = m.networks || {}, gates = m.fortigates || {};
      const rows = m.sessions.map(x => `<tr><td class="text-mono text-sm">${esc(x.caller || '--')}${nets[x.caller] ? `<div class="text-sm text-muted">${esc(nets[x.caller].network || '')}${nets[x.caller].asn ? ` AS${esc(nets[x.caller].asn)}` : ''}</div>` : ''}</td>
        <td class="text-sm">${gateCell(x, gates)}</td>
        <td class="text-sm">${esc(x.kind || '--')}</td>
        <td>${(x.outcome || '').toLowerCase() === 'access-accept' ? chip('accepted', 'critical') : chip('rejected', 'low')}</td>
        <td class="text-sm">${esc(x.reason || '')}</td><td>${esc(x.count)}</td></tr>`).join('');
      const camp = (m.campaign || []).map(c => `<li><span class="text-mono">${esc(c.caller)}</span> tried ${esc(c.accounts)} accounts (${esc(c.tries)} sign-ins) in the last 24 hours</li>`).join('');
      const admin = Object.values(gates).flatMap(g => (g.admin || []).map(a => `<li>${esc(g.fortigate)} allows admin sign-in (${esc(a.access.join(', '))}) on internet-facing ${esc(a.interface)}</li>`));
      box.innerHTML = `${m.accepted ? `<p style="margin:0 0 6px">${chip(`${m.accepted} sign-in${m.accepted > 1 ? 's' : ''} accepted`, 'critical')} around this alert: check the account now.</p>`
                                    : `<p class="text-sm" style="margin:0 0 6px">No sign-in for this account was accepted around this alert.</p>`}
        ${rows ? `<div style="overflow-x:auto"><table class="data-table data-table--striped"><thead><tr><th>Came from</th><th>Signed in to</th><th>Kind</th><th>Outcome</th><th>Reason</th><th>Times</th></tr></thead><tbody>${rows}</tbody></table></div>` : none('The SIEM had no sessions for this account in the hour before the alert.')}
        ${camp ? `<ul class="text-sm" style="margin:8px 0 0;padding-left:18px">${camp}</ul>` : ''}
        ${admin.length ? `<ul class="text-sm" style="margin:6px 0 0;padding-left:18px">${[...new Set(admin)].join('')}</ul>` : ''}
        <div class="text-sm text-muted" style="margin-top:6px">Looked up ${esc(at(m.at))} with one read-only search · <a href="#" class="dt-link" id="al-more-again">Look again</a></div>`;
    } catch (e) {
      box.innerHTML = none('The lookup failed.');
    }
  }
  document.addEventListener('click', e => {
    if (e.target.id === 'al-risk-copy' && said) {
      navigator.clipboard.writeText(said).then(() => { e.target.textContent = 'Copied'; }, () => { e.target.textContent = 'Copy failed'; });
    }
    if (e.target.id === 'al-more-again') { e.preventDefault(); $('al-more').innerHTML = none('Looking again...'); more(true); }
  });

  window.AlertSummary = {
    async render(a) {
      current = a.id;
      try {
        const r = await fetch(`/api/v1/threat/alerts/summary?id=${encodeURIComponent(a.id)}`, { headers: { Accept: 'application/json' } });
        if (r.ok) render(await r.json());
      } catch (e) { /* the rest of the page stands without it */ }
    },
  };
})();
