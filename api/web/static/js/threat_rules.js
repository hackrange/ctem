// Admin > Threat Curated Rules (api/routes/threat_rules.py). Everything shown goes through esc() or textContent.
(() => {
  const $ = id => document.getElementById(id);
  const API = '/api/v1/threat-rules';
  const STATUS = { learned: ['Learned, not reviewed', 'chip--medium'], reviewed: ['Reviewed', 'chip--low'], manual: ['Manual', 'chip--info'],
                   builtin: ['Built in', 'chip--info'] };
  let rules = [], editing = null, aiOn = false, attack = [], drafts = [];
  const call = async (path, method, body) => {
    const r = await fetch(API + path, { method, headers: { Accept: 'application/json', 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(typeof d.detail === 'string' ? d.detail : 'Check the rule: names up to 120 characters, match as JSON.');
    return d;
  };
  const summary = r => {
    const m = r.match || {};
    const unlessText = u => `except when ${[u.process_any && `the process is ${u.process_any.join(' or ')}`,
      u.files_written_any && `it wrote ${u.files_written_any.map(f => `${f}...`).join(' or ')}`,
      u.host_new_days && `the host is at most ${u.host_new_days} day${u.host_new_days === 1 ? '' : 's'} old`].filter(Boolean).join(' and ')}`;
    if (r.kind === 'triage') return `Triage ${m.source || ''}: "${m.pattern || ''}"${m.severity_any ? ` (${m.severity_any.join(', ')})` : ''}`
      + `${m.internet_facing === true ? ' on internet-facing hosts' : m.internet_facing === false ? ' on internal hosts' : ''} -> ${(m.verdict || '').toUpperCase()}: ${m.reason || ''}`;
    if (r.kind === 'splunk') return `${m.notable ? `Runs ${m.notable}, each row an alert. ` : ''}Splunk: ${m.spl || ''}`;
    return [m.technique_ids && m.technique_ids.length && `MITRE ${m.technique_ids.join(', ')}`, m.title_any && m.title_any.length && `title has ${m.title_any.join(' or ')}`,
            m.title_all && m.title_all.length && `title has all of ${m.title_all.join(', ')}`, m.sources && m.sources.length && `from ${m.sources.join(', ')}`,
            m.title_none && m.title_none.length && `title has none of ${m.title_none.join(', ')}`,
            m.process_any && m.process_any.length && `process ${m.process_any.join(' or ')}`,
            m.process_none && m.process_none.length && `process not ${m.process_none.join(', ')}`,
            m.parent_any && m.parent_any.length && `parent ${m.parent_any.join(' or ')}`,
            m.ancestor_any && m.ancestor_any.length && `parent or grandparent ${m.ancestor_any.join(' or ')}`,
            m.command_any && m.command_any.length && `command has ${m.command_any.join(' or ')}`,
            m.command_all && m.command_all.length && `command has all of ${m.command_all.join(', ')}`,
            m.command_none && m.command_none.length && `command has none of ${m.command_none.join(', ')}`,
            m.min_hosts > 1 && `on ${m.min_hosts}+ hosts`, m.min_alerts > 1 && `${m.min_alerts}+ alerts`, m.unless && unlessText(m.unless)].filter(Boolean).join('; ');
  };
  // A trial on recent alerts, in words: how noisy the rule would be
  const trialText = t => !t ? '' : !t.supported ? t.note
    : `Last ${t.days || 7} days: ${t.alerts} alert${t.alerts === 1 ? '' : 's'} on ${t.hosts} host${t.hosts === 1 ? '' : 's'}; ${t.verdict ? (t.would_fire ? `it would mark them ${t.verdict}` : 'it would settle none') : t.would_fire ? 'it would fire' : 'it would not fire'}`
      + (t.titles && t.titles.length ? ` (${t.titles.map(x => `${x.title} x${x.alerts}`).join(', ')})` : '') + '.';
  async function load() {
    try { const d = await call('', 'GET'); rules = d.rules; aiOn = !!d.ai; } catch (e) { $('tr-body').innerHTML = `<p class="text-sm" style="padding:14px">${esc(e.message)}</p>`; return; }
    const learned = rules.filter(r => r.status === 'learned').length;
    $('tr-body').innerHTML = !rules.length
      ? '<p class="text-sm text-muted" style="padding:14px">No rules yet. They appear as the AI finds high-fidelity issues on the dashboard check and the Hunt page, or add one.</p>'
      : `${learned ? `<p class="text-sm" style="padding:10px 14px 0"><b>${esc(learned)}</b> learned rule${learned === 1 ? '' : 's'} waiting for review (off until you review and turn them on).</p>` : ''}
        <table class="data-table"><thead><tr><th>Rule</th><th>Matches</th><th>Severity</th><th>Status</th><th>Hits</th><th>Last hit</th><th>On</th><th></th></tr></thead><tbody>
        ${rules.map((r, i) => `<tr><td class="text-sm"><b>${esc(r.name)}</b>${r.description ? `<div class="text-muted" style="font-size:.75rem">${esc(r.description)}</div>` : ''}
            ${r.learned_from ? `<div class="text-muted" style="font-size:.7rem">${r.status === 'builtin' ? 'Built-in pack' : `Learned from: ${esc(r.learned_from.slice(0, 120))}`}</div>` : ''}</td>
          <td class="text-sm text-mono" style="max-width:340px;overflow-wrap:anywhere">${esc(summary(r))}</td>
          <td><span class="chip chip--${esc(r.severity)}">${esc(r.severity)}</span></td>
          <td><span class="chip ${(STATUS[r.status] || ['', ''])[1]}" style="font-size:.7rem">${esc((STATUS[r.status] || [r.status])[0])}</span></td>
          <td class="text-sm">${esc(r.hits)}</td><td class="text-sm text-muted">${r.last_hit_at ? esc(new Date(r.last_hit_at).toLocaleString()) : 'never'}</td>
          <td><input type="checkbox" data-on="${i}" ${r.enabled ? 'checked' : ''} aria-label="Enabled"></td>
          <td style="white-space:nowrap">${r.status === 'learned' ? `<button type="button" class="btn btn--ghost btn--sm" data-review="${i}">Review and turn on</button>` : ''}
            <button type="button" class="btn btn--ghost btn--sm" data-test="${i}">Test</button>
            <button type="button" class="btn btn--ghost btn--sm" data-edit="${i}">Edit</button>
            <button type="button" class="btn btn--ghost btn--sm" data-del="${i}">Delete</button>
            <div class="text-sm" data-out="${i}"></div></td></tr>`).join('')}</tbody></table>`;
  }
  function open(r) {
    editing = r || null;
    $('tr-edit').hidden = false;
    $('tr-edit-title').textContent = r ? `Edit: ${r.name}` : 'Add a rule';
    $('tr-name').value = r ? r.name : '';
    $('tr-kind').value = r ? r.kind : 'alert';
    $('tr-kind').disabled = !!r;
    $('tr-sev').value = r ? r.severity : 'high';
    $('tr-enabled').checked = r ? r.enabled : true;
    $('tr-match').value = JSON.stringify(r ? r.match : { technique_ids: [], title_any: [], sources: [], min_hosts: 1 }, null, 1);
    $('tr-desc').value = r ? (r.description || '') : '';
    $('tr-todo').value = r ? (r.what_to_do || []).join('\n') : '';
    attack = r ? (r.attack || []).map(a => (typeof a === 'string' ? a : a.id)).filter(Boolean) : [];
    $('tr-msg').textContent = '';
    $('tr-ai').hidden = !!r || !aiOn;   // drafting is for a new rule, and only with an AI integration
    $('tr-ai-out').textContent = '';
    $('tr-ai-msg').textContent = '';
    (r || !aiOn ? $('tr-name') : $('tr-ai-ask')).focus();
  }
  function useDraft(d) {
    $('tr-name').value = d.name;
    $('tr-kind').value = d.kind;
    $('tr-sev').value = d.severity;
    $('tr-match').value = JSON.stringify(d.match, null, 1);
    $('tr-desc').value = d.description || '';
    $('tr-todo').value = (d.what_to_do || []).join('\n');
    $('tr-enabled').checked = false;   // an AI's rule starts off until you've looked at it
    attack = d.attack || [];
    $('tr-msg').textContent = 'Draft loaded: check it, test it, then save (it saves turned off unless you tick Enabled).';
    $('tr-name').focus();
  }
  $('tr-ai-go').addEventListener('click', async () => {
    const ask = $('tr-ai-ask').value.trim();
    if (ask.length < 10) { $('tr-ai-msg').textContent = 'Describe the threat in a sentence or two.'; return; }
    $('tr-ai-go').disabled = true;
    $('tr-ai-msg').textContent = 'The AI is drafting rules and testing them on 30 days of alerts...';
    $('tr-ai-out').textContent = '';
    try {
      const out = await call('/draft', 'POST', { describe: ask });
      drafts = out.drafts || [];
      $('tr-ai-msg').textContent = out.error || (drafts.length ? `${drafts.length} draft${drafts.length === 1 ? '' : 's'}. Pick one to load it into the form.` : 'No drafts.');
      $('tr-ai-out').innerHTML = (out.notes ? `<p class="text-sm text-muted">${esc(out.notes)}</p>` : '') + drafts.map((d, i) => d.error
        ? `<div class="text-sm" style="padding:6px 0;border-top:1px solid var(--border)"><b>${esc(d.name || 'Draft')}</b>: refused (${esc(d.error)})</div>`
        : `<div class="text-sm" style="padding:6px 0;border-top:1px solid var(--border)"><b>${esc(d.rule.name)}</b>
            <span class="chip chip--${esc(d.rule.severity)}">${esc(d.rule.severity)}</span>
            <div class="text-mono" style="font-size:.75rem;overflow-wrap:anywhere">${esc(summary(d.rule))}</div>
            <div class="text-muted">${esc(trialText(d.trial))}${d.duplicate ? ` Same pattern as the rule "${esc(d.duplicate)}".` : ''}</div>
            ${d.duplicate ? '' : `<button type="button" class="btn btn--ghost btn--sm" data-draft="${i}">Use this draft</button>`}</div>`).join('');
    } catch (err) { $('tr-ai-msg').textContent = err.message; }
    $('tr-ai-go').disabled = false;
  });
  $('tr-ai-out').addEventListener('click', e => {
    const b = e.target.closest('[data-draft]');
    const d = b && drafts[Number(b.dataset.draft)];
    if (d && d.rule) useDraft(d.rule);
  });
  $('tr-try').addEventListener('click', async () => {
    let match;
    try { match = JSON.parse($('tr-match').value || '{}'); } catch { $('tr-msg').textContent = 'The match isn\'t valid JSON.'; return; }
    $('tr-msg').textContent = 'Testing...';
    try { $('tr-msg').textContent = trialText(await call('/try', 'POST', { kind: $('tr-kind').value, match, days: 30 })); }
    catch (err) { $('tr-msg').textContent = err.message; }
  });
  $('tr-body').addEventListener('click', async e => {
    const b = e.target.closest('button');
    if (!b) return;
    const i = Number(b.dataset.review ?? b.dataset.test ?? b.dataset.edit ?? b.dataset.del);
    const r = rules[i];
    if (!r) return;
    const out = $('tr-body').querySelector(`[data-out="${i}"]`);
    try {
      if ('review' in b.dataset) { await call(`/${r.id}`, 'PUT', { reviewed: true, enabled: true }); return load(); }
      if ('edit' in b.dataset) return open(r);
      if ('del' in b.dataset) { if (!confirm(`Delete the rule "${r.name}"?`)) return; await call(`/${r.id}`, 'DELETE'); return load(); }
      if ('test' in b.dataset) {
        const t = await call(`/${r.id}/test`, 'POST');
        out.textContent = trialText(t);
      }
    } catch (err) { out.textContent = err.message; }
  });
  $('tr-body').addEventListener('change', async e => {
    const c = e.target.closest('[data-on]');
    if (!c) return;
    try { await call(`/${rules[Number(c.dataset.on)].id}`, 'PUT', { enabled: c.checked }); } catch (err) { c.checked = !c.checked; alert(err.message); }
  });
  $('tr-new').addEventListener('click', () => { $('tr-import').hidden = true; open(null); });
  // Import: rules another AI wrote from the Rule framework file
  $('tr-import-open').addEventListener('click', () => { $('tr-edit').hidden = true; $('tr-import').hidden = false; $('tr-import-out').textContent = ''; $('tr-import-json').focus(); });
  $('tr-import-cancel').addEventListener('click', () => { $('tr-import').hidden = true; });
  $('tr-import-file').addEventListener('change', async e => {
    const f = e.target.files && e.target.files[0];
    if (!f) return;
    if (f.size > 1024 * 1024) { $('tr-import-out').textContent = 'That file is over 1 MB; a rule file is much smaller.'; return; }
    $('tr-import-json').value = await f.text();
  });
  $('tr-import-go').addEventListener('click', async () => {
    let data;
    try { data = JSON.parse($('tr-import-json').value); } catch { $('tr-import-out').textContent = 'That isn\'t valid JSON.'; return; }
    const body = Array.isArray(data) ? { rules: data } : { rules: data.rules, ...(typeof data.notes === 'string' ? { notes: data.notes.slice(0, 4000) } : {}) };
    if (!Array.isArray(body.rules) || !body.rules.length) { $('tr-import-out').textContent = 'No rules in it: expected {"rules": [...]}.'; return; }
    try {
      const out = await call('/import', 'POST', body);
      $('tr-import-out').innerHTML = `<p>${esc(out.added.length)} added, turned off for review${out.added.length ? `: ${esc(out.added.join(', '))}` : ''}.</p>`
        + (out.skipped.length ? `<p>Skipped:</p><ul>${out.skipped.map(s => `<li>${esc(s.name)}: ${esc(s.reason)}</li>`).join('')}</ul>` : '');
      load();
    } catch (err) { $('tr-import-out').textContent = err.message; }
  });
  $('tr-cancel').addEventListener('click', () => { $('tr-edit').hidden = true; });
  $('tr-form').addEventListener('submit', async e => {
    e.preventDefault();
    let match;
    try { match = JSON.parse($('tr-match').value || '{}'); } catch { $('tr-msg').textContent = 'The match isn\'t valid JSON.'; return; }
    const body = { name: $('tr-name').value.trim(), match, severity: $('tr-sev').value, description: $('tr-desc').value.trim() || null,
                   what_to_do: $('tr-todo').value.split('\n').map(s => s.trim()).filter(Boolean), enabled: $('tr-enabled').checked };
    try {
      if (editing) await call(`/${editing.id}`, 'PUT', body); else await call('', 'POST', { ...body, kind: $('tr-kind').value, attack });
      $('tr-edit').hidden = true;
      load();
    } catch (err) { $('tr-msg').textContent = err.message; }
  });
  load();
})();
