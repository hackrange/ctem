// Cyber Threats list: pick rows to close in CrowdStrike or suppress for the team, open a rolled-up row's repeats,
// and show each row's triage verdict. Every value shown goes through esc(); ids travel only as data attributes.
(function () {
  const VERDICT = {
    escalate: ['Escalate', 'chip--critical'], investigate: ['Investigate', 'chip--medium'], benign: ['Likely benign', 'chip--low'],
  };
  const picked = new Set();   // row ids; a rolled-up row stands for all of its repeats
  let rows = new Map();

  function json(url, body) {
    return fetch(url, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
                        body: JSON.stringify(body) }).then(async r => ({ ok: r.ok, data: await r.json().catch(() => ({})) }));
  }

  function verdict(a) {
    const t = a.triage || {};
    const why = [t.reason, ...(t.signals || [])].filter(Boolean).join('\n');
    if (!t.verdict) return t.signals && t.signals.length ? `<span class="text-sm text-muted" title="${esc(why)}">${esc(t.signals[0])}</span>` : '';
    const [label, cls] = VERDICT[t.verdict] || ['', ''];
    const by = t.by === 'rule' ? `Rule: ${t.rule_name || ''}` : t.by === 'expected' ? 'Built-in check for routine activity' : 'AI';
    return `<span class="chip ${cls}" title="${esc(`${by}\n${why}`)}">${esc(label)}</span> <span class="text-xs text-muted">${esc(t.by === 'rule' ? 'rule' : t.by === 'expected' ? 'expected' : 'AI')}</span>`;
  }

  // The count bubble on a rolled-up row; it's a button that lists them all
  function repeats(a) {
    if (!(a.group_count > 1)) return '';
    const n = String(a.group_count);
    const wide = a.group_by === 'detection';
    const hosts = wide && a.group_hosts > 1 ? ` on ${a.group_hosts} hosts` : '';
    const what = wide ? `${n} alerts${hosts}` : `Fired ${n} times that day on this host`;
    return ` <button type="button" class="chip tt-count" data-group="${esc(a.id)}" data-showall="${esc(a.id)}" title="${esc(`${what}. Show all`)}"
      aria-label="${esc(`${what}. Show all`)}">${esc(n)}${wide && a.group_hosts > 1 ? ` &middot; ${esc(String(a.group_hosts))} hosts` : ''}</button>`;
  }

  function sameText(a) {
    return a.group_by === 'detection'
      ? `All ${a.group_count} alerts of ${a.title || 'this detection'}${a.group_hosts > 1 ? ` on ${a.group_hosts} hosts` : ''}`
      : `The ${a.group_count} repeats of ${a.title || 'this alert'} on ${a.hostname || 'this host'}`;
  }

  function suppressedNote(a) {
    const s = a.suppressed;
    if (s && s.scanner) return ` <span class="chip chip--low" title="${esc(`${s.reason || 'From your authorized scanner'}\nTo show these again, change or remove the scanner in Admin > Risk model > Authorized scanners.`)}">Authorized scanner</span>`;
    const how = s && s.rule ? 'by a rule from' : 'by';
    const undo = s && s.rule ? '\nTo show these again, turn the rule off on the alert page.' : '';
    return s ? ` <span class="chip chip--low" title="${esc(`Suppressed ${how} ${s.by} ${s.at ? s.at.slice(0, 16).replace('T', ' ') : ''}${s.reason ? `: ${s.reason}` : ''}${undo}`)}">${s.rule ? 'Suppressed by rule' : 'Suppressed'}</span>` : '';
  }

  function box(a) {
    return `<input type="checkbox" class="tt-pick" data-pick="${esc(a.id)}" aria-label="Select this alert" ${picked.has(a.id) ? 'checked' : ''}>`;
  }

  function ids() {
    return [...new Set([...picked].flatMap(id => (rows.get(id) || {}).group_ids || [id]))];
  }

  function bar() {
    const el = document.getElementById('tt-bar');
    const n = ids().length, cs = [...picked].filter(id => (rows.get(id) || {}).source === 'crowdstrike').length;
    el.hidden = !picked.size;
    el.querySelector('#tt-count').textContent = `${picked.size} row${picked.size === 1 ? '' : 's'} (${n} alert${n === 1 ? '' : 's'}) selected`;
    el.querySelector('[data-act="close"]').title = cs ? `${cs} CrowdStrike row(s) close in CrowdStrike; the rest close in CTEM` : 'Closes them in CTEM';
    const off = document.getElementById('filter-view').value === 'suppressed';
    el.querySelector('[data-act="suppress"]').hidden = off;
    el.querySelector('[data-act="unsuppress"]').hidden = !off;
  }

  async function act(kind, table) {
    const all = ids(), msg = document.getElementById('tt-msg');
    if (!all.length) return;
    if (kind === 'close') {
      const of = isCs => [...new Set([...picked].filter(id => ((rows.get(id) || {}).source === 'crowdstrike') === isCs)
        .flatMap(id => rows.get(id).group_ids || [id]))];
      const cs = of(true), other = of(false);
      if (!confirm(`Close ${all.length} alert(s)?${cs.length ? ` ${cs.length} CrowdStrike alert(s) close in CrowdStrike.` : ''}`
        + `${other.length ? ` ${other.length} from other tools close in CTEM; those tools are not changed.` : ''} Only these alerts close; future ones still show.`)) return;
      let done = 0;
      for (let i = 0; i < cs.length; i += 100) {
        const r = await json('/api/v1/threat/alerts/update', { ids: cs.slice(i, i + 100), status: 'closed' });
        if (!r.ok) { msg.textContent = typeof r.data.detail === 'string' ? r.data.detail : 'Could not close them'; break; }
        done += Math.min(100, cs.length - i);
      }
      for (let i = 0; i < other.length; i += 1000) {
        const r = await json('/api/v1/threat/alerts/close', { ids: other.slice(i, i + 1000), closed: true });
        if (!r.ok) { msg.textContent = typeof r.data.detail === 'string' ? r.data.detail : 'Could not close them'; break; }
        done += r.data.changed || 0;
      }
      if (done) msg.textContent = `Closed ${done}${cs.length ? '; CrowdStrike gets the change within a few minutes' : ''}`;
    } else {
      const on = kind === 'suppress';
      const reason = on ? prompt(`Suppress ${all.length} alert(s) for the whole team? A reason (optional):`, '') : null;
      if (on && reason === null) return;
      if (!on && !confirm(`Unsuppress ${all.length} alert(s) for the whole team?`)) return;
      let done = 0;
      for (let i = 0; i < all.length; i += 1000) {
        const r = await json('/api/v1/threat/alerts/suppress', { ids: all.slice(i, i + 1000), suppressed: on, reason: reason || null });
        if (!r.ok) { msg.textContent = typeof r.data.detail === 'string' ? r.data.detail : 'Could not save'; break; }
        done += r.data.changed || 0;
      }
      if (done) msg.textContent = `${on ? 'Suppressed' : 'Unsuppressed'} ${done}`;
    }
    picked.clear();
    table.reload(false);
  }

  function wire(table, mount, opts) {
    mount.addEventListener('click', e => {   // the count bubble: show them all, no question
      const b = e.target.closest('[data-showall]');
      if (!b) return;
      const a = rows.get(b.dataset.showall);
      if (!a) return;
      e.preventDefault();
      e.stopPropagation();
      opts.showSame(a);
    }, true);
    mount.addEventListener('click', e => {   // before the row handler: a rolled-up row asks first
      if (e.target.closest('input,button,select')) return;
      const tr = e.target.closest('tr');
      const g = tr && tr.querySelector('[data-group]');
      if (!g) return;
      const a = rows.get(g.dataset.group);
      if (!a) return;
      e.preventDefault();
      e.stopPropagation();
      const where = a.group_by === 'detection' ? (a.group_hosts > 1 ? ` on ${a.group_hosts} hosts` : '') : ` that day on ${a.hostname || 'this host'}`;
      if (confirm(`This alert fired ${a.group_count} times${where}. Show all ${a.group_count}?\n\nCancel opens this one.`)) {
        opts.showSame(a);
      } else {
        location.href = opts.href(a);
      }
    }, true);
    mount.addEventListener('change', e => {
      const b = e.target.closest('.tt-pick, #tt-all');
      if (!b) return;
      if (b.id === 'tt-all') rows.forEach((_, id) => (b.checked ? picked.add(id) : picked.delete(id)));
      else if (b.checked) picked.add(b.dataset.pick); else picked.delete(b.dataset.pick);
      mount.querySelectorAll('.tt-pick').forEach(x => { x.checked = picked.has(x.dataset.pick); });
      bar();
    });
    document.getElementById('tt-bar').addEventListener('click', e => {
      const b = e.target.closest('[data-act]');
      if (!b) return;
      if (b.dataset.act === 'clear') { picked.clear(); mount.querySelectorAll('.tt-pick, #tt-all').forEach(x => { x.checked = false; }); bar(); return; }
      act(b.dataset.act, table);
    });
  }

  function loaded(list) {
    rows = new Map((list || []).map(a => [a.id, a]));
    [...picked].forEach(id => { if (!rows.has(id)) picked.delete(id); });
    bar();
  }

  window.ThreatTriage = { verdict, repeats, sameText, suppressedNote, box, wire, loaded };
})();
