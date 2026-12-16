// The Watch's research on a finding's web destination (api/hunt/research.py): the AI's reading first, then the
// evidence it read: the sites the same machines use, what the web proxy says, and approved vendors or SaaS apps.
// Shown above the finding's own text, never in place of it. Everything goes through esc().
window.HuntResearch = (() => {
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const VERDICT = { expected: ['low', 'Expected business traffic'], suspicious: ['high', 'Still suspicious'], unclear: ['medium', 'Not identified'] };
  const pct = v => Math.round(Number(v || 0) * 100) + '%';

  function site(f) {
    const c = f.companions || {}, rows = c.sites || [];
    const list = rows.map(s => '<li>' + esc(s.site) + ': ' + esc(s.machines) + ' of ' + esc(c.machines)
      + ' machines (' + esc(pct(s.share)) + '); ' + esc(s.everyone) + ' machines in all use it</li>').join('');
    return '<div class="text-sm"><b>Used alongside ' + esc(f.host) + '</b>'
      + (list ? '<ul style="margin:2px 0 6px;padding-left:20px">' + list + '</ul>'
              : '<div class="text-muted">No site stands out among the ' + esc(c.machines || 0) + ' machines.</div>') + '</div>';
  }

  function proxy(f) {
    const rows = (f.proxy || []).slice(0, 6).map(r => {
      const bits = ['urlcategory', 'urlclass', 'category', 'appname', 'action'].filter(k => r[k]).map(k => esc(r[k].join(', ')));
      return '<li>' + esc(r.site) + ': ' + (bits.join(' · ') || 'no category') + ' <span class="text-muted">(' + esc(r.count) + ' requests)</span></li>';
    }).join('');
    return rows ? '<div class="text-sm"><b>What the web proxy says</b><ul style="margin:2px 0 6px;padding-left:20px">' + rows + '</ul></div>' : '';
  }

  function vendors(f) {
    const rows = (f.vendors || []).map(v => '<li>' + esc(v.site) + ' → ' + (v.kind === 'supplier'
      ? 'supplier <b>' + esc(v.name) + '</b>, ' + esc(v.status || 'no status') + (v.tier ? ', ' + esc(v.tier) : '')
      : 'SaaS app <b>' + esc(v.name) + '</b>, ' + (v.sanctioned ? 'sanctioned' : 'not sanctioned'))
      + ' <span class="text-muted">(matched by ' + esc(v.match) + ')</span></li>').join('');
    return '<div class="text-sm"><b>Approved vendors and SaaS apps</b>' + (rows
      ? '<ul style="margin:2px 0 6px;padding-left:20px">' + rows + '</ul>'
      : '<div class="text-muted">No supplier or SaaS app matches these sites.</div>') + '</div>';
  }

  function web(f) {
    const w = f.web;
    if (!w) return '';
    const src = (w.sources || []).map(u => '<li class="text-mono" style="overflow-wrap:anywhere">' + esc(u) + '</li>').join('');
    return '<div class="text-sm"><b>On the web</b><p style="margin:2px 0">' + esc(w.answer) + '</p>'
      + (src ? '<ul style="margin:0 0 6px;padding-left:20px">' + src + '</ul>' : '') + '</div>';
  }

  function block(issue) {
    const r = issue && issue.research;
    if (!r || !Array.isArray(r.facts)) return '';
    const g = r.reading, v = g && VERDICT[g.verdict];
    const head = v
      ? '<div><span class="chip chip--' + v[0] + '">' + esc(v[1]) + '</span>' + (g.identified_as ? ' <b>' + esc(g.identified_as) + '</b>' : '')
        + (g.vendor ? ' <span class="text-sm text-muted">' + esc(g.vendor) + '</span>' : '') + '</div>'
        + '<p style="margin:6px 0">' + esc(g.reading) + '</p>' + (g.next ? '<p class="text-sm" style="margin:0 0 6px"><b>Next:</b> ' + esc(g.next) + '</p>' : '')
      : '<p class="text-sm text-muted" style="margin:0 0 6px">The AI didn\'t give a reading; the evidence is below.</p>';
    const facts = r.facts.map(f => site(f) + proxy(f) + vendors(f) + web(f)).join('');
    return '<div class="panel" style="margin:8px 0;padding:10px 12px;background:var(--surface-2, rgba(127,127,127,.06))">'
      + '<h4 style="margin:0 0 6px">Research</h4>' + head
      + '<details><summary class="text-sm">Evidence</summary>' + facts + '</details></div>';
  }

  return { block };
})();
