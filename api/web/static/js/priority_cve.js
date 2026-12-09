// Priority Calculator: a CVE typed in the ID box is looked up (api/core/priority_signals.py) and what is known about it
// comes back with its source: CISA's SSVC rating, your scanners and threat intelligence, or the CVSS vector. The
// calculator fills only what hasn't been picked, and says where each value came from. All text set as text.
window.PriorityCve = (() => {
  const API = '/api/v1/tools/priority-matrix/cve/';
  const CVE = /^CVE-\d{4}-\d{4,7}$/;
  let timer = 0;
  let seq = 0;
  let last = '';

  // input: the ID box; done(found, cve): found is the lookup (null when the ID isn't a CVE or nothing came back)
  function init(input, done) {
    const check = () => {
      const cve = input.value.trim().toUpperCase();
      if (cve === last) return;
      last = cve;
      const mine = ++seq;
      clearTimeout(timer);
      if (!CVE.test(cve)) { done(null, ''); return; }
      done(undefined, cve);   // looking it up
      timer = setTimeout(async () => {
        try {
          const r = await fetch(API + encodeURIComponent(cve), { headers: { Accept: 'application/json' } });
          if (mine !== seq) return;
          done(r.ok ? await r.json() : null, cve);
        } catch (_) {
          if (mine === seq) done(null, cve);
        }
      }, 450);
    };
    input.addEventListener('input', check);
    check();
  }

  return { init };
})();
