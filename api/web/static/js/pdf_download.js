// PDF links that take a while (an AI-written report can need 15-45 seconds): any <a data-pdf href="..."> is fetched
// here instead of by the browser, so the button can say it is working. While it runs the button is greyed out and
// disabled, with a spinning wheel and the seconds so far; when the PDF arrives it is saved, and a failure says why.
(function () {
  function style() {
    if (document.getElementById('ctem-pdf-style')) return;
    const st = document.createElement('style');
    st.id = 'ctem-pdf-style';
    st.textContent = `a[data-pdf].is-working{opacity:.55;pointer-events:none;filter:grayscale(.6);cursor:progress}
      .pdf-spin{display:inline-block;width:12px;height:12px;border:2px solid currentColor;border-right-color:transparent;
        border-radius:50%;margin-right:6px;vertical-align:-2px;animation:pdf-spin .7s linear infinite}
      @keyframes pdf-spin{to{transform:rotate(360deg)}}
      @media (prefers-reduced-motion: reduce){.pdf-spin{animation:none}}`;
    document.head.appendChild(st);
  }

  // Only this site's own PDF endpoints, and only a plain file name from the server
  const sameSite = href => { try { const u = new URL(href, location.href); return u.origin === location.origin && u.pathname.startsWith('/api/'); } catch (e) { return false; } };
  const fileName = (cd, dflt) => { const m = /filename="?([A-Za-z0-9._-]{1,100})"?/.exec(cd || ''); return m ? m[1] : dflt; };

  function say(a, text, bad) {
    let el = a.parentElement.querySelector(`[data-pdf-msg="${a.id}"]`);
    if (!el) {
      el = document.createElement('div');
      el.className = 'text-sm';
      el.setAttribute('role', 'status');
      el.dataset.pdfMsg = a.id;
      el.style.cssText = 'flex-basis:100%;text-align:right';
      a.parentElement.appendChild(el);
    }
    el.style.color = bad ? 'var(--severity-critical)' : 'var(--fg-muted)';
    el.textContent = text;
    if (!bad) setTimeout(() => { if (el.textContent === text) el.textContent = ''; }, 6000);
  }

  async function run(a) {
    style();
    const label = a.textContent, t0 = Date.now();
    a.classList.add('is-working');
    a.setAttribute('aria-disabled', 'true');
    a.setAttribute('aria-busy', 'true');
    const show = () => { a.innerHTML = `<span class="pdf-spin" aria-hidden="true"></span>Preparing... ${Math.round((Date.now() - t0) / 1000)}s`; };
    show();
    const tick = setInterval(show, 1000);
    try {
      const r = await fetch(a.href, { headers: { Accept: 'application/pdf' }, credentials: 'same-origin' });
      if (r.status === 401) throw new Error('Your session has ended. Reload the page and sign in again.');
      if (r.status === 403 || r.status === 404) throw new Error("You don't have access to this report.");
      if (!r.ok) throw new Error(r.status === 504 ? 'It took too long. Try again in a minute.' : "Couldn't make the PDF. Try again.");
      const blob = await r.blob();
      if (blob.type !== 'application/pdf') throw new Error("Couldn't make the PDF. Try again.");
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = fileName(r.headers.get('Content-Disposition'), 'report.pdf');
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60000);
      say(a, `${label.replace(/ \(PDF\)$/, '')} downloaded.`);
    } catch (e) {
      say(a, e instanceof TypeError ? "Couldn't reach the server. Try again." : e.message, true);
    } finally {
      clearInterval(tick);
      a.textContent = label;
      a.classList.remove('is-working');
      a.removeAttribute('aria-disabled');
      a.removeAttribute('aria-busy');
    }
  }

  document.addEventListener('click', e => {
    const a = e.target.closest && e.target.closest('a[data-pdf]');
    if (!a || !sameSite(a.href) || e.ctrlKey || e.metaKey || e.shiftKey) return;   // modified clicks: the browser's own way
    e.preventDefault();
    if (!a.classList.contains('is-working')) run(a);
  });
})();
