// Installable app (api/web/pwa.py): registers the service worker, which keeps only static files and an offline page.
// Signed-in pages and API data are never stored on the device. Also the phone layout: the menu button and row labels.
(() => {
  if ('serviceWorker' in navigator && window.isSecureContext) {
    window.addEventListener('load', () => { navigator.serviceWorker.register('/sw.js', { scope: '/' }).catch(() => {}); });
  }
  // Signing out also clears what the app kept on this device
  document.addEventListener('click', e => {
    const a = e.target.closest && e.target.closest('a[href="/auth/logout"]');
    if (a && window.caches) caches.keys().then(ks => ks.forEach(k => caches.delete(k))).catch(() => {});
  });

  document.addEventListener('DOMContentLoaded', () => {
    const btn = document.getElementById('sidebar-toggle');
    const nav = document.getElementById('sidebar');
    const shade = document.getElementById('sidebar-shade');
    if (btn && nav) {
      const set = open => {
        nav.classList.toggle('open', open);
        if (shade) shade.hidden = !open;
        btn.setAttribute('aria-expanded', String(open));
        document.body.classList.toggle('nav-open', open);
      };
      btn.addEventListener('click', () => set(!nav.classList.contains('open')));
      if (shade) shade.addEventListener('click', () => set(false));
      nav.addEventListener('click', e => { if (e.target.closest('a')) set(false); });
      document.addEventListener('keydown', e => { if (e.key === 'Escape' && nav.classList.contains('open')) { set(false); btn.focus(); } });
      matchMedia('(min-width: 769px)').addEventListener('change', m => { if (m.matches) set(false); });
    }

    // On a phone, each row of a list becomes a card: every cell is labeled with its column's name
    const phone = matchMedia('(max-width: 640px)');
    const label = table => {
      const heads = [...table.querySelectorAll(':scope > thead th')].map(th => th.textContent.trim());
      if (!heads.length) return;
      table.classList.add('dt-cards');
      table.querySelectorAll(':scope > tbody > tr').forEach(tr => {
        [...tr.children].forEach((td, i) => { if (!td.hasAttribute('data-label') && !td.hasAttribute('colspan')) td.setAttribute('data-label', heads[i] || ''); });
      });
    };
    const all = () => document.querySelectorAll('.main table.data-table:not(.no-cards)').forEach(label);
    let queued = false;
    const soon = () => { if (!queued && phone.matches) { queued = true; requestAnimationFrame(() => { queued = false; all(); }); } };
    new MutationObserver(soon).observe(document.body, { childList: true, subtree: true });
    phone.addEventListener('change', soon);
    soon();
  });
})();
