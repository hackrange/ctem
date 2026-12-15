// The Software link's red bubble: unauthorized titles on the viewer's assets right now. Hidden at zero and for
// people who can't open Software (the link isn't there). Only a number is shown, set with textContent.
(() => {
  const b = document.getElementById('nav-sw-badge');
  if (!b) return;
  const show = () => fetch('/api/v1/software/summary', { headers: { Accept: 'application/json' } }).then(r => (r.ok ? r.json() : null))
    .then(s => {
      const n = s ? Number(s.unauthorized) || 0 : 0;
      b.textContent = n > 99 ? '99+' : String(n);
      b.hidden = !n;
      b.title = n.toLocaleString() + (n === 1 ? ' unauthorized software title' : ' unauthorized software titles') + ' on your assets';
      b.setAttribute('aria-label', b.title);
    }).catch(() => {});
  show();
  setInterval(show, 300000);
  window.addEventListener('software-changed', show);
})();
