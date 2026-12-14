// The Dashboard's count tiles: a tile that opens its list, and a grade's share bar (static/css/tickets.css).
// Plain functions, used by the page's own script.
/* exported shareBar, setCard */
// A grade's share of all devices: the ticket's share bar, filled with the accent (tickets.css)
function shareBar(id, value, total) {
  const card = document.getElementById(id).closest('.summary-card');
  let bar = card.querySelector('.ticket-bar');
  if (!bar) {
    bar = document.createElement('span');
    bar.className = 'ticket-bar';
    bar.setAttribute('aria-hidden', 'true');
    card.querySelector('.summary-card__value').before(bar);
  }
  const p = Number(total) ? Math.min(100, 100 * Number(value || 0) / Number(total)) : 0;
  bar.style.setProperty('--share', p.toFixed(1) + '%');
  bar.dataset.pct = Math.round(p) + '%';
}

function setCard(id, value, href) {
  const el = document.getElementById(id);
  el.textContent = Number(value || 0).toLocaleString();
  const card = el.closest('.summary-card');
  card.classList.add('stat-card--link');
  card.dataset.href = href;
  card.setAttribute('role', 'link');
  card.tabIndex = 0;
}
