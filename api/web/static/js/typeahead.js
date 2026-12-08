// Pick-or-type: a text input with a list of the values already in use. It opens on focus, matches anywhere in the
// text, works with the arrow keys, Enter and Escape, and says when what you typed will be added as a new value.
// Values are only ever set as text (textContent/value), never as markup.
window.Typeahead = (() => {
  const MAX = 50;

  // opts.pickOnly: a filter, so no "new value" line
  function attach(input, getValues, onPick, opts = {}) {
    if (!input || input.dataset.ta) return;
    input.dataset.ta = '1';
    input.setAttribute('autocomplete', 'off');
    input.setAttribute('role', 'combobox');
    input.setAttribute('aria-autocomplete', 'list');
    const wrap = document.createElement('div');
    wrap.style.cssText = 'position:relative';
    input.parentNode.insertBefore(wrap, input);
    wrap.appendChild(input);
    const box = document.createElement('div');
    box.setAttribute('role', 'listbox');
    box.style.cssText = 'position:absolute;left:0;right:0;top:100%;z-index:1200;max-height:240px;overflow:auto;display:none;'
      + 'background:var(--surface2, #1e1e1e);border:1px solid var(--border2, #444);border-radius:6px;margin-top:2px;'
      + 'box-shadow:0 6px 18px rgba(0,0,0,.35);font-size:.82rem';
    wrap.appendChild(box);
    let items = [], at = -1;

    const norm = s => s.toLowerCase().replace(/\s+/g, ' ').trim();
    function row(text, hint, value) {
      const d = document.createElement('div');
      d.setAttribute('role', 'option');
      d.style.cssText = 'padding:5px 9px;cursor:pointer;white-space:nowrap;overflow:hidden;text-overflow:ellipsis';
      d.textContent = text;
      if (hint) {
        const h = document.createElement('span');
        h.style.cssText = 'opacity:.6;margin-left:6px';
        h.textContent = hint;
        d.appendChild(h);
      }
      d.dataset.value = value;
      d.addEventListener('mousedown', e => { e.preventDefault(); pick(value); });
      return d;
    }
    function render() {
      const q = norm(input.value);
      const all = getValues() || [];
      const hits = q ? all.filter(v => norm(v).includes(q)) : all;
      // closest first: starts with what you typed, then contains it
      hits.sort((a, b) => (norm(a).startsWith(q) ? 0 : 1) - (norm(b).startsWith(q) ? 0 : 1));
      box.replaceChildren();
      items = hits.slice(0, MAX).map(v => row(v, '', v));
      const exact = all.some(v => norm(v) === q);
      if (q && !exact && !opts.pickOnly) items.push(row(input.value.trim(), hits.length ? '(new value)' : '(new value: nothing like it yet)', input.value.trim()));
      if (!items.length) { box.style.display = 'none'; return; }
      items.forEach(i => box.appendChild(i));
      if (hits.length > MAX) {
        const more = document.createElement('div');
        more.style.cssText = 'padding:4px 9px;opacity:.6';
        more.textContent = `${hits.length - MAX} more: keep typing to narrow it`;
        box.appendChild(more);
      }
      at = -1;
      box.style.display = '';
    }
    function mark() {
      items.forEach((el, i) => { el.style.background = i === at ? 'var(--accent-dim, #334)' : ''; });
      if (items[at]) items[at].scrollIntoView({ block: 'nearest' });
    }
    function close() { box.style.display = 'none'; at = -1; }
    function pick(v) {
      input.value = v;
      close();
      if (onPick) onPick(v);
      input.dispatchEvent(new Event('change', { bubbles: true }));
    }
    input.addEventListener('focus', render);
    input.addEventListener('input', render);
    input.addEventListener('blur', () => setTimeout(close, 120));
    input.addEventListener('keydown', e => {
      if (box.style.display === 'none' && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) { render(); return; }
      if (e.key === 'ArrowDown') { e.preventDefault(); at = Math.min(at + 1, items.length - 1); mark(); }
      else if (e.key === 'ArrowUp') { e.preventDefault(); at = Math.max(at - 1, 0); mark(); }
      else if (e.key === 'Enter' && at >= 0 && items[at]) { e.preventDefault(); pick(items[at].dataset.value); }
      else if (e.key === 'Escape' && box.style.display !== 'none') { e.stopPropagation(); close(); }
    });
  }
  return { attach };
})();
