// A dropdown of checkboxes: pick any number of values, none meaning all. Changes apply when it closes (one reload,
// not one per tick). Keyboard: Enter or Space opens, Escape closes, Tab moves through the list. Labels via esc().
// MultiPick(root, { all: 'All sources', noun: 'sources', onChange(values) }) -> { set(options), values(), setValues(v), disable(text) }
window.MultiPick = function (root, opts) {
  let options = [], picked = new Set(), before = '', open = false, disabledText = '';
  root.classList.add('mp');
  root.innerHTML = `<button type="button" class="mp__btn filter-select" aria-haspopup="true" aria-expanded="false"></button>
    <div class="mp__pop" hidden><input type="search" class="form-input mp__find" placeholder="Search" aria-label="Search the list">
    <div class="mp__quick"><button type="button" class="btn btn--ghost btn--sm" data-mp="all">${esc(opts.all)}</button>
    <button type="button" class="btn btn--ghost btn--sm" data-mp="shown">Tick the shown ones</button></div>
    <div class="mp__list" role="group"></div></div>`;
  const btn = root.querySelector('.mp__btn'), pop = root.querySelector('.mp__pop'), list = root.querySelector('.mp__list'),
    find = root.querySelector('.mp__find');
  const key = () => [...picked].sort().join('\u0001');

  function summary() {
    if (disabledText) { btn.textContent = disabledText; return; }
    const labels = options.filter(o => picked.has(o.value)).map(o => o.label);
    btn.textContent = !labels.length ? opts.all : labels.length === 1 ? labels[0]
      : labels.length === 2 ? labels.join(', ') : `${labels.length} ${opts.noun}`;
    btn.title = labels.length > 2 ? labels.join(', ') : '';
    root.classList.toggle('mp--on', labels.length > 0);
  }
  function draw() {
    const q = find.value.trim().toLowerCase();
    const shown = options.filter(o => !q || o.label.toLowerCase().includes(q));
    find.hidden = options.length <= 8;
    list.innerHTML = shown.length ? shown.map(o => `<label class="mp__item"><input type="checkbox" value="${esc(o.value)}"${picked.has(o.value) ? ' checked' : ''}>
      <span>${esc(o.label)}</span></label>`).join('') : '<div class="text-muted text-sm" style="padding:6px">Nothing matches.</div>';
  }
  function show() {
    if (btn.disabled) return;
    open = true; before = key(); find.value = ''; draw();
    pop.hidden = false; btn.setAttribute('aria-expanded', 'true');
    (find.hidden ? list.querySelector('input') : find)?.focus();
  }
  function hide(apply = true) {
    if (!open) return;
    open = false; pop.hidden = true; btn.setAttribute('aria-expanded', 'false');
    summary();
    if (apply && key() !== before && opts.onChange) opts.onChange([...picked]);
  }
  btn.addEventListener('click', () => (open ? hide() : show()));
  find.addEventListener('input', draw);
  list.addEventListener('change', e => {
    const c = e.target.closest('input[type=checkbox]');
    if (!c) return;
    if (c.checked) picked.add(c.value); else picked.delete(c.value);
    summary();
  });
  pop.addEventListener('click', e => {
    const b = e.target.closest('[data-mp]');
    if (!b) return;
    if (b.dataset.mp === 'all') picked.clear();
    else list.querySelectorAll('input[type=checkbox]').forEach(c => picked.add(c.value));
    draw(); summary();
  });
  root.addEventListener('keydown', e => { if (e.key === 'Escape' && open) { e.stopPropagation(); hide(); btn.focus(); } });
  document.addEventListener('click', e => { if (open && !root.contains(e.target)) hide(); });
  root.addEventListener('focusout', e => { if (open && e.relatedTarget && !root.contains(e.relatedTarget)) hide(); });

  const api = {
    set(opts2) {   // [{value, label}]; picks no longer offered are dropped
      options = opts2.map(o => (typeof o === 'string' ? { value: o, label: o } : o));
      const have = new Set(options.map(o => o.value));
      picked = new Set([...picked].filter(v => have.has(v)));
      disabledText = ''; btn.disabled = false;
      summary(); if (open) draw();
    },
    values: () => [...picked],
    setValues(vals) { const have = new Set(options.map(o => o.value)); picked = new Set((vals || []).filter(v => have.has(v))); summary(); },
    disable(text) { disabledText = text; btn.disabled = true; picked.clear(); summary(); },
  };
  summary();
  return api;
};
