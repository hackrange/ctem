// Priority Calculator > How it works > Change days (admins): how many days each outcome allows, for the whole install.
// Only the days change, never which outcome a combination gets. The server checks everything again; text set as text.
window.PriorityDays = (() => {
  const $ = (id) => document.getElementById(id);
  const API = '/api/v1/tools/priority-matrix/days';
  let ref = null;
  let onSaved = null;

  function el(tag, attrs, text) {
    const n = document.createElement(tag);
    Object.entries(attrs || {}).forEach(([k, v]) => n.setAttribute(k, v));
    if (text != null) n.textContent = text;
    return n;
  }

  function order() { return ref.levels.slice().reverse(); }   // Act, Out-of-Cycle, Scheduled, Track

  function dialog() {
    let wrap = $('pc-days-dialog');
    if (wrap) return wrap;
    wrap = el('div', { id: 'pc-days-dialog', class: 'tk-backdrop', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'pc-days-title' });
    const box = el('div', { class: 'tk-dialog', style: 'max-width:520px' });
    box.append(el('h2', { class: 'tk-title', id: 'pc-days-title' }, 'Change days'),
      el('p', { class: 'tk-sub' }, 'How many days each outcome allows, for everyone who uses the calculator. The Priority Matrix still decides the outcome; only its days change. Track is a review interval rather than a deadline.'));
    const grid = el('div', { style: 'display:grid;grid-template-columns:auto 110px auto;gap:10px 12px;align-items:center;margin:12px 0' });
    order().forEach((name, i) => {
      const id = 'pc-days-' + i;
      const lab = el('label', { for: id });
      lab.appendChild(el('b', null, name));
      grid.append(lab,
        el('input', { id, class: 'form-input', type: 'number', inputmode: 'numeric', min: String(ref.days.limits[0]), max: String(ref.days.limits[1]), step: '1', required: '' }),
        el('span', { class: 'text-sm text-muted', id: id + '-hint' }));
    });
    const msg = el('p', { id: 'pc-days-msg', class: 'text-sm', role: 'status', style: 'min-height:1.2em;margin:8px 0 0' });
    const bar = el('div', { style: 'display:flex;gap:8px;justify-content:space-between;margin-top:12px' });
    const right = el('span', { style: 'display:flex;gap:8px' });
    right.append(el('button', { type: 'button', class: 'btn btn--ghost btn--sm', id: 'pc-days-cancel' }, 'Cancel'),
      el('button', { type: 'button', class: 'btn btn--primary btn--sm', id: 'pc-days-save' }, 'Save'));
    bar.append(el('button', { type: 'button', class: 'btn btn--ghost btn--sm', id: 'pc-days-reset' }, 'Use defaults'), right);
    box.append(grid, msg, bar);
    wrap.appendChild(box);
    document.body.appendChild(wrap);
    const close = () => { wrap.classList.remove('is-open'); $('pc-days-edit').focus(); };
    $('pc-days-cancel').addEventListener('click', close);
    wrap.addEventListener('keydown', (e) => { if (e.key === 'Escape') close(); });
    $('pc-days-reset').addEventListener('click', () => order().forEach((n, i) => { $('pc-days-' + i).value = ref.days.defaults[n]; }));
    $('pc-days-save').addEventListener('click', () => save(close));
    return wrap;
  }

  function open() {
    const wrap = dialog();
    order().forEach((name, i) => {
      const cur = ref.targets[name].days;
      const def = ref.days.defaults[name];
      $('pc-days-' + i).value = cur;
      $('pc-days-' + i + '-hint').textContent = (ref.targets[name].kind === 'review' ? 'day review' : 'days') + (cur !== def ? ' (default ' + def + ')' : '');
    });
    $('pc-days-msg').textContent = '';
    wrap.classList.add('is-open');
    $('pc-days-0').focus();
  }

  async function save(close) {
    const [lo, hi] = ref.days.limits;
    const body = {};
    const names = order();
    for (let i = 0; i < names.length; i++) {
      const v = Number($('pc-days-' + i).value);
      if (!Number.isInteger(v) || v < lo || v > hi) {
        $('pc-days-msg').textContent = names[i] + ': a whole number of days from ' + lo + ' to ' + hi + '.';
        return;
      }
      body[names[i]] = v;
    }
    if (names.some((n, i) => i && body[n] < body[names[i - 1]])) {
      $('pc-days-msg').textContent = 'Each outcome must allow no more days than the next one (Act, then Out-of-Cycle, Scheduled, Track).';
      return;
    }
    const btn = $('pc-days-save');
    btn.disabled = true;
    btn.textContent = 'Saving...';
    try {
      const r = await fetch(API, { method: 'PUT', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify(body) });
      if (!r.ok) {
        $('pc-days-msg').textContent = r.status === 401 ? 'Your sign-in has expired. Sign in again.'
          : r.status === 422 ? 'Those days were refused. Check each is a whole number in order, Act shortest.' : 'Could not save the days.';
        return;
      }
      const d = await r.json();
      close();
      onSaved(d.targets);
    } catch (_) {
      $('pc-days-msg').textContent = 'Could not save the days.';
    } finally {
      btn.disabled = false;
      btn.textContent = 'Save';
    }
  }

  function init(reference, saved) {
    ref = reference;
    onSaved = saved;
    const btn = $('pc-days-edit');
    if (!ref.days || !ref.days.can_edit) return;
    btn.hidden = false;
    btn.addEventListener('click', open);
  }

  return { init };
})();
