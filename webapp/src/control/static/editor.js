'use strict';

(() => {
  const form = document.querySelector('form.editor');
  if (!form) return;

  const indicator = form.querySelector('[data-unsaved]');
  const saved = JSON.parse(document.getElementById('editor-original')?.textContent || '{}');
  const windowBaseline = JSON.parse(document.getElementById('window-original')?.textContent || '{}');
  Object.assign(saved, windowBaseline.values);
  const fields = Array.from(form.elements).filter(field =>
    field.name && !field.disabled && !['hidden', 'submit', 'search', 'button'].includes(field.type)
    && !['remove_members', 'remove_instances'].includes(field.name));
  const value = field => field.type === 'checkbox' ? field.checked : field.value;
  const initial = fields.map(field => saved[field.name + (field.name.endsWith('-weekdays') ? '@' + field.value : '')] ?? value(field));
  const windowCount = form.elements.namedItem('window-TOTAL_FORMS');
  const originalCount = windowBaseline.count === undefined ? windowCount?.value : String(windowBaseline.count);
  // Draft add/remove submits re-render hidden IDs; filtering or ticking a
  // removal candidate alone does not change the group's actual grants.
  const grantsChanged = ['members', 'instances'].some(name => {
    if (!saved[name]) return false;
    const ids = Array.from(form.querySelectorAll(`input[name="${name}"]`), field => field.value).sort();
    return ids.length !== saved[name].length || ids.some((id, i) => id !== saved[name][i]);
  });

  function warn(event) {
    event.preventDefault();
    event.returnValue = true;
  }
  function update() {
    const dirty = grantsChanged || windowCount?.value !== originalCount ||
      fields.some((field, i) => value(field) !== initial[i]);
    indicator.hidden = !dirty;
    if (dirty) window.addEventListener('beforeunload', warn);
    else window.removeEventListener('beforeunload', warn);
  }
  function leave() {
    window.removeEventListener('beforeunload', warn);
  }
  form.addEventListener('input', update);
  form.addEventListener('change', update);
  form.addEventListener('submit', event => {
    if (!event.defaultPrevented) leave();
  });
  form.querySelector('[data-discard]').addEventListener('click', event => {
    if (!event.defaultPrevented && !event.ctrlKey && !event.metaKey && !event.shiftKey && !event.altKey) leave();
  });
  window.addEventListener('pageshow', update);
  update();

  function reveal(field) {
    const panel = field?.closest('details');
    if (panel) panel.open = true;
  }
  form.addEventListener('invalid', event => reveal(event.target), true);
  const summary = form.querySelector('.editor-errors');
  if (summary) {
    summary.addEventListener('click', event => {
      const link = event.target.closest('a');
      if (link) reveal(document.getElementById(link.hash.slice(1)));
    });
    summary.focus();
  }
})();
