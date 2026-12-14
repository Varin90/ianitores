'use strict';
(() => {
  const list = document.querySelector('[data-windows]');
  const count = document.getElementById('id_window-TOTAL_FORMS');
  const add = document.querySelector('[data-add-window]');
  const template = document.getElementById('window-template');
  function prepare(box) {
    const remove = box.querySelector('[name$="-DELETE"]');
    function toggle() {
      for (const input of box.querySelectorAll('input')) {
        if (input !== remove) input.disabled = remove.checked;
      }
    }
    toggle();
    remove.addEventListener('change', toggle);
  }
  list.querySelectorAll('[data-window]').forEach(prepare);
  add.disabled = Number(count.value) >= 16;
  add.addEventListener('click', () => {
    const index = Number(count.value);
    if (index >= 16) return;
    const fragment = template.content.cloneNode(true);
    for (const element of fragment.querySelectorAll('*')) {
      for (const attr of element.attributes) attr.value = attr.value.replaceAll('__prefix__', index);
    }
    const box = fragment.querySelector('[data-window]');
    prepare(box);
    list.append(fragment);
    count.value = index + 1;
    add.disabled = index + 1 >= 16;
    box.querySelector('input').focus();
    count.dispatchEvent(new Event('input', {bubbles: true}));
  });
})();
