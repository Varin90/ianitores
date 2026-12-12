'use strict';

function sortableHeadings(list, rows, empty) {
  const compare = new Intl.Collator(undefined, {numeric: true, sensitivity: 'base'});
  const headings = list.querySelectorAll('th[data-sort]');
  for (const heading of headings) {
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = heading.textContent;
    heading.replaceChildren(button);
    button.addEventListener('click', () => {
      const ascending = heading.getAttribute('aria-sort') !== 'ascending';
      for (const other of headings) other.removeAttribute('aria-sort');
      heading.setAttribute('aria-sort', ascending ? 'ascending' : 'descending');
      const value = row => {
        const cell = row.cells[heading.cellIndex];
        return cell.dataset.value ?? cell.textContent.trim();
      };
      rows.sort((a, b) => compare.compare(value(a), value(b)) * (ascending ? 1 : -1));
      for (const row of rows) empty.before(row);
    });
  }
}

function initializeGroupFilter(kind, plural) {
  const filter = document.getElementById(`${kind}-filter`);
  const list = document.getElementById(`group-${plural}`);
  if (!filter || !list) return;

  const rows = Array.from(list.querySelectorAll(`[data-${kind}-search]`));
  const empty = document.getElementById(`${kind}-filter-empty`);
  const selection = document.getElementById(`${kind}-selection-status`);
  const controls = document.getElementById(`${kind}-filters`);
  const status = document.getElementById(`${kind}-status`);
  const count = document.getElementById(`${kind}-count`);
  const reset = document.getElementById(`${kind}-reset`);
  const all = document.getElementById(`${kind}-all`);
  const clear = document.getElementById(`${kind}-clear`);
  const bar = document.getElementById(`${kind}-selection-bar`);
  const editors = document.querySelectorAll('[data-editor-link]');
  if (list.matches('table')) {
    const params = new URLSearchParams(location.search);
    filter.value = (params.get('q') || '').slice(0, 100);
    if (status && ['enabled', 'disabled'].includes(params.get('status'))) status.value = params.get('status');
  }
  const entries = rows.map(row => ({
    row,
    text: (row.dataset[`${kind}Search`] || `${row.cells[0].textContent} ${row.cells[1].textContent}`).toLowerCase(),
    checkbox: row.querySelector('input[type="checkbox"]')
  }));
  sortableHeadings(list, rows, empty);
  controls.hidden = rows.length === 0;
  if (all) all.hidden = rows.length === 0;

  function update() {
    const query = filter.value.trim().toLowerCase();
    for (const link of editors) {
      const target = new URL(link.href);
      target.search = '';
      if (query) target.searchParams.set('q', filter.value.trim());
      if (status?.value) target.searchParams.set('status', status.value);
      link.href = target.href;
    }
    let visible = 0;
    let checked = 0;
    let hiddenChecked = 0;
    for (const {row, text, checkbox} of entries) {
      row.hidden = !text.includes(query) || Boolean(status?.value && status.value !== row.dataset.status);
      if (!row.hidden) visible += 1;
      if (checkbox?.checked) {
        checked += 1;
        if (row.hidden) hiddenChecked += 1;
      }
    }
    empty.hidden = rows.length === 0 || visible > 0;
    count.textContent = `${visible} of ${rows.length} ${plural}`;
    reset.disabled = !filter.value && !status?.value;
    if (all) {
      const selectedVisible = checked - hiddenChecked;
      all.disabled = visible === 0;
      all.checked = visible > 0 && selectedVisible === visible;
      all.indeterminate = selectedVisible > 0 && selectedVisible < visible;
    }
    if (clear) clear.hidden = checked === 0;
    if (bar) {
      bar.hidden = checked === 0;
      bar.querySelector('[type="submit"]').disabled = checked > 200;
    }
    if (selection) {
      selection.hidden = checked === 0;
      selection.textContent = `${checked} selected, ${hiddenChecked} hidden` +
        (bar && checked > 200 ? ' · Select at most 200 users for review.' : '');
    }
  }

  filter.addEventListener('input', update);
  status?.addEventListener('change', update);
  reset.addEventListener('click', () => {
    filter.value = '';
    if (status) status.value = '';
    update();
    filter.focus();
  });
  all?.addEventListener('change', () => {
    for (const {row, checkbox} of entries) {
      if (!row.hidden) checkbox.checked = all.checked;
    }
    update();
  });
  clear?.addEventListener('click', () => {
    for (const {checkbox} of entries) checkbox.checked = false;
    update();
    filter.focus();
  });
  filter.addEventListener('keydown', (event) => {
    if (event.key === 'Enter') event.preventDefault();
  });
  list.addEventListener('change', update);
  window.addEventListener('pageshow', update);
  update();
}

initializeGroupFilter('member', 'members');
initializeGroupFilter('instance', 'instances');
initializeGroupFilter('group', 'groups');
initializeGroupFilter('user', 'users');
initializeGroupFilter('account', 'accounts');
