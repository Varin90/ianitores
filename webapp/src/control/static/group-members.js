'use strict';

function initializeGroupFilter(kind, plural) {
  const filter = document.getElementById(`${kind}-filter`);
  const list = document.getElementById(`group-${plural}`);
  if (!filter || !list) return;

  const rows = Array.from(list.querySelectorAll(`[data-${kind}-search]`));
  const empty = document.getElementById(`${kind}-filter-empty`);
  const selection = document.getElementById(`${kind}-selection-status`);

  function update() {
    const query = filter.value.trim().toLowerCase();
    let visible = 0;
    let checked = 0;
    let hiddenChecked = 0;
    for (const row of rows) {
      row.hidden = !row.dataset[`${kind}Search`].toLowerCase().includes(query);
      if (!row.hidden) visible += 1;
      if (row.querySelector('input[type="checkbox"]')?.checked) {
        checked += 1;
        if (row.hidden) hiddenChecked += 1;
      }
    }
    empty.hidden = rows.length === 0 || visible > 0;
    if (selection) {
      selection.hidden = checked === 0;
      selection.textContent = `${checked} selected${hiddenChecked ? ` (including ${plural} hidden by the filter)` : ''}.`;
    }
  }

  filter.addEventListener('input', update);
  filter.addEventListener('keydown', (event) => {
    if (event.key === 'Enter') event.preventDefault();
  });
  list.addEventListener('change', update);
  update();
}

initializeGroupFilter('member', 'members');
initializeGroupFilter('instance', 'instances');
initializeGroupFilter('group', 'groups');
initializeGroupFilter('user', 'users');
