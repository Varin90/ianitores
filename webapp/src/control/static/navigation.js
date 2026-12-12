'use strict';

(() => {
  const sidebar = document.getElementById('sidebar');
  const toggle = document.getElementById('sidebar-toggle');
  const drawer = document.getElementById('menu-drawer');
  const open = document.getElementById('open-menu');
  const close = document.getElementById('close-menu');
  const narrow = window.matchMedia('(max-width: 960px)');
  const key = 'ianitores.sidebar.compact';
  let compact = false;
  try {
    compact = localStorage.getItem(key) === 'true';
  } catch {
    // Storage can be blocked; the toggle still works for this page.
  }

  function update() {
    const mobile = narrow.matches;
    const modal = mobile && typeof drawer.showModal === 'function';
    document.documentElement.classList.toggle('sidebar-compact', !mobile && compact);
    toggle.hidden = mobile;
    toggle.title = compact ? 'Expand sidebar' : 'Collapse sidebar';
    toggle.setAttribute('aria-label', toggle.title);
    toggle.setAttribute('aria-expanded', String(!compact));
    open.hidden = close.hidden = !modal;
    if (modal) {
      drawer.append(sidebar);
    } else if (drawer.contains(sidebar)) {
      if (drawer.open) drawer.close();
      drawer.after(sidebar);
    }
  }

  toggle.addEventListener('click', () => {
    compact = !compact;
    update();
    try {
      localStorage.setItem(key, String(compact));
    } catch {
      // The preference remains in memory.
    }
  });
  open.addEventListener('click', () => {
    drawer.showModal();
    open.setAttribute('aria-expanded', 'true');
    close.focus();
  });
  close.addEventListener('click', () => drawer.close());
  drawer.addEventListener('click', event => {
    if (event.target === drawer && event.clientX >= drawer.getBoundingClientRect().right) drawer.close();
  });
  drawer.addEventListener('close', () => {
    open.setAttribute('aria-expanded', 'false');
    if (!open.hidden) open.focus();
  });
  narrow.addEventListener('change', update);
  update();
})();
