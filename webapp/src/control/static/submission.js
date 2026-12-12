'use strict';

// Keep the submitter enabled: several forms depend on its name and value.
document.addEventListener('submit', event => {
  const button = event.submitter;
  if (!button || event.defaultPrevented || event.target.method !== 'post') return;
  button.setAttribute('aria-busy', 'true');
  // Downloads and interrupted requests can leave the current document open.
  window.setTimeout(() => button.removeAttribute('aria-busy'), 3000);
});

window.addEventListener('pageshow', () => {
  document.querySelectorAll('button[aria-busy]').forEach(button => button.removeAttribute('aria-busy'));
});
