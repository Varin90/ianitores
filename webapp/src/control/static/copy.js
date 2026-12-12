'use strict';

// Only enhance explicitly marked public values, never arbitrary code or files.
for (const value of document.querySelectorAll('[data-copy]')) {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'copy-button';
  button.textContent = 'Copy';
  button.setAttribute('aria-label', `Copy ${value.dataset.copy}`);
  const result = document.createElement('span');
  result.className = 'copy-result';
  result.setAttribute('role', 'status');
  value.after(button, result);
  let clear;
  button.addEventListener('click', async () => {
    clearTimeout(clear);
    result.textContent = '';
    try {
      await navigator.clipboard.writeText(value.textContent);
      result.textContent = 'Copied';
      clear = setTimeout(() => { result.textContent = ''; }, 3000);
    } catch {
      const range = document.createRange();
      range.selectNodeContents(value);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      result.textContent = 'Copy failed. Use your device’s Copy command on the selected text.';
    }
  });
}
