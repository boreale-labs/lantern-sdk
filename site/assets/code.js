// The copy buttons of the code blocks (tools/build_site.py, code_block()), shown only where there is script: the
// block's text goes to the clipboard. The texts are the page's catalog's (data-* attributes of this script's tag).
'use strict';

(function () {
  const T = document.currentScript.dataset;
  const buttons = document.querySelectorAll('.code-copy');
  if (!buttons.length) return;
  document.documentElement.classList.add('can-copy');

  const live = document.createElement('p');
  live.className = 'sr'; live.setAttribute('role', 'status');
  document.body.appendChild(live);
  const say = (text) => { live.textContent = ''; setTimeout(() => { live.textContent = text; }, 30); };

  const textOf = (code) => code.textContent.replace(/\n+$/, '');

  for (const button of buttons) {
    const label = button.querySelector('span');
    const copy = label.textContent;
    let back;
    button.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(textOf(button.closest('.code').querySelector('code')));
      } catch (e) {
        say(T.failed);
        return;
      }
      // Umami counts that a block was copied, never what it held (the privacy text on boreale.dev)
      try { if (window.umami && typeof window.umami.track === 'function') window.umami.track('copy'); } catch (e) { /* counting never breaks the page */ }
      button.dataset.done = ''; label.textContent = T.copied;
      clearTimeout(back);
      back = setTimeout(() => { delete button.dataset.done; label.textContent = copy; }, 1600);
      say(T.copied);
    });
  }
})();
