// The language the visitor codes in: picked in the opening or in any group of tabs, it is kept (in this browser only)
// and followed by every other group, on every page of the site; ?lang=python in the address chooses it, so a page
// can be shared as one sees it. In the scene, its lantern shines more. Without script the tabs work on their own.
'use strict';

(function () {
  const KEY = 'lantern-sdk-language';
  const radios = Array.from(document.querySelectorAll('.tabs > input[data-lang]'));
  const picks = Array.from(document.querySelectorAll('[data-pick]'));
  const lanterns = document.querySelectorAll('[data-lantern]');
  const known = (language) => radios.some((radio) => radio.dataset.lang === language);
  let chosen = '';

  const light = (language) => { for (const one of lanterns) one.classList.toggle('lit', one.dataset.lantern === language); };

  function pick(language, remember) {
    chosen = language;
    for (const radio of radios) if (radio.dataset.lang === language) radio.checked = true;
    for (const link of picks) {
      if (link.dataset.pick === language) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    }
    light(language);
    if (!remember) return;
    window.borealeCount?.('sdk', language);
    try { localStorage.setItem(KEY, language); } catch (e) { /* kept for this page only */ }
    const url = new URL(location.href);
    url.searchParams.set('lang', language);
    history.replaceState(history.state, '', url);
  }

  for (const radio of radios) {
    radio.addEventListener('change', () => {
      // The groups above change height too: what was pressed stays under the finger.
      const before = radio.getBoundingClientRect().top;
      pick(radio.dataset.lang, true);
      window.scrollBy({ top: radio.getBoundingClientRect().top - before, behavior: 'instant' });
    });
  }
  for (const link of picks) {
    link.addEventListener('click', () => pick(link.dataset.pick, true));
    link.addEventListener('pointerenter', () => light(link.dataset.pick));
    link.addEventListener('pointerleave', () => light(chosen));
  }

  const asked = new URL(location.href).searchParams.get('lang') || '';
  let stored = '';
  try { stored = localStorage.getItem(KEY) || ''; } catch (e) { stored = ''; }
  if (known(asked)) pick(asked, false);
  else if (known(stored)) pick(stored, false);
})();
