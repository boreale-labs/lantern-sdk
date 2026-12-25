// "Watch it run right here" on the home page: the button loads the page's playground (assets/sdk-playground.js: the
// SDK's own TypeScript client and server, built by tools/build_playground.mjs) the first time it is pressed, runs its
// four calls against a made-up library in this page, and shows under each call what went over the in-page connection
// and what came back. Nothing leaves the page. Without script the calls are there to read.
'use strict';

(function () {
  const root = document.getElementById('try');
  if (!root) return;
  const T = root.dataset;
  const button = root.querySelector('.try-run');
  const state = root.querySelector('.try-state');
  const outs = root.querySelectorAll('.try-out');
  const bundle = new URL('sdk-playground.js', document.currentScript.src).href;
  const run = button.textContent;

  const el = (tag, cls, text) => {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = text;
    return node;
  };

  let loading;
  const load = () => loading || (loading = new Promise((ok, fail) => {
    const script = document.createElement('script');
    script.src = bundle;
    script.onload = () => ok(window.lanternPlayground);
    script.onerror = () => { loading = undefined; fail(new Error('load')); };
    document.head.append(script);
  }));

  function show(step, out) {
    const wire = el('ul', 'try-wire');
    for (const r of step.requests) {
      const item = el('li');
      item.append(el('code', null, `${r.method} ${r.path}`), el('span', null, String(r.status)));
      wire.append(item);
    }
    const requests = el('div');
    requests.append(el('h4', null, T.requests), wire);
    const pre = el('pre'); pre.tabIndex = 0;
    pre.append(el('code', null, JSON.stringify(step.result, null, 2)));
    const result = el('div');
    result.append(el('h4', null, T.result), pre);
    out.replaceChildren(requests, result);
    out.hidden = false;
  }

  let ran = false;
  button.addEventListener('click', async () => {
    button.setAttribute('aria-disabled', 'true'); state.textContent = T.running;
    try {
      const steps = await (await load()).run();
      steps.forEach((step, i) => show(step, outs[i]));
      ran = true; state.textContent = '';
      window.borealeCount?.('run', 'playground');
    } catch (e) {
      state.textContent = T.error;
      window.borealeCount?.('run', 'playground failed');
    }
    button.removeAttribute('aria-disabled'); button.textContent = ran ? T.again : run;
  });
  root.classList.add('can-run');
})();
