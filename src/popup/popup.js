// Who Sent It - toolbar popup: settings and a link to the analyzer page.
(function (NS) {
  'use strict';
  const $ = id => document.getElementById(id);
  function paint() {
    document.documentElement.lang = NS.i18n.lang;
    for (const n of document.querySelectorAll('[data-t]')) n.textContent = NS.i18n.t(n.getAttribute('data-t'));
  }
  // One option per language, each written in its own language.
  for (const [code, name] of Object.entries(NS.i18n.NAMES)) {
    const o = document.createElement('option');
    o.value = code; o.textContent = name;
    $('lang').appendChild(o);
  }
  chrome.storage.local.get({ auto: true, lang: 'auto' }, s => {
    NS.i18n.setLang(s.lang);
    $('auto').checked = !!s.auto;
    $('lang').value = s.lang;
    paint();
  });
  $('auto').addEventListener('change', e => chrome.storage.local.set({ auto: e.target.checked }));
  $('lang').addEventListener('change', e => {
    chrome.storage.local.set({ lang: e.target.value });
    NS.i18n.setLang(e.target.value);
    paint();
  });
  $('analyzer').addEventListener('click', () => {
    chrome.tabs.create({ url: chrome.runtime.getURL('analyzer/analyzer.html') });
    window.close();
  });
})(globalThis.WhoSentIt = globalThis.WhoSentIt || {});
