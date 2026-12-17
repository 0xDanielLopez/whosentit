// Who Sent It - analyzer page: paste headers or open an .eml file. Works for any provider.
(function (NS) {
  'use strict';
  const $ = id => document.getElementById(id);
  const t = (k, p) => NS.i18n.t(k, p);
  const MAX_FILE = 1024 * 1024; // the headers are at the start; the rest is not read
  let host = null;

  function paint() {
    document.documentElement.lang = NS.i18n.lang;
    document.title = t('an_title');
    for (const n of document.querySelectorAll('[data-t]')) n.textContent = t(n.getAttribute('data-t'));
  }

  function show(raw) {
    $('msg').textContent = '';
    if (host) { host.remove(); host = null; }
    const r = NS.analyze(raw, { source: 'pasted' });
    if (!r.headerCount) { $('msg').textContent = t('an_empty'); return; }
    host = document.createElement('div');
    const root = host.attachShadow({ mode: 'open' });
    const style = document.createElement('style');
    style.textContent = NS.ui.CSS;
    root.appendChild(style);
    const sub = r.provider ? t('sub_pasted') + ' · ' + r.provider.name : t('sub_pasted');
    root.appendChild(NS.ui.panel(r, { sub, onClose: () => { host.remove(); host = null; } }));
    $('out').appendChild(host);
    host.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  async function readFile(file) {
    $('file').value = ''; // the same file can be opened again
    if (!file) return;
    let text = '';
    try { text = await file.slice(0, MAX_FILE).text(); } catch (e) { $('msg').textContent = t('an_empty'); return; }
    $('raw').value = text.slice(0, 200000);
    show(text);
  }

  function init(s) {
    NS.i18n.setLang(s.lang);
    paint();
    $('go').addEventListener('click', () => show($('raw').value));
    $('clear').addEventListener('click', () => { $('raw').value = ''; $('file').value = ''; $('msg').textContent = ''; if (host) { host.remove(); host = null; } $('raw').focus(); });
    $('file').addEventListener('change', e => readFile(e.target.files[0]));
    // A file dropped anywhere on the page is read; the browser never opens it.
    const ta = $('raw');
    document.addEventListener('dragover', e => { e.preventDefault(); ta.classList.add('drag'); });
    document.addEventListener('dragleave', e => { if (!e.relatedTarget) ta.classList.remove('drag'); });
    document.addEventListener('drop', e => {
      ta.classList.remove('drag');
      if (e.dataTransfer && e.dataTransfer.files.length) { e.preventDefault(); readFile(e.dataTransfer.files[0]); }
    });
  }

  try { chrome.storage.local.get({ lang: 'auto' }, init); } catch (e) { init({ lang: 'auto' }); }
})(globalThis.WhoSentIt = globalThis.WhoSentIt || {});
