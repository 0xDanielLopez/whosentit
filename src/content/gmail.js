// Who Sent It - Gmail integration.
// Adds a "Headers" button next to the sender of each open message. The headers come from
// Gmail itself (the same data as "Show original"), with a same-origin request and the
// session Gmail already has. Nothing is sent anywhere else.
(function (NS) {
  'use strict';
  if (window.top !== window || NS.gmailLoaded) return;
  NS.gmailLoaded = true;

  const { t, setLang } = NS.i18n;
  const ui = NS.ui;
  const MAX_BYTES = 256 * 1024; // headers above this size are not read (and are reported as cut)
  const CONCURRENCY = 2;
  const TIMEOUT_MS = 15000;
  const CACHE_MAX = 100;

  let settings = { auto: true, lang: 'auto' };
  const states = new WeakMap(); // message element -> state
  const live = new Set(); // states with a button in the page, to repaint on settings changes
  const cache = new Map(); // message id -> Promise<result>

  // ---------- reading the original message ----------

  function accountPath() {
    const m = /^\/mail\/u\/\d+\//.exec(location.pathname);
    return m ? m[0] : '/mail/u/0/';
  }

  let ikCache = '';
  function ik() {
    if (ikCache) return ikCache;
    for (const s of document.scripts) {
      const m = /GM_ID_KEY\s*=\s*["']([0-9a-f]+)["']/.exec(s.textContent || '');
      if (m) { ikCache = m[1]; break; }
    }
    return ikCache;
  }

  // Reads the response only until the end of the header block, then cancels the download.
  async function fetchUntil(url, done) {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), TIMEOUT_MS);
    try {
      const res = await fetch(url, { credentials: 'same-origin', cache: 'no-store', signal: ctl.signal });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      let text = '';
      if (res.body && res.body.getReader) {
        const reader = res.body.getReader();
        const dec = new TextDecoder();
        for (;;) {
          const { done: end, value } = await reader.read();
          if (end) break;
          text += dec.decode(value, { stream: true });
          if (done(text) || text.length > MAX_BYTES) break;
        }
      } else {
        text = (await res.text()).slice(0, MAX_BYTES);
      }
      return text;
    } catch (e) {
      throw ctl.signal.aborted ? new Error('timeout') : e;
    } finally {
      clearTimeout(timer);
      try { ctl.abort(); } catch (e) { /* already finished */ }
    }
  }

  const headerEnd = s => /\r?\n\r?\n/.test(s);
  const looksLikeHeaders = s => /^[\x21-\x39\x3b-\x7e]+:/.test(s) && /^(received|from|date|delivered-to|return-path|message-id):/im.test(s);

  function decodeEntities(s) {
    return s.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'")
      .replace(/&#(\d+);/g, (m, n) => String.fromCodePoint(+n))
      .replace(/&#x([0-9a-f]+);/gi, (m, n) => String.fromCodePoint(parseInt(n, 16)))
      .replace(/&amp;/g, '&');
  }

  async function readHeaders(id) {
    const base = accountPath();
    // 1. The raw message, as "Download original" gives it.
    try {
      const raw = await fetchUntil(base + '?view=att&permmsgid=' + encodeURIComponent(id) + '&attid=0&disp=comp&safe=1&zw', headerEnd);
      if (looksLikeHeaders(raw)) return raw;
    } catch (e) { /* try "Show original" */ }
    // 2. The "Show original" page: the message is HTML-escaped inside <pre id="raw_message_text">.
    const key = ik();
    if (!key) throw new Error('no ik');
    const html = await fetchUntil(base + '?ik=' + key + '&view=om&permmsgid=' + encodeURIComponent(id), s => {
      const i = s.indexOf('raw_message_text');
      return i !== -1 && headerEnd(s.slice(i));
    });
    const m = /<pre[^>]*id="raw_message_text"[^>]*>([\s\S]*?)(?:<\/pre>|$)/.exec(html);
    if (!m) throw new Error('no source');
    const raw = decodeEntities(m[1]);
    if (!looksLikeHeaders(raw)) throw new Error('no headers');
    return raw;
  }

  // Small queue so that opening a long thread does not send many requests at once.
  let running = 0;
  const waiting = [];
  function limit(fn) {
    return new Promise((resolve, reject) => {
      const go = () => {
        running++;
        fn().then(resolve, reject).finally(() => {
          running--;
          if (waiting.length) waiting.shift()();
        });
      };
      if (running < CONCURRENCY) go(); else waiting.push(go);
    });
  }

  function analyzeMessage(id) {
    if (!cache.has(id)) {
      if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value);
      const p = limit(() => readHeaders(id)).then(raw => NS.analyze(raw, { source: 'provider', provider: 'google' }));
      p.catch(() => cache.delete(id)); // allow a retry after an error
      cache.set(id, p);
    }
    return cache.get(id);
  }

  // ---------- page integration ----------

  function messageId(adn) {
    const v = adn.getAttribute('data-message-id') || '';
    return v.replace(/^#/, '');
  }

  function shadowHost(tag, css) {
    const host = document.createElement(tag);
    host.setAttribute('data-whosentit', '');
    const root = host.attachShadow({ mode: 'open' });
    const style = document.createElement('style');
    style.textContent = css;
    root.appendChild(style);
    return { host, root };
  }

  function closePanel(st) {
    if (st.panelHost) { st.panelHost.remove(); st.panelHost = null; }
    st.btn.setAttribute('aria-expanded', 'false');
  }

  function showPanel(st, node) {
    closePanel(st);
    const { host, root } = shadowHost('div', ui.CSS);
    root.appendChild(node);
    const body = st.adn.querySelector('.ii.gt');
    const header = st.adn.querySelector('.gE');
    if (body && body.parentElement) body.parentElement.insertBefore(host, body);
    else if (header && header.parentElement) header.parentElement.insertBefore(host, header.nextSibling);
    else st.adn.appendChild(host);
    st.panelHost = host;
    st.btn.setAttribute('aria-expanded', 'true');
    const x = root.querySelector('.x');
    if (x) x.focus({ preventScroll: true });
  }

  function current(st) {
    return st.btnHost.isConnected && messageId(st.adn) === st.id;
  }

  async function run(st, open) {
    if (!st.result && !st.error) ui.setButton(st.btn, 'loading');
    try {
      const r = await analyzeMessage(st.id);
      if (!current(st)) return;
      st.result = r;
      st.error = null;
      ui.setButton(st.btn, 'result', r);
      if (open) showPanel(st, ui.panel(r, { sub: t('sub_gmail'), providerName: 'Gmail', onClose: () => closePanel(st) }));
    } catch (e) {
      if (!current(st)) return;
      st.error = e;
      ui.setButton(st.btn, 'error');
      if (open) showPanel(st, ui.errorPanel(t('err_fetch', { detail: String(e && e.message || e) }), { sub: t('sub_gmail'), onClose: () => closePanel(st) }));
    }
  }

  function attach(adn, h3) {
    const id = messageId(adn);
    if (!id) return;
    const { host, root } = shadowHost('span', ui.BTN_CSS);
    const btn = document.createElement('button');
    btn.type = 'button';
    root.appendChild(btn);
    ui.setButton(btn, 'idle');
    h3.appendChild(host);
    const st = { adn, id, btnHost: host, btn, panelHost: null, result: null, error: null };
    states.set(adn, st);
    live.add(st);
    btn.setAttribute('aria-expanded', 'false');
    btn.addEventListener('click', ev => {
      ev.preventDefault();
      ev.stopPropagation();
      if (st.panelHost && st.panelHost.isConnected) { closePanel(st); return; }
      run(st, true);
    });
    if (settings.auto) run(st, false);
  }

  function detach(st) {
    closePanel(st);
    st.btnHost.remove();
    live.delete(st);
  }

  function scan() {
    for (const st of live) if (!st.btnHost.isConnected) live.delete(st);
    for (const adn of document.querySelectorAll('div.adn[data-message-id]')) {
      const st = states.get(adn);
      if (st) {
        if (current(st)) continue;
        detach(st); // Gmail reused the node for another message
        states.delete(adn);
      }
      const h3 = adn.querySelector('h3.iw');
      if (h3 && !h3.querySelector('[data-whosentit]')) attach(adn, h3);
    }
  }

  let timer = 0;
  function schedule() {
    if (timer) return;
    timer = setTimeout(() => { timer = 0; scan(); }, 250);
  }

  function repaint(st) {
    if (st.error) ui.setButton(st.btn, 'error');
    else if (st.result) ui.setButton(st.btn, 'result', st.result);
    else ui.setButton(st.btn, 'idle');
    if (st.panelHost && st.panelHost.isConnected) run(st, true);
  }

  function applySettings(s) {
    const wasAuto = settings.auto;
    settings = Object.assign(settings, s);
    setLang(settings.lang);
    for (const st of live) {
      if (!current(st)) continue;
      if ('lang' in s) repaint(st);
      if (settings.auto && !wasAuto && !st.result && !st.error) run(st, false);
    }
  }

  function start() {
    new MutationObserver(schedule).observe(document.body, { childList: true, subtree: true });
    schedule();
  }

  try {
    chrome.storage.local.get({ auto: true, lang: 'auto' }, s => {
      applySettings(s || {});
      start();
    });
    chrome.storage.onChanged.addListener(changes => {
      const s = {};
      for (const k of Object.keys(changes)) s[k] = changes[k].newValue;
      applySettings(s);
    });
  } catch (e) {
    applySettings({});
    start();
  }
})(globalThis.WhoSentIt = globalThis.WhoSentIt || {});
