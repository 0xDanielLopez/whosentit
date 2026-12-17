// Who Sent It - the headers panel and the button states.
// Builds DOM nodes with createElement and textContent only: every value comes from the email.
(function (NS) {
  'use strict';
  const t = (k, p) => NS.i18n.t(k, p);
  const MAX_VALUE = 400;

  const CSS = `
:host{all:initial}
*{box-sizing:border-box}
.wsi{font:14px/1.45 Roboto,"Google Sans",Arial,sans-serif;color:#1f1f1f;background:#f8f9fa;border:1px solid #dadce0;border-radius:10px;padding:12px 16px 14px;margin:10px 0 12px;max-width:980px;text-align:left}
.ph{display:flex;align-items:baseline;gap:10px;flex-wrap:wrap}
.ph b{font-size:14px;font-weight:700}
.ph small{color:#5f6368;font-size:12px}
.x{margin-left:auto;border:0;background:none;color:#5f6368;font-size:15px;cursor:pointer;padding:2px 6px;border-radius:6px}
.x:hover,.x:focus-visible{background:#e8eaed}
.chips{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0 6px}
.chip{font-size:13px;font-weight:500;border-radius:999px;padding:3px 10px;background:#eef0f2;color:#3c4043;overflow-wrap:anywhere}
.chip.ok{background:#e6f4ea;color:#137333}
.chip.warn{background:#fef3d6;color:#7a4a00}
.chip.bad{background:#fce8e6;color:#b3261e}
.res{font-size:12px;color:#5f6368;margin:0 0 12px}
.box{border-radius:8px;margin:0 0 14px;overflow:hidden;border:1px solid #dadce0;background:#fff}
.box.danger{border-color:#f2b8b5}.box.warn{border-color:#f3d48a}.box.ok{border-color:#b7dfc2}
.bh{font-weight:700;padding:8px 12px;font-size:14px;background:#eef0f2;color:#3c4043}
.danger .bh{background:#fce8e6;color:#b3261e}
.warn .bh{background:#fef3d6;color:#7a4a00}
.ok .bh{background:#e6f4ea;color:#137333;font-weight:500}
.al{display:flex;gap:10px;padding:8px 12px;border-top:1px solid #eef0f2;font-size:13.5px;align-items:baseline}
.al i{font-style:normal;flex:none;width:20px}
.al p{margin:0;overflow-wrap:anywhere}
.al small{display:block;color:#5f6368;font-size:12.5px}
.kv{display:grid;grid-template-columns:120px minmax(0,1fr);row-gap:6px;column-gap:12px;margin:0 0 12px}
.kv dt{font-weight:500}
.kv dd{margin:0;overflow-wrap:anywhere}
.hops b{display:block;margin:0 0 6px;font-weight:500}
.hops ol{margin:0 0 12px;padding-left:28px;font:12.5px/1.7 "Roboto Mono",Consolas,"Liberation Mono",monospace}
.hops li{overflow-wrap:anywhere}
.hops span{color:#5f6368}
.hops em{font-style:normal;color:#7a4a00}
.note{font-size:13px;color:#5f6368;margin:0 0 12px}
.copy{font:500 13px Roboto,Arial,sans-serif;border:1px solid #dadce0;background:#fff;color:#1f1f1f;border-radius:8px;padding:6px 12px;cursor:pointer}
.copy:hover,.copy:focus-visible{background:#f1f3f4}
.err{color:#b3261e;margin:8px 0 0}
`;

  const BTN_CSS = `
:host{all:initial;display:inline-block;vertical-align:middle;margin-left:8px}
button{font:500 13px/1.3 Roboto,"Google Sans",Arial,sans-serif;border:1px solid #dadce0;background:#fff;color:#3c4043;border-radius:999px;padding:3px 12px;cursor:pointer;white-space:nowrap}
button:hover,button:focus-visible{background:#f1f3f4}
button.ok{background:#e6f4ea;border-color:#b7dfc2;color:#137333}
button.warn{background:#fef3d6;border-color:#f3d48a;color:#7a4a00}
button.danger{background:#fce8e6;border-color:#f2b8b5;color:#b3261e}
button.loading{opacity:.7;cursor:progress}
`;

  function el(tag, attrs, kids) {
    const n = document.createElement(tag);
    if (attrs) for (const k of Object.keys(attrs)) {
      if (k === 'text') n.textContent = attrs[k];
      else if (k === 'class') n.className = attrs[k];
      else n.setAttribute(k, attrs[k]);
    }
    if (kids) for (const c of kids) if (c) n.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
    return n;
  }

  function clip(s) {
    s = String(s || '');
    return s.length > MAX_VALUE ? s.slice(0, MAX_VALUE) + '…' : s;
  }

  // A pass only turns green when it is for the domain in From (aligned); a pass for
  // another domain (an email service, a bounce domain) says nothing about the sender.
  function chipClass(method, result, aligned) {
    if (result === 'pass') return aligned === false ? '' : 'ok';
    if (result === 'fail') return method === 'dmarc' ? 'bad' : 'warn';
    if (result === 'softfail' || result === 'permerror' || result === 'temperror' || result === 'policy') return 'warn';
    return '';
  }

  function chips(r) {
    const a = r.auth;
    const out = [];
    if (a.spf) out.push(el('span', { class: 'chip ' + chipClass('spf', a.spf.result, a.spf.aligned), text: t('chip_spf', { result: a.spf.result, domain: a.spf.domain || '?' }) }));
    const dk = a.dkim.find(s => s.result === 'pass' && s.aligned) || a.dkim.find(s => s.result === 'pass') || a.dkim[0];
    if (dk) out.push(el('span', { class: 'chip ' + chipClass('dkim', dk.result, dk.aligned), text: dk.d ? t('chip_dkim', { result: dk.result, domain: dk.d }) : t('chip_dkim_none', { result: dk.result }) }));
    if (a.dmarc) {
      const txt = t('chip_dmarc', { result: a.dmarc.result, domain: a.dmarc.domain || '?' }) + (a.dmarc.policy ? t('chip_policy', { p: a.dmarc.policy }) : '');
      out.push(el('span', { class: 'chip ' + chipClass('dmarc', a.dmarc.result), text: txt }));
    }
    if (a.compauth) out.push(el('span', { class: 'chip ' + chipClass('compauth', a.compauth.result), text: t('chip_compauth', { result: a.compauth.result }) }));
    if (a.arc && a.arc.result !== 'none') out.push(el('span', { class: 'chip', text: t('chip_arc', { result: a.arc.result }) }));
    return out;
  }

  function resultLine(r) {
    if (r.provenance === 'none') return t('result_none');
    if (r.provenance === 'unattributed') return t('result_unattributed', { authserv: r.auth.authservId || '?' });
    if (r.auth.authservId) return t('result_from', { authserv: r.auth.authservId });
    return t('result_from_bare', { provider: r.provider ? r.provider.name : '?' });
  }

  const ICON = { danger: '⛔', warn: '⚠️', info: 'ℹ️' };

  function findingLine(f) {
    const title = t('f_' + f.id, f.params);
    const detail = t('f_' + f.id + '_d', f.params);
    const p = el('p', null, [title]);
    if (detail) p.appendChild(el('small', { text: detail }));
    return el('div', { class: 'al' }, [el('i', { text: ICON[f.severity], 'aria-hidden': 'true' }), p]);
  }

  function summaryBox(r) {
    const box = el('div', { class: 'box ' + r.level, role: r.level === 'danger' || r.level === 'warn' ? 'alert' : 'status' });
    let head;
    if (r.level === 'danger' || r.level === 'warn') {
      head = ICON[r.level] + ' ' + (r.count === 1 ? t('head_danger_one') : t('head_danger_other', { n: r.count }));
    } else if (r.level === 'ok') {
      head = '✓ ' + t('head_ok', { domain: (r.auth.dmarc && r.auth.dmarc.domain) || r.from.domain || '?' });
    } else {
      head = t('head_neutral');
    }
    box.appendChild(el('div', { class: 'bh', text: head }));
    for (const f of r.findings) box.appendChild(findingLine(f));
    return box;
  }

  function fmtDelay(s) {
    const a = Math.abs(s);
    const v = a < 120 ? a + ' s' : a < 7200 ? Math.round(a / 60) + ' min' : Math.round(a / 3600) + ' h';
    return (s < 0 ? '−' : '+') + v;
  }

  function hopsBlock(r, providerName) {
    const wrap = el('div', { class: 'hops' });
    wrap.appendChild(el('b', { text: t('hops', { provider: providerName || t('hops_you') }) }));
    if (!r.hops.length) {
      wrap.appendChild(el('p', { class: 'note', text: t('hops_none') }));
      return wrap;
    }
    const ol = el('ol');
    const MAX_HOPS = 60;
    for (const h of r.hops.slice(0, MAX_HOPS)) {
      let src = h.fromHost || '?';
      if (h.fromIp && h.fromIp !== h.fromHost) src += ' [' + h.fromIp + ']';
      const li = el('li', null, [clip(src + ' → ' + (h.byHost || '?')) + ' ']);
      if (h.dateRaw) li.appendChild(el('span', { text: clip(h.dateRaw) }));
      if (h.delay !== null && Math.abs(h.delay) >= 60) li.appendChild(el('em', { text: ' ' + t('delay', { t: fmtDelay(h.delay) }) }));
      ol.appendChild(li);
    }
    wrap.appendChild(ol);
    if (r.hops.length > MAX_HOPS) wrap.appendChild(el('p', { class: 'note', text: '… +' + (r.hops.length - MAX_HOPS) }));
    return wrap;
  }

  function rows(r) {
    const dl = el('dl', { class: 'kv' });
    const add = (k, v) => { if (v) { dl.appendChild(el('dt', { text: k })); dl.appendChild(el('dd', { text: clip(v) })); } };
    const from = r.from.name ? r.from.name + ' <' + r.from.address + '>' : r.from.address;
    add(t('row_from'), from + (r.from.unicode && r.from.unicode !== r.from.domain ? '  (' + r.from.unicode + ')' : ''));
    add(t('row_replyto'), r.replyTo.join(', '));
    add(t('row_sender'), r.sender);
    add(t('row_returnpath'), r.returnPath);
    add(t('row_ip'), r.sendingIp);
    add(t('row_msgid'), r.messageId);
    add(t('row_date'), r.date);
    return dl;
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (e) {
      try {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand('copy');
        ta.remove();
        return ok;
      } catch (e2) {
        return false;
      }
    }
  }

  // Returns the panel element. opts: {sub, providerName, onClose}
  function panel(r, opts) {
    opts = opts || {};
    const root = el('section', { class: 'wsi', 'aria-label': t('panel') });
    const x = el('button', { class: 'x', type: 'button', 'aria-label': t('close'), title: t('close'), text: '✕' });
    x.addEventListener('click', () => opts.onClose && opts.onClose());
    root.appendChild(el('div', { class: 'ph' }, [el('b', { text: '🔍 ' + t('panel') }), el('small', { text: opts.sub || '' }), opts.onClose ? x : null]));
    const c = chips(r);
    if (c.length) root.appendChild(el('div', { class: 'chips' }, c));
    root.appendChild(el('p', { class: 'res', text: resultLine(r) }));
    root.appendChild(summaryBox(r));
    root.appendChild(rows(r));
    root.appendChild(hopsBlock(r, opts.providerName || (r.provider && r.provider.name)));
    const copy = el('button', { class: 'copy', type: 'button', text: '📋 ' + t('copy') });
    copy.addEventListener('click', async () => {
      const ok = await copyText(r.headerText);
      copy.textContent = ok ? '✓ ' + t('copied') : t('copy_failed');
      setTimeout(() => { copy.textContent = '📋 ' + t('copy'); }, 2000);
    });
    root.appendChild(copy);
    return root;
  }

  function errorPanel(message, opts) {
    opts = opts || {};
    const root = el('section', { class: 'wsi', 'aria-label': t('panel') });
    const x = el('button', { class: 'x', type: 'button', 'aria-label': t('close'), text: '✕' });
    x.addEventListener('click', () => opts.onClose && opts.onClose());
    root.appendChild(el('div', { class: 'ph' }, [el('b', { text: '🔍 ' + t('panel') }), el('small', { text: opts.sub || '' }), opts.onClose ? x : null]));
    root.appendChild(el('p', { class: 'err', text: message }));
    return root;
  }

  // Button text, colour and tooltip for a state: idle, loading, error or an analysis result.
  // Icon in its own span, hidden from screen readers; the label and the state are text.
  function label(btn, icon, text) {
    btn.textContent = '';
    btn.appendChild(el('span', { 'aria-hidden': 'true', text: icon + ' ' }));
    btn.appendChild(document.createTextNode(text));
  }

  function setButton(btn, state, r) {
    btn.className = '';
    btn.removeAttribute('aria-busy');
    if (state === 'loading') {
      btn.className = 'loading';
      btn.setAttribute('aria-busy', 'true');
      label(btn, '…', t('btn'));
      btn.title = t('btn_loading');
      return;
    }
    if (state === 'error') {
      label(btn, '🔍', t('btn'));
      btn.title = t('btn_error');
      return;
    }
    if (state === 'result' && r) {
      if (r.level === 'danger' || r.level === 'warn') {
        btn.className = r.level;
        label(btn, r.level === 'danger' ? '⛔' : '⚠️', t('btn') + ' · ' + r.count);
        btn.title = t('btn_warn');
        return;
      }
      if (r.level === 'ok') {
        btn.className = 'ok';
        label(btn, '✓', t('btn'));
        btn.title = t('btn_ok');
        return;
      }
      label(btn, '🔍', t('btn'));
      btn.title = t('btn_neutral');
      return;
    }
    label(btn, '🔍', t('btn'));
    btn.title = t('btn_title');
  }

  NS.ui = { CSS, BTN_CSS, el, panel, errorPanel, setButton };
})(globalThis.WhoSentIt = globalThis.WhoSentIt || {});
