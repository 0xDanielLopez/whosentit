// Who Sent It - domain helpers: punycode, organisational domain (Public Suffix List),
// free-mail providers and look-alike characters. No network access.
(function (NS) {
  'use strict';

  // ---------- punycode (RFC 3492), decode only ----------

  const BASE = 36, TMIN = 1, TMAX = 26, SKEW = 38, DAMP = 700;

  function adapt(delta, numPoints, firstTime) {
    let k = 0;
    delta = firstTime ? Math.floor(delta / DAMP) : delta >> 1;
    delta += Math.floor(delta / numPoints);
    while (delta > ((BASE - TMIN) * TMAX) >> 1) {
      delta = Math.floor(delta / (BASE - TMIN));
      k += BASE;
    }
    return Math.floor(k + ((BASE - TMIN + 1) * delta) / (delta + SKEW));
  }

  function digitOf(cp) {
    if (cp >= 48 && cp <= 57) return cp - 22; // 0-9 -> 26-35
    if (cp >= 65 && cp <= 90) return cp - 65; // A-Z
    if (cp >= 97 && cp <= 122) return cp - 97; // a-z
    return BASE;
  }

  function punyDecode(input) {
    const output = [];
    let n = 128, i = 0, bias = 72;
    let basic = input.lastIndexOf('-');
    if (basic < 0) basic = 0;
    for (let j = 0; j < basic; j++) {
      if (input.charCodeAt(j) >= 0x80) throw new Error('bad punycode');
      output.push(input.charCodeAt(j));
    }
    for (let idx = basic > 0 ? basic + 1 : 0; idx < input.length;) {
      const oldi = i;
      let w = 1;
      for (let k = BASE; ; k += BASE) {
        if (idx >= input.length) throw new Error('bad punycode');
        const digit = digitOf(input.charCodeAt(idx++));
        if (digit >= BASE) throw new Error('bad punycode');
        i += digit * w;
        const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
        if (digit < t) break;
        w *= BASE - t;
      }
      const out = output.length + 1;
      bias = adapt(i - oldi, out, oldi === 0);
      n += Math.floor(i / out);
      i %= out;
      if (n > 0x10ffff) throw new Error('bad punycode');
      output.splice(i++, 0, n);
    }
    return String.fromCodePoint(...output);
  }

  function toUnicode(domain) {
    return String(domain || '').toLowerCase().split('.').map(label => {
      if (label.startsWith('xn--')) {
        try { return punyDecode(label.slice(4)); } catch (e) { return label; }
      }
      return label;
    }).join('.');
  }

  // ---------- Public Suffix List ----------

  let psl = null;
  function loadPsl() {
    if (psl) return psl;
    psl = { rules: new Set(), wild: new Set(), except: new Set() };
    const text = NS.PSL_RULES || '';
    for (let line of text.split('\n')) {
      line = line.trim().toLowerCase();
      if (!line) continue;
      if (line.startsWith('!')) psl.except.add(line.slice(1));
      else if (line.startsWith('*.')) psl.wild.add(line.slice(2));
      else psl.rules.add(line);
    }
    return psl;
  }

  // Registrable ("organisational") domain, e.g. mail.news.example.co.uk -> example.co.uk.
  function orgDomain(domain) {
    let d = toUnicode(String(domain || '').trim().replace(/\.$/, ''));
    if (!d || d.indexOf('.') === -1) return d;
    if (/^[0-9.]+$/.test(d) || d.indexOf(':') !== -1) return d; // IP literal
    if (d.length > 253) return d; // not a valid host name; avoid long work on it
    const { rules, wild, except } = loadPsl();
    const labels = d.split('.');
    let suffixLen = 1; // default rule "*"
    // Suffixes from the longest to the shortest, built by index (no re-joining).
    const starts = [0];
    for (let j = 0; j < d.length; j++) if (d[j] === '.') starts.push(j + 1);
    for (let i = 0; i < labels.length; i++) {
      const cand = d.slice(starts[i]);
      const rest = i + 1 < labels.length ? d.slice(starts[i + 1]) : '';
      if (except.has(cand)) { suffixLen = labels.length - i - 1; break; }
      if (rules.has(cand) || (rest && wild.has(rest))) { suffixLen = labels.length - i; break; }
    }
    if (suffixLen >= labels.length) return d;
    return labels.slice(labels.length - suffixLen - 1).join('.');
  }

  // True when the last label is a real top-level domain in the Public Suffix List.
  function knownTld(domain) {
    const d = toUnicode(String(domain || '').trim().replace(/\.$/, ''));
    const tld = d.split('.').pop();
    const { rules, wild } = loadPsl();
    return !!tld && (rules.has(tld) || wild.has(tld));
  }

  function sameOrg(a, b) {
    if (!a || !b) return false;
    return orgDomain(a) === orgDomain(b);
  }

  // ---------- free-mail providers ----------

  const FREEMAIL = new Set([
    'gmail.com', 'googlemail.com', 'outlook.com', 'outlook.es', 'hotmail.com', 'hotmail.es', 'hotmail.co.uk',
    'hotmail.fr', 'hotmail.it', 'live.com', 'live.co.uk', 'live.fr', 'msn.com', 'yahoo.com', 'yahoo.es',
    'yahoo.co.uk', 'yahoo.fr', 'yahoo.de', 'yahoo.co.jp', 'ymail.com', 'rocketmail.com', 'aol.com', 'icloud.com',
    'me.com', 'mac.com', 'proton.me', 'protonmail.com', 'pm.me', 'gmx.com', 'gmx.net', 'gmx.de', 'gmx.es',
    'web.de', 'mail.com', 'yandex.com', 'yandex.ru', 'mail.ru', 'inbox.ru', 'list.ru', 'bk.ru', 'zoho.com',
    'zohomail.com', 'tutanota.com', 'tuta.io', 'tuta.com', 'qq.com', '163.com', '126.com', 'naver.com',
    'hey.com', 'fastmail.com', 'mail.ee', 'laposte.net', 'orange.fr', 'free.fr', 'libero.it', 'telefonica.net',
  ]);
  function isFreeMail(domain) {
    return FREEMAIL.has(String(domain || '').toLowerCase());
  }

  // ---------- scripts and look-alikes ----------

  const SCRIPTS = ['Latin', 'Cyrillic', 'Greek', 'Armenian', 'Georgian', 'Cherokee'];
  const SCRIPT_RE = SCRIPTS.map(s => [s, new RegExp('\\p{Script=' + s + '}', 'u')]);
  // Letters of other scripts that look like Latin letters.
  const CONFUSABLE = new Set(Array.from('аеорсухіјѕԁӏһԛԝοαρνυιօսոհզց'));

  function scriptsOf(label) {
    const found = new Set();
    for (const ch of label) {
      for (const [name, re] of SCRIPT_RE) {
        if (re.test(ch)) { found.add(name); break; }
      }
    }
    return found;
  }

  // Returns {idn, unicode, mixed, confusable} for a domain.
  function lookalike(domain) {
    const ascii = String(domain || '').toLowerCase();
    const unicode = toUnicode(ascii);
    const res = { idn: /(^|\.)xn--/.test(ascii) || /[^\x00-\x7f]/.test(ascii), unicode, mixed: false, confusable: false };
    if (!res.idn) return res;
    for (const label of unicode.split('.')) {
      const sc = scriptsOf(label);
      if (sc.size > 1) res.mixed = true;
      const letters = Array.from(label).filter(ch => /\p{L}/u.test(ch));
      if (letters.length && !sc.has('Latin') && letters.every(ch => CONFUSABLE.has(ch))) res.confusable = true;
    }
    return res;
  }

  NS.domains = { toUnicode, punyDecode, orgDomain, sameOrg, knownTld, isFreeMail, lookalike };
})(globalThis.WhoSentIt = globalThis.WhoSentIt || {});
