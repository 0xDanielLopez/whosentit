// Who Sent It - header parsing (RFC 5322, RFC 2047, RFC 8601).
// Plain script: works as a content script, in extension pages and in Node tests.
// Every value parsed here comes from the email, so it is attacker-controlled text.
(function (NS) {
  'use strict';

  const MAX_HEADER_BYTES = 512 * 1024;

  // ---------- header block ----------

  // Returns the header block (text before the first empty line).
  function headerBlock(raw) {
    let text = String(raw || '').replace(/\r\n?/g, '\n');
    if (text.length > MAX_HEADER_BYTES) text = text.slice(0, MAX_HEADER_BYTES);
    text = text.replace(/^\uFEFF/, '').replace(/^\s*\n/, '');
    // mbox separator line ("From sender date") is not a header.
    if (/^From [^\n]*\n/.test(text) && !/^From:/.test(text)) text = text.slice(text.indexOf('\n') + 1);
    const end = text.search(/\n[ \t]*\n/);
    return end === -1 ? text : text.slice(0, end);
  }

  // Splits a header block into ordered fields. Keeps the raw text of each field.
  function splitHeaders(raw) {
    const block = headerBlock(raw);
    const fields = [];
    let malformed = 0;
    for (const line of block.split('\n')) {
      if (/^[ \t]/.test(line) && fields.length) {
        const f = fields[fields.length - 1];
        f.raw += '\n' + line;
        f.value += line;
        continue;
      }
      const m = /^([!-9;-~]+)[ \t]*:(.*)$/.exec(line);
      if (m) fields.push({ name: m[1], lname: m[1].toLowerCase(), value: m[2], raw: line });
      else if (line.trim()) malformed++;
    }
    // Bounded parsing: a field longer than this is cut for the checks and marked, and the
    // analysis reports it (no mail program needs a header that long).
    for (const f of fields) {
      f.size = f.value.length;
      f.value = f.value.slice(0, 32768).replace(/\s+/g, ' ').trim();
    }
    return { fields, malformed, text: block };
  }

  function all(fields, name) {
    const l = name.toLowerCase();
    return fields.filter(f => f.lname === l);
  }
  function first(fields, name) {
    const l = name.toLowerCase();
    return fields.find(f => f.lname === l) || null;
  }

  // ---------- RFC 2047 encoded words ----------

  function decodeBytes(bytes, charset) {
    try {
      return new TextDecoder(charset || 'utf-8', { fatal: false }).decode(bytes);
    } catch (e) {
      return new TextDecoder('utf-8').decode(bytes);
    }
  }

  function decodeWord(charset, enc, text) {
    charset = charset.replace(/\*.*$/, ''); // RFC 2231 language tag
    let bytes;
    if (enc.toUpperCase() === 'B') {
      let bin;
      try { bin = atob(text.replace(/[^A-Za-z0-9+/=]/g, '')); } catch (e) { return null; }
      bytes = Uint8Array.from(bin, c => c.charCodeAt(0));
    } else {
      const s = text.replace(/_/g, ' ');
      const out = [];
      for (let i = 0; i < s.length; i++) {
        if (s[i] === '=' && /^[0-9A-Fa-f]{2}$/.test(s.slice(i + 1, i + 3))) {
          out.push(parseInt(s.slice(i + 1, i + 3), 16));
          i += 2;
        } else out.push(s.charCodeAt(i) & 0xff);
      }
      bytes = Uint8Array.from(out);
    }
    return decodeBytes(bytes, charset);
  }

  function decodeWords(s) {
    if (!s || s.indexOf('=?') === -1) return s || '';
    // Whitespace between two encoded words is dropped (RFC 2047 6.2).
    const joined = s.replace(/(\?=)\s+(=\?)/g, '$1$2');
    return joined.replace(/=\?([^?\s]+)\?([BbQq])\?([^?\s]*)\?=/g, (m, cs, enc, text) => {
      const d = decodeWord(cs, enc, text);
      return d === null ? m : d;
    });
  }

  // ---------- comments and quoted strings ----------

  // Splits text into segments outside comments, and collects comment texts.
  // Handles nested comments and quoted strings with escapes.
  function stripComments(s) {
    let out = '';
    const comments = [];
    let depth = 0, inQuote = false, cur = '';
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (c === '\\' && i + 1 < s.length) {
        if (depth) cur += s[i + 1]; else out += c + s[i + 1];
        i++;
        continue;
      }
      if (!depth && c === '"') { inQuote = !inQuote; out += c; continue; }
      if (!inQuote && c === '(') {
        if (depth) cur += c;
        depth++;
        continue;
      }
      if (!inQuote && c === ')' && depth) {
        depth--;
        if (depth) cur += c;
        else { comments.push(cur.trim()); cur = ''; out += ' '; }
        continue;
      }
      if (depth) cur += c; else out += c;
    }
    if (depth && cur) comments.push(cur.trim());
    return { text: out, comments };
  }

  // Splits on a separator that is outside quotes, comments and angle brackets.
  function splitTop(s, sep) {
    const parts = [];
    let depth = 0, inQuote = false, angle = 0, cur = '';
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (c === '\\' && i + 1 < s.length) { cur += c + s[i + 1]; i++; continue; }
      if (!depth && c === '"') inQuote = !inQuote;
      else if (!inQuote && c === '(') depth++;
      else if (!inQuote && c === ')' && depth) depth--;
      else if (!inQuote && !depth && c === '<') angle++;
      else if (!inQuote && !depth && c === '>' && angle) angle--;
      if (c === sep && !inQuote && !depth && !angle) { parts.push(cur); cur = ''; continue; }
      cur += c;
    }
    parts.push(cur);
    return parts;
  }

  function unquote(s) {
    s = s.trim();
    if (s.length >= 2 && s[0] === '"' && s[s.length - 1] === '"') {
      s = s.slice(1, -1).replace(/\\(.)/g, '$1');
    }
    return s;
  }

  // ---------- addresses ----------

  const ADDR_RE = /[A-Z0-9._%+'=&!#$*/?^`{|}~-]+@[A-Z0-9.-]+\.[A-Z0-9-]{2,}/i;

  function domainOf(address) {
    const at = String(address || '').lastIndexOf('@');
    if (at === -1) return '';
    return address.slice(at + 1).replace(/[>\].\s]+$/, '').toLowerCase();
  }

  function parseMailbox(part) {
    part = part.trim();
    if (!part) return null;
    // Comments go first: "<...>" inside a comment is not the address (RFC 5322 3.4).
    const sc = stripComments(part);
    const text = sc.text;
    let lt = -1, gt = -1, inQuote = false;
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (c === '\\') { i++; continue; }
      if (c === '"') inQuote = !inQuote;
      else if (!inQuote && c === '<') { lt = i; gt = -1; }
      else if (!inQuote && c === '>' && lt !== -1 && gt === -1) gt = i;
    }
    let name = '', address = '';
    if (lt !== -1 && gt > lt) {
      address = text.slice(lt + 1, gt).trim();
      name = unquote(text.slice(0, lt)) || sc.comments.join(' ');
    } else {
      address = text.trim();
      name = sc.comments.join(' ');
    }
    address = address.replace(/^mailto:/i, '').replace(/\s+/g, '');
    // Obsolete route syntax: <@route:user@domain>
    if (address.indexOf(':') !== -1 && address[0] === '@') address = address.slice(address.indexOf(':') + 1);
    name = decodeWords(name).replace(/\s+/g, ' ').trim();
    return { name, address, domain: domainOf(address) };
  }

  function parseAddressList(value) {
    const out = [];
    if (!value) return out;
    for (let part of splitTop(value, ',')) {
      // Group: "undisclosed-recipients:;" or "Team: a@b, c@d;"
      const colon = splitTop(part, ':');
      if (colon.length > 1 && part.indexOf('<') === -1 && !/@/.test(colon[0])) {
        part = colon.slice(1).join(':').replace(/;\s*$/, '');
      }
      part = part.replace(/;\s*$/, '');
      const mb = parseMailbox(part);
      if (mb && (mb.address || mb.name)) out.push(mb);
    }
    return out;
  }

  // ---------- dates ----------

  const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };
  const ZONES = { UT: 0, UTC: 0, GMT: 0, Z: 0, EST: -300, EDT: -240, CST: -360, CDT: -300, MST: -420, MDT: -360, PST: -480, PDT: -420 };

  // Parses an RFC 5322 date (and common variants). Returns epoch ms or null.
  function parseDate(s) {
    if (!s) return null;
    const text = stripComments(String(s)).text.replace(/,/g, ' ').replace(/\s+/g, ' ').trim();
    const m = /(\d{1,2})\s+([A-Za-z]{3})[a-z]*\.?\s+(\d{2,4})\s+(\d{1,2}):(\d{2})(?::(\d{2})(?:[.,]\d+)?)?\s*([+-]\d{4}|[A-Za-z]{1,5})?/.exec(text);
    let year, month, day, hh, mm, ss, zone;
    if (m) {
      day = +m[1]; month = MONTHS[m[2].toLowerCase()]; year = +m[3];
      hh = +m[4]; mm = +m[5]; ss = m[6] ? +m[6] : 0; zone = m[7];
    } else {
      // ISO-like fallback: 2026-12-17 09:12:03 +0000 or 2026-12-17T09:12:03Z
      const iso = /(\d{4})-(\d{1,2})-(\d{1,2})[T\s](\d{1,2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?\s*([+-]\d{2}:?\d{2}|Z|[A-Za-z]{1,5})?/.exec(text);
      if (!iso) return null;
      year = +iso[1]; month = +iso[2] - 1; day = +iso[3];
      hh = +iso[4]; mm = +iso[5]; ss = iso[6] ? +iso[6] : 0; zone = iso[7] ? iso[7].replace(':', '') : '';
    }
    if (month === undefined || month < 0 || month > 11 || day < 1 || day > 31 || hh > 23 || mm > 59 || ss > 60) return null;
    if (year < 50) year += 2000; else if (year < 1000) year += 1900;
    let offsetMin = 0;
    if (zone) {
      if (/^[+-]\d{4}$/.test(zone)) {
        const sign = zone[0] === '-' ? -1 : 1;
        offsetMin = sign * (+zone.slice(1, 3) * 60 + +zone.slice(3, 5));
      } else if (Object.prototype.hasOwnProperty.call(ZONES, zone.toUpperCase())) {
        offsetMin = ZONES[zone.toUpperCase()];
      } // military and unknown zones: treated as UTC (RFC 5322 4.3)
    }
    const t = Date.UTC(year, month, day, hh, mm, ss) - offsetMin * 60000;
    return Number.isFinite(t) ? t : null;
  }

  // ---------- Received ----------

  const IPV4 = /\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/;
  const IPV6 = /(?:IPv6:)?((?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:%\w+)?|(?:[0-9a-f]{0,4}:){2,6}(?:\d{1,3}\.){3}\d{1,3})/i;
  const KEYWORDS = ['from', 'by', 'via', 'with', 'id', 'for'];

  function findIp(text) {
    if (!text) return '';
    const bracket = /\[([^\]]+)\]/g;
    let m;
    while ((m = bracket.exec(text))) {
      const inner = m[1].replace(/^IPv6:/i, '').trim();
      if (IPV4.test(inner) && IPV4.exec(inner)[0] === inner) return inner;
      if (/^[0-9a-f:.%]+$/i.test(inner) && inner.indexOf(':') !== -1) return inner.toLowerCase();
    }
    const v4 = IPV4.exec(text);
    if (v4) return v4[0];
    const v6 = IPV6.exec(text);
    if (v6 && v6[1].split(':').length > 2) return v6[1].toLowerCase();
    return '';
  }

  function isIpLiteral(s) {
    s = String(s || '').replace(/^\[|\]$/g, '').replace(/^IPv6:/i, '');
    return (IPV4.test(s) && IPV4.exec(s)[0] === s) || (/^[0-9a-f:.%]+$/i.test(s) && s.indexOf(':') !== -1);
  }

  function parseReceived(value) {
    const res = { fromHost: '', fromIp: '', fromTcpIp: '', fromRdns: '', byHost: '', with: '', id: '', for: '', date: null, dateRaw: '', raw: value };
    const semi = value.lastIndexOf(';');
    let body = value;
    if (semi !== -1) {
      const tail = value.slice(semi + 1).trim();
      const t = parseDate(tail);
      if (t !== null) { res.date = t; res.dateRaw = tail; body = value.slice(0, semi); }
    }
    if (res.date === null) {
      const wd = /(Mon|Tue|Wed|Thu|Fri|Sat|Sun)[a-z]*,?\s+\d{1,2}\s+[A-Za-z]{3}.*$/i.exec(value);
      if (wd && parseDate(wd[0]) !== null) {
        res.date = parseDate(wd[0]);
        res.dateRaw = wd[0].trim();
        body = value.slice(0, wd.index);
      }
    }
    // Mask comments so keywords inside them ("(qmail 123 invoked by uid 1001)") are not read.
    const masked = [];
    let depth = 0, inQuote = false, plain = '';
    for (let i = 0; i < body.length; i++) {
      const c = body[i];
      if (c === '"' && !depth) inQuote = !inQuote;
      if (!inQuote && c === '(') depth++;
      plain += depth || inQuote ? ' ' : c;
      if (!inQuote && c === ')' && depth) depth--;
      masked.push(depth > 0);
    }
    const tokens = [];
    const re = /\S+/g;
    let m;
    while ((m = re.exec(plain))) tokens.push({ word: m[0], index: m.index });
    const positions = {};
    tokens.forEach((tk, i) => {
      const w = tk.word.toLowerCase();
      if (KEYWORDS.indexOf(w) !== -1 && !(w in positions)) positions[w] = i;
    });
    const order = Object.keys(positions).sort((a, b) => positions[a] - positions[b]);
    const clauseText = key => {
      const i = order.indexOf(key);
      const start = tokens[positions[key]].index + tokens[positions[key]].word.length;
      const end = i + 1 < order.length ? tokens[positions[order[i + 1]]].index : body.length;
      return body.slice(start, end);
    };
    const firstWord = s => (stripComments(s).text.trim().split(/\s+/)[0] || '').replace(/[;,]$/, '');
    if ('from' in positions) {
      const ft = clauseText('from').trim();
      // "from HELO (rdns [ip])": the HELO token is whatever the client claimed; the
      // part after it is written by the receiving server (reverse DNS and peer address).
      const sp = ft.search(/\s/);
      const helo = sp === -1 ? ft : ft.slice(0, sp);
      const seen = sp === -1 ? '' : ft.slice(sp);
      res.fromHost = helo.replace(/^\[|\]$/g, '').replace(/[;,]$/, '');
      res.fromTcpIp = findIp(seen);
      const rd = /^\s*\(\s*([A-Za-z0-9.-]+\.[A-Za-z]{2,})\.?\s*\[/.exec(seen);
      if (rd) res.fromRdns = rd[1].toLowerCase();
      res.fromIp = res.fromTcpIp || (isIpLiteral(res.fromHost) ? res.fromHost.replace(/^IPv6:/i, '') : '');
    }
    if ('by' in positions) res.byHost = firstWord(clauseText('by')).replace(/^\[|\]$/g, '');
    if ('with' in positions) res.with = firstWord(clauseText('with'));
    if ('id' in positions) res.id = firstWord(clauseText('id'));
    if ('for' in positions) res.for = firstWord(clauseText('for')).replace(/^<|>$/g, '');
    return res;
  }

  // ---------- Authentication-Results (RFC 8601) ----------

  function parseResultSegment(seg) {
    const sc = stripComments(seg);
    const text = sc.text.trim();
    if (!text) return null;
    const m = /^([A-Za-z][\w.-]*)\s*=\s*("?)([^\s"]*)\2(.*)$/.exec(text);
    if (!m) {
      if (/^none$/i.test(text)) return { method: 'none', result: 'none', props: {}, comment: sc.comments.join('; ') };
      return null;
    }
    const r = { method: m[1].toLowerCase(), result: m[3].toLowerCase(), props: {}, comment: sc.comments.join('; ') };
    const rest = m[4];
    const kv = /([A-Za-z][\w.-]{0,63})\s*=\s*("((?:[^"\\]|\\.){0,1024})"|[^\s;]{1,1024})/g;
    let p;
    while ((p = kv.exec(rest))) {
      const key = p[1].toLowerCase();
      const val = p[3] !== undefined ? p[3].replace(/\\(.)/g, '$1') : p[2];
      if (!(key in r.props)) r.props[key] = val;
    }
    // Policy written inside a comment: "dmarc=pass (p=NONE sp=NONE dis=NONE)" or "dmarc=fail(p=reject)".
    const pol = /\bp=([a-z]+)/i.exec(r.comment);
    if (pol && !r.props['policy.dmarc']) r.props['policy.dmarc'] = pol[1].toLowerCase();
    const dis = /\bdis=([a-z]+)/i.exec(r.comment);
    if (dis) r.props['policy.dis'] = dis[1].toLowerCase();
    return r;
  }

  function parseAuthResults(value, isArc) {
    const parts = splitTop(value, ';').map(s => s.trim());
    const out = { instance: null, authservId: '', version: '', results: [], raw: value };
    if (isArc && /^i\s*=\s*\d+$/i.test(stripComments(parts[0]).text.trim())) {
      out.instance = +stripComments(parts.shift()).text.replace(/\D/g, '');
    }
    const head = stripComments(parts[0] || '').text.trim();
    // Microsoft writes results without an authserv-id: the first part already holds "spf=...".
    if (head && !/=/.test(head)) {
      const bits = head.split(/\s+/);
      out.authservId = bits[0].toLowerCase();
      out.version = bits[1] || '';
      parts.shift();
    }
    for (const seg of parts) {
      const r = parseResultSegment(seg);
      if (r) out.results.push(r);
    }
    return out;
  }

  // Received-SPF: pass (comment) client-ip=1.2.3.4; envelope-from=a@b; ...
  function parseReceivedSpf(value) {
    const sc = stripComments(value);
    const m = /^\s*([A-Za-z]+)/.exec(sc.text);
    const props = {};
    const kv = /([A-Za-z][\w-]{0,63})\s*=\s*("([^"]{0,1024})"|[^\s;]{1,1024})/g;
    let p;
    while ((p = kv.exec(sc.text))) props[p[1].toLowerCase()] = p[3] !== undefined ? p[3] : p[2];
    return { result: m ? m[1].toLowerCase() : '', props, comment: sc.comments.join('; ') };
  }

  NS.parse = {
    headerBlock, splitHeaders, all, first, decodeWords, parseAddressList, parseMailbox,
    parseDate, parseReceived, parseAuthResults, parseReceivedSpf, stripComments, splitTop,
    findIp, domainOf, ADDR_RE,
  };
})(globalThis.WhoSentIt = globalThis.WhoSentIt || {});
