// Who Sent It - header analysis: what the receiving provider reported, the path of the
// message and the signs that something does not add up. It never re-verifies anything:
// it reads what the receiving server wrote and compares fields with each other.
(function (NS) {
  'use strict';
  const P = NS.parse;
  const D = NS.domains;

  // Receiving providers whose own headers we can recognise.
  // authserv: authserv-id of their Authentication-Results; host: their MTA host names.
  const PROFILES = [
    { id: 'google', name: 'Gmail', authserv: /^(mx\.google\.com|google\.com|gmail\.com)$/, host: /(^|\.)(google\.com|gmail\.com|googlemail\.com)$/ },
    { id: 'microsoft', name: 'Outlook / Microsoft 365', authserv: /(^|\.)(outlook\.com|microsoft\.com|office365\.com|hotmail\.com)$/, host: /(^|\.)(outlook\.com|office365\.com|microsoft\.com|hotmail\.com|exchangelabs\.com)$/, bareAuth: true,
      // Microsoft's own hops show no reverse DNS, only addresses from its IPv6 range, or the
      // loopback address when a server hands the email to its own mailbox store (outlook.com).
      internalIp: /^(2603:10[0-9a-f]{2}:|::1$)/i },
    { id: 'yahoo', name: 'Yahoo / AOL', authserv: /(^|\.)(yahoo\.com|yahoo\.net|yahoodns\.net|aol\.com)$/, host: /(^|\.)(yahoo\.com|yahoo\.net|yahoodns\.net|aol\.com)$/ },
    { id: 'apple', name: 'iCloud', authserv: /(^|\.)(icloud\.com|me\.com|apple\.com)$/, host: /(^|\.)(icloud\.com|me\.com|apple\.com)$/,
      // iCloud writes one Authentication-Results per method, each with its own authserv-id.
      perMethod: { 'dmarc.icloud.com': 'dmarc', 'dkim-verifier.icloud.com': 'dkim', 'spf.icloud.com': 'spf' } },
    { id: 'proton', name: 'Proton Mail', authserv: /(^|\.)(protonmail\.ch|proton\.me|protonmail\.com)$/, host: /(^|\.)(protonmail\.ch|proton\.me|protonmail\.com)$/ },
    { id: 'fastmail', name: 'Fastmail', authserv: /(^|\.)(messagingengine\.com|fastmail\.com)$/, host: /(^|\.)(messagingengine\.com|fastmail\.com|nyi\.internal)$|^sloti\w+$/ },
    { id: 'zoho', name: 'Zoho Mail', authserv: /(^|\.)zoho(mail)?\.(com|eu|in|jp|com\.au|com\.cn)$/, host: /(^|\.)zoho(mail)?\.(com|eu|in|jp|com\.au|com\.cn)$/ },
    { id: 'gmx', name: 'GMX / WEB.DE / mail.com', authserv: /(^|\.)(gmx\.(net|com|de)|web\.de|mail\.com|kundenserver\.de)$/, host: /(^|\.)(gmx\.(net|com|de)|web\.de|mail\.com|kundenserver\.de)$/ },
    { id: 'yandex', name: 'Yandex Mail', authserv: /(^|\.)yandex\.(ru|net|com)$/, host: /(^|\.)yandex\.(ru|net|com)$/ },
  ];

  // DKIM-style tag list ("i=2; a=rsa-sha256; d=example.org; ..."): exact tag names, first one wins.
  function tagList(value) {
    const out = {};
    for (const part of String(value).slice(0, 4096).split(';')) {
      const eq = part.indexOf('=');
      if (eq === -1) continue;
      const name = part.slice(0, eq).trim().toLowerCase();
      if (name in out) out['#dup'] = '1';
      else out[name] = part.slice(eq + 1).replace(/\s+/g, '');
    }
    return out;
  }

  // Forwarding services whose ARC seal is taken at its word (organisational domains).
  const TRUSTED_SEALERS = new Set(['cloudflare-email.net', 'google.com', 'microsoft.com', 'outlook.com', 'icloud.com',
    'messagingengine.com', 'fastmail.com', 'yahoo.com', 'aol.com', 'zoho.com', 'zohomail.com', 'protonmail.ch', 'proton.me',
    'improvmx.com', 'forwardemail.net', 'simplelogin.co', 'duck.com', 'mailbox.org', 'posteo.de', 'gmx.net', 'web.de', 'groups.io']);
  // Product names that look like domains.
  const PRODUCT_NAMES = new Set(['asp.net', 'vb.net', 'ado.net', 'dot.net', 'node.js', 'vue.js', 'next.js', 'three.js']);
  const STRICT_POLICIES = ['reject', 'quarantine'];
  const MS_STRICT_ACTIONS = ['reject', 'oreject', 'quarantine', 'oquarantine'];

  function isIp(h) {
    return /^[0-9.]+$/.test(h) || /^[0-9a-f:]+$/i.test(h) && h.indexOf(':') !== -1;
  }

  function profileForHost(host) {
    host = String(host || '').toLowerCase();
    return PROFILES.find(p => p.host.test(host)) || null;
  }

  function addrDomain(addr) {
    return P.domainOf(addr || '');
  }

  // Finds the receiving provider and the part of the header stack that it wrote.
  // Fields above the first Received written by somebody else belong to the receiver.
  function receiverRegion(fields, forcedProfile) {
    const rec = [];
    fields.forEach((f, i) => { if (f.lname === 'received') rec.push({ i, r: P.parseReceived(f.value) }); });
    let profile = forcedProfile || null;
    if (!profile) {
      for (const x of rec) {
        const p = profileForHost(x.r.byHost);
        if (p) { profile = p; break; }
        if (x.r.byHost && !isIp(x.r.byHost) && x.r.fromHost) break; // an external host first: unknown receiver
      }
    }
    let boundary = fields.length;
    let ingress = null;
    if (profile) {
      // The ingress hop is the first one (from the top) where the provider received the
      // email from a host that is not its own. Everything below the next Received header
      // was written before the email reached the provider, so the sender controls it.
      // A hop is the provider's own only when the part the provider wrote says so: the
      // reverse DNS it looked up, or an address in its range. The HELO name ("from x") is
      // chosen by whoever connects, so it is never trusted.
      const internal = r => (!!r.fromRdns && profile.host.test(r.fromRdns)) ||
        (!!profile.internalIp && !!r.fromTcpIp && profile.internalIp.test(r.fromTcpIp));
      const k = rec.findIndex(x => profile.host.test(x.r.byHost.toLowerCase()) && (x.r.fromHost || x.r.fromIp) && !internal(x.r));
      if (k !== -1) {
        ingress = rec[k];
        boundary = k + 1 < rec.length ? rec[k + 1].i : fields.length;
      } else {
        // No external hop (for example an email between two accounts of the same provider).
        for (const x of rec) {
          const by = x.r.byHost.toLowerCase();
          if (!by || isIp(by) || profile.host.test(by) || /^(localhost|127\.0\.0\.1)$/.test(by)) {
            if (profile.host.test(by)) ingress = x;
            continue;
          }
          boundary = x.i;
          break;
        }
      }
    } else {
      // Unknown receiver: the first hop with a "from" clause is the entry point.
      const withFrom = rec.filter(x => x.r.fromHost || x.r.fromIp);
      if (withFrom.length) {
        ingress = withFrom[0];
        boundary = withFrom.length > 1 ? withFrom[1].i : fields.length;
      }
    }
    return { profile, boundary, ingress, received: rec };
  }

  function pickAuth(fields, region) {
    const profile = region.profile;
    const inside = [];
    const outsideClaims = [];
    let anyAr = false;
    fields.forEach((f, i) => {
      if (f.lname !== 'authentication-results') return;
      anyAr = true;
      const ar = P.parseAuthResults(f.value, false);
      const id = ar.authservId;
      const matches = profile ? (id ? profile.authserv.test(id) : !!profile.bareAuth) : true;
      if (i < region.boundary && matches) inside.push(ar);
      else if (profile && i >= region.boundary && id && profile.authserv.test(id)) outsideClaims.push(ar);
    });
    // Use the provider's topmost header only. Another header lower down with the same
    // authserv-id was there before the provider wrote its own (a forward, or a forgery),
    // so its results are never mixed in, not even for methods the provider left out.
    let used = [];
    if (profile && profile.perMethod) {
      // The provider's own group is at the top; a repeated authserv-id marks the start of
      // headers that were already in the email.
      const seen = new Set();
      for (const ar of inside) {
        const id = ar.authservId.toLowerCase();
        if (seen.has(id)) break;
        seen.add(id);
        const method = profile.perMethod[id];
        if (method) used.push({ authservId: id, results: ar.results.filter(r => r.method === method) });
      }
    } else if (inside.length) {
      used = [inside[0]];
    }
    const ignored = profile && profile.perMethod ? inside.length - used.length : Math.max(0, inside.length - 1);
    const topmost = method => {
      for (const ar of used) {
        const r = ar.results.filter(x => x.method === method);
        if (r.length) return { results: r, ar };
      }
      return null;
    };
    const spf = topmost('spf');
    const dkim = topmost('dkim');
    const dmarc = topmost('dmarc');
    const compauth = topmost('compauth');
    const arc = topmost('arc');
    return {
      anyAr,
      used: used.length > 0,
      authservId: used.length ? used[0].authservId : '',
      spf: spf ? spf.results[0] : null,
      dkim: dkim ? dkim.results : [],
      dmarc: dmarc ? dmarc.results[0] : null,
      compauth: compauth ? compauth.results[0] : null,
      arc: arc ? arc.results[0] : null,
      outsideClaims: outsideClaims.length + Math.max(0, ignored),
    };
  }

  function sendingIp(fields, region, auth) {
    for (let i = 0; i < Math.min(region.boundary, fields.length); i++) {
      if (fields[i].lname === 'received-spf') {
        const s = P.parseReceivedSpf(fields[i].value);
        if (s.props['client-ip']) return s.props['client-ip'];
      }
    }
    const spfComment = auth.spf ? auth.spf.comment : '';
    const m = /designates\s+([0-9a-f:.]+)\s+as/i.exec(spfComment) || /sender IP is\s+([0-9a-f:.]+)/i.exec(spfComment);
    if (m) return m[1];
    if (auth.spf && auth.spf.props['smtp.remote-ip']) return auth.spf.props['smtp.remote-ip'];
    if (region.ingress && region.ingress.r.fromIp) return region.ingress.r.fromIp;
    return '';
  }

  function msVerdict(fields, region) {
    const f = fields.slice(0, region.boundary).find(x => x.lname === 'x-forefront-antispam-report');
    if (!f) return null;
    const cat = /(?:^|;)\s*CAT:([A-Z]+)/i.exec(f.value);
    const sfv = /(?:^|;)\s*SFV:([A-Z]+)/i.exec(f.value);
    return { cat: cat ? cat[1].toUpperCase() : '', sfv: sfv ? sfv[1].toUpperCase() : '' };
  }

  function analyze(raw, options) {
    options = options || {};
    const parsed = P.splitHeaders(raw);
    const fields = parsed.fields;
    const forced = options.provider ? PROFILES.find(p => p.id === options.provider) : null;
    let region = receiverRegion(fields, forced);
    // A forced provider that left no trace in the stack: fall back to detection.
    if (forced && !region.received.some(x => forced.host.test(x.r.byHost))) region = receiverRegion(fields, null);
    const auth = pickAuth(fields, region);
    const findings = [];
    const add = (id, severity, params) => findings.push({ id, severity, params: params || {} });

    // ---- identity fields ----
    const fromFields = P.all(fields, 'from');
    const fromList = fromFields.length ? P.parseAddressList(fromFields[0].value) : [];
    const from = fromList[0] || { name: '', address: '', domain: '' };
    const fromDomain = from.domain;
    // Checks run on the start and the end of a very long name (that is what a mail
    // program shows); the length itself is reported below.
    const shortName = from.name.length > 400 ? from.name.slice(0, 200) + ' ' + from.name.slice(-200) : from.name;
    const replyTo = P.all(fields, 'reply-to').flatMap(f => P.parseAddressList(f.value));
    const senderF = P.first(fields, 'sender');
    const sender = senderF ? P.parseAddressList(senderF.value)[0] || null : null;
    const rpF = P.first(fields, 'return-path');
    const returnPath = rpF ? (P.parseAddressList(rpF.value)[0] || { address: rpF.value.replace(/[<>\s]/g, '') }).address : '';
    const msgIdF = P.first(fields, 'message-id');
    const dateF = P.first(fields, 'date');
    const subjectF = P.first(fields, 'subject');
    // Only the provider's own ARC result counts as a sign of a list or a forward: List-Id,
    // Sender or "via" in the name are written by the sender and can be forged.
    const listContext = !!(auth.arc && auth.arc.result === 'pass');

    // ---- authentication ----
    const spfDomain = auth.spf ? (addrDomain(auth.spf.props['smtp.mailfrom']) || auth.spf.props['smtp.mailfrom'] || auth.spf.props['smtp.helo'] || '') : '';
    const spfAligned = !!(auth.spf && auth.spf.result === 'pass' && D.sameOrg(spfDomain, fromDomain));
    const dkimSigs = auth.dkim.map(r => {
      const d = (r.props['header.d'] || addrDomain(r.props['header.i']) || '').toLowerCase();
      return { result: r.result, d, s: r.props['header.s'] || '', aligned: D.sameOrg(d, fromDomain) };
    });
    const dkimAligned = dkimSigs.some(s => s.result === 'pass' && s.aligned);
    const dm = auth.dmarc ? auth.dmarc.result : '';
    const dmarcDomain = auth.dmarc ? (auth.dmarc.props['header.from'] || fromDomain) : fromDomain;
    let policy = auth.dmarc ? (auth.dmarc.props['policy.dmarc'] || auth.dmarc.props['policy.dis'] || '') : '';
    const msAction = auth.dmarc ? (auth.dmarc.props.action || '').toLowerCase() : '';
    if (!policy && msAction) policy = msAction.replace(/^o/, '').replace(/^pct\./, '');
    const strictPolicy = STRICT_POLICIES.indexOf(policy) !== -1 || MS_STRICT_ACTIONS.indexOf(msAction) !== -1;
    const ca = auth.compauth ? auth.compauth.result : '';

    let state;
    if (!auth.used) state = 'unavailable';
    else if (dm === 'pass') state = 'pass';
    else if (dm === 'fail') state = 'fail';
    else if (spfAligned || dkimAligned) state = 'pass';
    else if (ca === 'pass') state = 'pass';
    else if (ca === 'fail') state = 'fail';
    else state = 'unaligned';

    let provenance;
    if (!auth.anyAr) provenance = 'none';
    else if (!region.profile) provenance = 'unattributed';
    else provenance = options.source === 'provider' ? 'provider' : 'consistent';

    // The domain the provider authenticated must be the one in the From we show.
    if (auth.dmarc && dmarcDomain && fromDomain && !D.sameOrg(dmarcDomain, fromDomain)) {
      add('from_auth_mismatch', 'danger', { authDomain: dmarcDomain, shown: fromDomain });
      if (state === 'pass') state = 'unaligned';
    }
    // Who sealed the forwarding chain. Gmail writes the instance it checked:
    // "arc=pass (i=2 ... dmarc=pass fromdomain=example.org)". Without it, the highest
    // ARC-Seal that is not the provider's own.
    let sealer = '', trustedForward = false;
    if (listContext) {
      const c = auth.arc.comment || '';
      const ci = /\bi=(\d+)/.exec(c);
      const want = ci ? +ci[1] : -1;
      let best = -1, bad = false;
      const seen = new Set();
      for (const f of P.all(fields, 'arc-seal')) {
        const tags = tagList(f.value);
        const i = /^\d{1,3}$/.test(tags.i || '') ? +tags.i : 0;
        const d = (tags.d || '').toLowerCase();
        // A repeated tag or a repeated instance number makes the chain unreadable.
        if (tags['#dup'] || seen.has(i)) bad = true;
        seen.add(i);
        if (!d) continue;
        if (want !== -1) { if (i === want) sealer = d; continue; }
        if (region.profile && region.profile.host.test(d)) continue;
        if (i > best) { best = i; sealer = d; }
      }
      if (bad) sealer = '';
      // An unknown sealer can write any result; a known forwarding service writes what it saw.
      const cdm = /\bdmarc=(\w+)/.exec(c);
      const cfd = /\bfromdomain=([^\s;)]+)/.exec(c);
      trustedForward = !!(sealer && TRUSTED_SEALERS.has(D.orgDomain(sealer)) && cdm && cdm[1].toLowerCase() === 'pass' &&
        cfd && fromDomain && D.sameOrg(cfd[1].toLowerCase(), fromDomain));
    }
    if (dm === 'fail') {
      // ARC can be sealed by anyone: on its own it lowers danger to a warning, never further.
      if (trustedForward) add('dmarc_fail_forward', 'info', { domain: dmarcDomain, sealer });
      else if (listContext) add('dmarc_fail_list', 'warn', { domain: dmarcDomain, sealer: sealer || '?' });
      else if (strictPolicy) add('dmarc_fail_policy', 'danger', { domain: dmarcDomain, policy: (policy || msAction).toUpperCase() });
      else add('dmarc_fail', 'warn', { domain: dmarcDomain });
    } else if (ca === 'fail' && state === 'fail') {
      add('ms_compauth_fail', 'warn', { reason: auth.compauth.props.reason || '' });
    } else if (state === 'unaligned' && fromDomain) {
      if (trustedForward) add('dmarc_fail_forward', 'info', { domain: fromDomain, sealer });
      else add(listContext ? 'not_aligned_list' : 'not_aligned', 'warn', { domain: fromDomain, sealer: sealer || '?' });
    }
    if (!auth.anyAr) {
      add(region.received.length ? 'no_auth' : 'no_auth_own', 'info', {});
    } else if (provenance === 'unattributed') {
      add('unattributed', 'info', {});
    }
    if (auth.outsideClaims) add('extra_ar', 'info', { provider: region.profile.name, count: auth.outsideClaims });
    if (region.profile && region.profile.id === 'microsoft') {
      const v = msVerdict(fields, region);
      if (v && ['PHSH', 'HPHSH', 'SPOOF', 'MALW', 'GIMP', 'UIMP', 'DIMP', 'FTBP'].indexOf(v.cat) !== -1) add('ms_verdict', 'warn', { cat: v.cat });
    }

    // ---- From and display name ----
    const weakAuth = (state === 'fail' || state === 'unaligned') && !listContext;
    if (!fromFields.length || !from.address) add('from_missing', 'warn', {});
    if (fromFields.length > 1) add('from_duplicate', 'danger', { count: fromFields.length });
    else if (fromList.length > 1) add('from_multiple', 'warn', { count: fromList.length });
    if (from.name.length > 400) add('display_name_long', 'warn', { length: from.name.length });
    if (shortName && fromDomain) {
      const shown = P.ADDR_RE.exec(shortName);
      if (shown && !D.sameOrg(P.domainOf(shown[0]), fromDomain)) {
        add('display_name_address', weakAuth ? 'danger' : 'warn', { shown: shown[0], real: from.address });
      } else if (!shown) {
        const dn = /(?:^|[\s"'(<])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,})(?=$|[\s"')>:,])/i.exec(shortName);
        if (dn) {
          const cand = dn[1].toLowerCase();
          // Same name on a large-market country domain (Amazon.com from amazon.es).
          const fromOrg = D.orgDomain(fromDomain);
          const own = cand.split('.')[0] === fromOrg.split('.')[0] && !!NS.brands && NS.brands.isCountryEnding(fromOrg);
          if (D.knownTld(cand) && !own && !PRODUCT_NAMES.has(cand) && !D.sameOrg(cand, fromDomain)) add('display_name_domain', weakAuth ? 'danger' : 'warn', { shown: cand, real: fromDomain });
        }
      }
    }
    const brand = NS.brands && !findings.some(f => f.id === 'display_name_address' || f.id === 'display_name_domain')
      ? NS.brands.brandMismatch(shortName, fromDomain) : '';
    if (brand) add('brand_mismatch', weakAuth ? 'danger' : 'warn', { brand, domain: fromDomain });
    if (fromDomain) {
      const la = D.lookalike(fromDomain);
      if (la.mixed) add('from_mixed_script', 'warn', { unicode: la.unicode });
      else if (la.confusable) add('from_confusable', 'warn', { unicode: la.unicode });
      else if (la.idn) add('from_idn', 'info', { unicode: la.unicode });
    }

    // ---- Reply-To and Sender ----
    const seenReply = new Set();
    for (const r of replyTo) {
      if (!r.domain || !fromDomain || D.sameOrg(r.domain, fromDomain) || seenReply.has(r.address)) continue;
      seenReply.add(r.address);
      if (D.isFreeMail(r.domain) && !D.isFreeMail(fromDomain)) add('reply_to_freemail', 'warn', { address: r.address });
      else add('reply_to_other', 'info', { address: r.address });
    }
    if (sender && sender.domain && fromDomain && !D.sameOrg(sender.domain, fromDomain)) add('sender_other', 'info', { address: sender.address });

    // ---- dates and ids ----
    const date = dateF ? P.parseDate(dateF.value) : null;
    const ingressDate = region.ingress ? region.ingress.r.date : null;
    if (!dateF) add('date_missing', 'warn', {});
    else if (date !== null && ingressDate !== null) {
      const diffH = (date - ingressDate) / 3600000;
      if (diffH > 24) add('date_future', 'warn', { hours: Math.round(diffH) });
      else if (diffH < -24 * 7) add('date_old', 'info', { days: Math.round(-diffH / 24) });
    }
    if (!msgIdF) add('msgid_missing', 'info', {});
    const longField = fields.find(f => f.size > 32768);
    if (longField) add('header_too_long', 'warn', { name: longField.name.slice(0, 60), kb: Math.round(longField.size / 1024) });

    // ---- path (sender first) ----
    const hops = region.received.slice().reverse().map(x => ({
      fromHost: x.r.fromHost, fromIp: x.r.fromIp, byHost: x.r.byHost, with: x.r.with,
      date: x.r.date, dateRaw: x.r.dateRaw, delay: null,
    }));
    let prev = null;
    for (const h of hops) {
      if (h.date !== null && prev !== null) h.delay = Math.round((h.date - prev) / 1000);
      if (h.date !== null) prev = h.date;
    }

    const order = { danger: 0, warn: 1, info: 2 };
    findings.sort((a, b) => order[a.severity] - order[b.severity]);
    const serious = findings.filter(f => f.severity !== 'info').length;
    let level;
    if (findings.some(f => f.severity === 'danger')) level = 'danger';
    else if (serious) level = 'warn';
    else if (state === 'pass' && (provenance === 'provider' || provenance === 'consistent')) level = 'ok';
    else level = 'neutral';

    return {
      level,
      count: serious,
      provider: region.profile ? { id: region.profile.id, name: region.profile.name } : null,
      provenance,
      auth: {
        state, authservId: auth.authservId,
        spf: auth.spf ? { result: auth.spf.result, domain: spfDomain, aligned: spfAligned } : null,
        dkim: dkimSigs,
        dmarc: auth.dmarc ? { result: dm, domain: dmarcDomain, policy: (policy || '').toUpperCase() } : null,
        compauth: auth.compauth ? { result: ca, reason: auth.compauth.props.reason || '' } : null,
        arc: auth.arc ? { result: auth.arc.result } : null,
      },
      from: { name: from.name, address: from.address, domain: fromDomain, unicode: fromDomain ? D.toUnicode(fromDomain) : '' },
      replyTo: replyTo.map(r => r.address),
      sender: sender ? sender.address : '',
      returnPath,
      sendingIp: sendingIp(fields, region, auth),
      messageId: msgIdF ? msgIdF.value : '',
      date: dateF ? dateF.value : '',
      subject: subjectF ? P.decodeWords(subjectF.value) : '',
      listContext: !!listContext,
      hops,
      findings,
      headerText: parsed.text,
      headerCount: fields.length,
    };
  }

  NS.analyze = analyze;
  NS.PROFILES = PROFILES;
})(globalThis.WhoSentIt = globalThis.WhoSentIt || {});
