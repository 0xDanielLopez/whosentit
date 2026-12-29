import { test } from 'node:test';
import assert from 'node:assert/strict';
import { WS, fixture } from './load.mjs';

// Builds a Gmail-style header stack. All names and addresses are synthetic.
function gmail(o = {}) {
  const from = o.from ?? 'Alice <alice@example.org>';
  const ar = o.ar ?? 'dkim=pass header.i=@example.org header.s=s1 header.b=abc; spf=pass (google.com: domain of bounce@example.org designates 192.0.2.10 as permitted sender) smtp.mailfrom=bounce@example.org; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=example.org';
  const lines = [
    'Delivered-To: reader@example.net',
    'Received: by 2002:a05:6a10:8c4e:b0:64d:af8b:c010 with SMTP id fb14csp1;',
    '        Thu, 17 Dec 2026 01:12:04 -0800 (PST)',
    'X-Received: by 2002:a05:6214:2b0a::1 with SMTP id jx10mr1; Thu, 17 Dec 2026 01:12:04 -0800 (PST)',
    'Return-Path: <' + (o.returnPath ?? 'bounce@example.org') + '>',
    'Received: from mail.example.org (mail.example.org. [192.0.2.10])',
    '        by mx.google.com with ESMTPS id y12si1 for <reader@example.net>',
    '        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);',
    '        ' + (o.ingressDate ?? 'Thu, 17 Dec 2026 09:12:03 +0000'),
    'Received-SPF: pass (google.com: domain of bounce@example.org designates 192.0.2.10 as permitted sender) client-ip=192.0.2.10;',
    ...(ar === null ? [] : ['Authentication-Results: mx.google.com;', '       ' + ar]),
    'Received: from app01.internal (app01.internal [10.0.0.5])',
    '\tby mail.example.org (Postfix) with ESMTP id 4dXyZ; Thu, 17 Dec 2026 09:12:01 +0000 (UTC)',
    ...(o.below || []),
    ...(o.date === null ? [] : ['Date: ' + (o.date ?? 'Thu, 17 Dec 2026 09:12:00 +0000')]),
    ...(Array.isArray(from) ? from.map(f => 'From: ' + f) : ['From: ' + from]),
    ...(o.extra || []),
    'To: reader@example.net',
    ...(o.msgid === null ? [] : ['Message-ID: ' + (o.msgid ?? '<abc123@example.org>')]),
    'Subject: Test message',
    '',
    'Body.',
  ];
  return lines.join('\r\n');
}

const run = (raw, opts = { source: 'provider', provider: 'google' }) => WS.analyze(raw, opts);
const ids = r => r.findings.map(f => f.id + ':' + f.severity);

test('legit Gmail message from the fixture is green with no findings', () => {
  const r = run(fixture('gmail-legit.eml'));
  assert.equal(r.level, 'ok');
  assert.deepEqual(r.findings, []);
  assert.equal(r.provider.id, 'google');
  assert.equal(r.auth.authservId, 'mx.google.com');
  assert.equal(r.sendingIp, '2001:db8:2d0:201::1:81');
  assert.equal(r.hops.length, 4);
  assert.equal(r.hops[0].fromHost, 'app-backend-7d9f');
  assert.equal(r.hops[3].fromHost, '');
  assert.equal(r.auth.dmarc.policy, 'NONE');
});

test('legit synthetic message is green', () => {
  const r = run(gmail());
  assert.equal(r.level, 'ok');
  assert.deepEqual(ids(r), []);
  assert.equal(r.auth.state, 'pass');
  assert.equal(r.auth.spf.aligned, true);
  assert.equal(r.auth.dkim[0].aligned, true);
});

test('DMARC fail with p=REJECT is danger', () => {
  const r = run(gmail({ ar: 'dkim=none; spf=fail smtp.mailfrom=bad.example; dmarc=fail (p=REJECT sp=REJECT dis=REJECT) header.from=example.org' }));
  assert.equal(r.level, 'danger');
  assert.deepEqual(ids(r), ['dmarc_fail_policy:danger']);
  assert.equal(r.findings[0].params.policy, 'REJECT');
});

test('DMARC fail with p=NONE is a warning', () => {
  const r = run(gmail({ ar: 'spf=softfail smtp.mailfrom=bad.example; dmarc=fail (p=NONE sp=NONE dis=NONE) header.from=example.org' }));
  assert.equal(r.level, 'warn');
  assert.deepEqual(ids(r), ['dmarc_fail:warn']);
});

test('a List-Id, Sender or "via" written by the sender does not soften a DMARC fail', () => {
  const r = run(gmail({
    from: 'CEO via Board <ceo@example.org>',
    ar: 'dkim=fail header.i=@example.org; spf=pass smtp.mailfrom=lists.example.com; dmarc=fail (p=QUARANTINE) header.from=example.org',
    extra: ['List-Id: <team.lists.example.com>', 'Sender: list@lists.example.com', 'List-Unsubscribe: <mailto:u@lists.example.com>'],
  }));
  assert.ok(ids(r).includes('dmarc_fail_policy:danger'));
  assert.equal(r.level, 'danger');
});

test("the provider's ARC pass lowers a DMARC fail to a warning, never further, and names the sealer", () => {
  const strict = run(gmail({
    ar: 'arc=pass (i=1 spf=pass spfdomain=example.org dkim=pass dkdomain=example.org dmarc=pass fromdomain=example.org); spf=fail smtp.mailfrom=forwarder.example; dmarc=fail (p=REJECT) header.from=example.org',
    below: ['ARC-Seal: i=1; a=rsa-sha256; t=1; cv=none; d=forwarder.example; s=arc; b=xyz'],
  }));
  assert.deepEqual(ids(strict), ['dmarc_fail_list:warn']);
  assert.equal(strict.findings[0].params.sealer, 'forwarder.example');
  const loose = run(gmail({ ar: 'arc=pass (i=1); spf=fail smtp.mailfrom=forwarder.example; dmarc=fail (p=NONE) header.from=example.org' }));
  assert.deepEqual(ids(loose), ['dmarc_fail_list:warn']);
  assert.equal(loose.level, 'warn');
});

test('nothing aligned and no DMARC result is a warning', () => {
  const r = run(gmail({ ar: 'dkim=pass header.i=@esp.example header.s=x; spf=pass smtp.mailfrom=bounces.esp.example' }));
  assert.equal(r.auth.state, 'unaligned');
  assert.deepEqual(ids(r), ['not_aligned:warn']);
});

test('dmarc=none with an aligned DKIM pass is green', () => {
  const r = run(gmail({ ar: 'dkim=pass header.i=@news.example.org; spf=pass smtp.mailfrom=bounces.esp.example; dmarc=none header.from=example.org', from: 'News <news@example.org>' }));
  assert.equal(r.level, 'ok');
});

test('Reply-To to another domain is information only', () => {
  const r = run(gmail({ extra: ['Reply-To: ticket-12345@support-desk.example'] }));
  assert.deepEqual(ids(r), ['reply_to_other:info']);
  assert.equal(r.level, 'ok');
});

test('Reply-To to the same organisation gives no finding', () => {
  const r = run(gmail({ extra: ['Reply-To: Support <help@support.example.org>'] }));
  assert.deepEqual(ids(r), []);
});

test('Reply-To to a free-mail account from a company is a warning', () => {
  const r = run(gmail({ extra: ['Reply-To: payments.dept@gmail.com'] }));
  assert.deepEqual(ids(r), ['reply_to_freemail:warn']);
});

test('display name with another address: warning if authenticated, danger if not', () => {
  const ok = run(gmail({ from: '"billing@bank.example" <alice@example.org>' }));
  assert.deepEqual(ids(ok), ['display_name_address:warn']);
  const bad = run(gmail({
    from: '"billing@bank.example" <alice@example.org>',
    ar: 'spf=pass smtp.mailfrom=other.example; dmarc=fail (p=NONE) header.from=example.org',
  }));
  assert.deepEqual(ids(bad), ['display_name_address:danger', 'dmarc_fail:warn']);
});

test('display name with the same organisation address is fine', () => {
  const r = run(gmail({ from: '"alice@example.org" <alice@example.org>' }));
  assert.deepEqual(ids(r), []);
});

test('display name with a real domain of another organisation is a warning', () => {
  const r = run(gmail({ from: 'PayPal.com Service <alice@example.org>' }));
  assert.deepEqual(ids(r), ['display_name_domain:warn']);
});

test('display name with dots that are not a domain is fine', () => {
  for (const n of ['Dr.Smith', 'J.R. Smith', 'Version 2.0 Team', 'Mr. Bean']) {
    const r = run(gmail({ from: `"${n}" <alice@example.org>` }));
    assert.deepEqual(ids(r), [], n);
  }
});

test('brand in the display name with an unrelated domain is a warning', () => {
  const r = run(gmail({ from: 'Namecheap <info@pko.shop-photo.example>', ar: 'dkim=pass header.i=@pko.shop-photo.example; spf=pass smtp.mailfrom=pko.shop-photo.example; dmarc=pass (p=NONE) header.from=pko.shop-photo.example' }));
  assert.deepEqual(ids(r), ['brand_mismatch:warn']);
  assert.equal(r.findings[0].params.brand, 'Namecheap');
});

test('brand names from their own domains are fine', () => {
  const cases = [
    ['PayPal <service@paypal.es>', 'paypal.es'],
    ['Google <no-reply@accounts.google.com>', 'google.com'],
    ['Alice via Google Docs <drive-shares-dm-noreply@google.com>', 'google.com'],
    ['Correos <notificaciones@correos.es>', 'correos.es'],
    ['Movistar+ <info@movistarplus.es>', 'movistarplus.es'],
  ];
  for (const [from, d] of cases) {
    const r = run(gmail({ from, ar: `dkim=pass header.i=@${d}; spf=pass smtp.mailfrom=${d}; dmarc=pass (p=REJECT) header.from=${d}` }));
    assert.deepEqual(ids(r), [], from);
  }
});

test('brand name from a free-mail account is a warning', () => {
  const r = run(gmail({ from: 'Microsoft Support <ms.support.desk@gmail.com>', ar: 'dkim=pass header.i=@gmail.com; spf=pass smtp.mailfrom=gmail.com; dmarc=pass (p=NONE) header.from=gmail.com' }));
  assert.deepEqual(ids(r), ['brand_mismatch:warn']);
});

test('common words are not brands', () => {
  for (const n of ['The Weekly Outlook', 'Chase Johnson', 'Orange County News', 'Hacienda Los Olivos', 'Full Steam Ahead']) {
    const r = run(gmail({ from: `"${n}" <alice@example.org>` }));
    assert.deepEqual(ids(r), [], n);
  }
});

test('two From headers is danger', () => {
  const r = run(gmail({ from: ['Alice <alice@example.org>', 'Bank <security@bank.example>'] }));
  assert.ok(ids(r).includes('from_duplicate:danger'));
  assert.equal(r.level, 'danger');
});

test('From with two addresses is a warning', () => {
  const r = run(gmail({ from: 'Alice <alice@example.org>, Bank <security@bank.example>' }));
  assert.ok(ids(r).includes('from_multiple:warn'));
});

test('mixed-script domain is decoded and flagged', () => {
  // "pаypal.com" with a Cyrillic "а"
  const r = run(gmail({ from: 'PayPal <service@xn--pypal-4ve.com>', ar: 'dkim=pass header.i=@xn--pypal-4ve.com; spf=pass smtp.mailfrom=xn--pypal-4ve.com; dmarc=pass header.from=xn--pypal-4ve.com' }));
  assert.ok(ids(r).includes('from_mixed_script:warn'));
  const f = r.findings.find(x => x.id === 'from_mixed_script');
  assert.equal(f.params.unicode, 'p\u0430ypal.com');
});

test('a plain IDN domain is information only', () => {
  const r = run(gmail({ from: 'Shop <hola@xn--espaa-rta.example>', ar: 'dkim=pass header.i=@xn--espaa-rta.example; dmarc=pass header.from=xn--espaa-rta.example' }));
  assert.deepEqual(ids(r), ['from_idn:info']);
  assert.equal(r.findings[0].params.unicode, 'españa.example');
});

test('a forged Authentication-Results lower in the stack is ignored', () => {
  const r = run(gmail({
    ar: 'spf=fail smtp.mailfrom=attacker.example; dmarc=fail (p=REJECT) header.from=example.org',
    below: ['Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=example.org; dkim=pass header.i=@example.org; dmarc=pass header.from=example.org'],
  }));
  assert.equal(r.auth.dmarc.result, 'fail');
  assert.ok(ids(r).includes('dmarc_fail_policy:danger'));
  assert.ok(ids(r).includes('extra_ar:info'));
});

test('a Date far after the arrival is a warning', () => {
  const r = run(gmail({ date: 'Sun, 20 Dec 2026 09:12:00 +0000' }));
  assert.deepEqual(ids(r), ['date_future:warn']);
  assert.equal(r.findings[0].params.hours, 72);
});

test('missing Date is a warning and missing Message-ID is information', () => {
  const r = run(gmail({ date: null, msgid: null }));
  assert.deepEqual(ids(r), ['date_missing:warn', 'msgid_missing:info']);
});

test('a message you sent (no Received, no results) is neutral', () => {
  const raw = 'From: Me <me@example.net>\r\nTo: friend@example.com\r\nDate: Thu, 17 Dec 2026 09:00:00 +0100\r\nMessage-ID: <x@mail.gmail.com>\r\nSubject: hi\r\n\r\nhello';
  const r = run(raw);
  assert.equal(r.level, 'neutral');
  assert.deepEqual(ids(r), ['no_auth_own:info']);
  assert.equal(r.hops.length, 0);
});

const MS = [
  'Received: from AM9PR01MB1234.eurprd01.prod.exchangelabs.com (2603:10a6:20b:1::1) by DB9PR01MB5678.eurprd01.prod.exchangelabs.com with HTTPS; Thu, 17 Dec 2026 09:12:05 +0000',
  'Received: from DU2PEPF0001.eurprd01.prod.outlook.com (2603:10a6:10:1::2) by AM9PR01MB1234.eurprd01.prod.outlook.com (2603:10a6:20b:1::1) with Microsoft SMTP Server; Thu, 17 Dec 2026 09:12:04 +0000',
  'Authentication-Results: spf=pass (sender IP is 192.0.2.20) smtp.mailfrom=example.org; dkim=pass (signature was verified) header.d=example.org;dmarc=%DMARC% header.from=example.org;compauth=%CA% reason=%R%',
  'Received-SPF: Pass (protection.outlook.com: domain of example.org designates 192.0.2.20 as permitted sender) receiver=protection.outlook.com; client-ip=192.0.2.20; helo=mail.example.org; pr=C',
  'Received: from mail.example.org (192.0.2.20) by DU2PEPF0001.mail.protection.outlook.com (10.167.8.1) with Microsoft SMTP Server; Thu, 17 Dec 2026 09:12:03 +0000',
  'X-Forefront-Antispam-Report: CIP:192.0.2.20;CTRY:ES;LANG:es;SCL:1;SRV:;IPV:NLI;SFV:NSPM;H:mail.example.org;PTR:mail.example.org;CAT:%CAT%;SFS:;DIR:INB;',
  'Received: from app01 (app01 [10.0.0.5]) by mail.example.org with ESMTP; Thu, 17 Dec 2026 09:12:01 +0000',
  'From: Alice <alice@example.org>',
  'To: reader@example.net',
  'Date: Thu, 17 Dec 2026 09:12:00 +0000',
  'Message-ID: <ms1@example.org>',
  'Subject: test',
  '',
  'body',
].join('\r\n');
const ms = (dmarc, ca, reason, cat) => MS.replace('%DMARC%', dmarc).replace('%CA%', ca).replace('%R%', reason).replace('%CAT%', cat);

test('Microsoft results without authserv-id are read', () => {
  const r = WS.analyze(ms('pass action=none', 'pass', '100', 'NONE'), { source: 'pasted' });
  assert.equal(r.provider.id, 'microsoft');
  assert.equal(r.provenance, 'consistent');
  assert.equal(r.auth.state, 'pass');
  assert.equal(r.auth.compauth.result, 'pass');
  assert.equal(r.sendingIp, '192.0.2.20');
  assert.equal(r.level, 'ok');
});

test('Microsoft DMARC fail with action=oreject is danger, and CAT:PHSH is a warning', () => {
  const r = WS.analyze(ms('fail action=oreject', 'fail', '000', 'PHSH'), { source: 'pasted' });
  assert.ok(ids(r).includes('dmarc_fail_policy:danger'));
  assert.ok(ids(r).includes('ms_verdict:warn'));
});

// The layout of a personal outlook.com mailbox: the last hop comes from the loopback address and the
// results name "mx.microsoft.com 1".
const OUTLOOK_COM = MS
  .replace('(2603:10a6:20b:1::1) by DB9PR01MB5678', '(::1) by DB9PR01MB5678')
  .replace('Authentication-Results: spf=', 'Authentication-Results: mx.microsoft.com 1; spf=');

test('outlook.com: a loopback hop is internal, so the results below it are read', () => {
  const fill = (dmarc, ca, reason) => OUTLOOK_COM.replace('%DMARC%', dmarc).replace('%CA%', ca).replace('%R%', reason).replace('%CAT%', 'NONE');
  const good = WS.analyze(fill('pass action=none', 'pass', '100'), { source: 'pasted' });
  assert.equal(good.provider.id, 'microsoft');
  assert.equal(good.auth.state, 'pass');
  assert.equal(good.auth.authservId, 'mx.microsoft.com');
  assert.equal(good.sendingIp, '192.0.2.20');
  assert.equal(good.level, 'ok');
  const bad = WS.analyze(fill('fail action=oreject', 'fail', '000'), { source: 'pasted' });
  assert.ok(ids(bad).includes('dmarc_fail_policy:danger'));
});

test('a HELO name that contains the loopback address does not make a hop internal', () => {
  const forged = [
    'Received: from x (::1) (192.0.2.66) by DU2PEPF0001.mail.protection.outlook.com (10.167.8.1) with Microsoft SMTP Server; Thu, 17 Dec 2026 09:12:03 +0000',
    'Received: from y (192.0.2.67) by relay.example.com with ESMTP; Thu, 17 Dec 2026 09:12:02 +0000',
    'Authentication-Results: mx.microsoft.com 1; spf=pass smtp.mailfrom=example.org; dkim=pass header.d=example.org; dmarc=pass action=none header.from=example.org',
    'From: Alice <alice@example.org>', 'Date: Thu, 17 Dec 2026 09:12:00 +0000', 'Message-ID: <f@example.org>', '', 'b',
  ].join('\r\n');
  const r = WS.analyze(forged, { source: 'pasted' });
  assert.equal(r.auth.dmarc, null); // written below the entry hop: the sender's own claim
  assert.notEqual(r.level, 'ok');
});

test('headers from an unknown receiver are unattributed and never green', () => {
  const raw = [
    'Received: from mail.example.org (mail.example.org [192.0.2.10]) by mx.small-isp.example with ESMTP; Thu, 17 Dec 2026 09:12:03 +0000',
    'Authentication-Results: mx.small-isp.example; spf=pass smtp.mailfrom=example.org; dmarc=pass header.from=example.org',
    'From: alice@example.org', 'Date: Thu, 17 Dec 2026 09:12:00 +0000', 'Message-ID: <u@example.org>', '', 'b',
  ].join('\n');
  const r = WS.analyze(raw, { source: 'pasted' });
  assert.equal(r.provenance, 'unattributed');
  assert.equal(r.level, 'neutral');
  assert.deepEqual(ids(r), ['unattributed:info']);
});

test('iCloud splits results over several headers: they are merged', () => {
  const raw = [
    'Received: from mail.example.org (mail.example.org [192.0.2.10]) by mx01.mail.icloud.com with ESMTPS; Thu, 17 Dec 2026 09:12:03 +0000 (UTC)',
    'Authentication-Results: dmarc.icloud.com; dmarc=pass header.from=example.org',
    'Authentication-Results: dkim-verifier.icloud.com; dkim=pass (2048-bit key) header.d=example.org header.i=@example.org header.b=abc',
    'Authentication-Results: spf.icloud.com; spf=pass (spf.icloud.com: domain of bounce@example.org designates 192.0.2.10 as permitted sender) smtp.mailfrom=bounce@example.org',
    'From: alice@example.org', 'Date: Thu, 17 Dec 2026 09:12:00 +0000', 'Message-ID: <i@example.org>', '', 'b',
  ].join('\n');
  const r = WS.analyze(raw, { source: 'pasted' });
  assert.equal(r.provider.id, 'apple');
  assert.equal(r.auth.dmarc.result, 'pass');
  assert.equal(r.auth.dkim[0].d, 'example.org');
  assert.equal(r.level, 'ok');
});

test('hostile header values are kept as plain text', () => {
  const r = run(gmail({ from: '"<img src=x onerror=alert(1)>" <alice@example.org>', extra: ['Subject: <script>alert(1)</script>'] }));
  assert.equal(r.from.name, '<img src=x onerror=alert(1)>');
  assert.equal(r.level, 'ok');
});

test('a forced provider that left no trace falls back to detection', () => {
  const r = WS.analyze(ms('pass action=none', 'pass', '100', 'NONE'), { source: 'provider', provider: 'google' });
  assert.equal(r.provider.id, 'microsoft');
});

test('a forged result the attacker put at the top of the message is not used', () => {
  // No Received of their own: the fake header sits right under Gmail's real one.
  const raw = gmail({ ar: 'spf=fail smtp.mailfrom=attacker.example; dmarc=fail (p=NONE) header.from=example.org' })
    .replace('Received: from app01.internal', 'Authentication-Results: mx.google.com; arc=pass (i=1); dkim=pass header.i=@example.org\r\nReceived: from app01.internal');
  const r = run(raw);
  assert.equal(r.auth.arc, null);
  assert.deepEqual(ids(r), ['dmarc_fail:warn', 'extra_ar:info']);
});

test('fake Received lines by the provider below the ingress do not extend its region', () => {
  const r = run(gmail({
    ar: 'spf=fail smtp.mailfrom=attacker.example; dkim=none',
    below: [
      'Received: from relay.attacker.example by mx.google.com with ESMTPS; Thu, 17 Dec 2026 09:11:00 +0000',
      'Authentication-Results: mx.google.com; dmarc=pass header.from=example.org; arc=pass',
    ],
  }));
  assert.equal(r.auth.dmarc, null);
  assert.notEqual(r.level, 'ok');
  assert.ok(ids(r).includes('extra_ar:info'));
});

test('brand on a cheap or unusual ending is not accepted as the brand', () => {
  const r = run(gmail({ from: 'PayPal <service@paypal.tk>', ar: 'dkim=pass header.i=@paypal.tk; spf=pass smtp.mailfrom=paypal.tk; dmarc=pass (p=NONE) header.from=paypal.tk' }));
  assert.deepEqual(ids(r), ['brand_mismatch:warn']);
  const ok = run(gmail({ from: 'PayPal <service@paypal.de>', ar: 'dkim=pass header.i=@paypal.de; dmarc=pass header.from=paypal.de' }));
  assert.deepEqual(ids(ok), []);
});

test('huge display names do not make the analysis slow', () => {
  const big = 'a'.repeat(400000);
  for (const from of [`"${big}" <x@example.org>`, `"${'a.'.repeat(200000)}" <x@example.org>`, `"${'@'.repeat(200000)}" <x@example.org>`]) {
    const t0 = Date.now();
    run(gmail({ from }));
    assert.ok(Date.now() - t0 < 1500, 'took ' + (Date.now() - t0) + ' ms');
  }
});

test('a HELO that claims to be the provider does not make the hop internal', () => {
  const raw = gmail({ ar: 'spf=fail smtp.mailfrom=attacker.example; dmarc=fail (p=NONE) header.from=example.org' })
    .replace('Received: from mail.example.org (mail.example.org. [192.0.2.10])', 'Received: from mail-sor-f41.google.com (attacker.example. [203.0.113.5])')
    .replace('Received: from app01.internal (app01.internal [10.0.0.5])', 'Received: from x.attacker.example (x.attacker.example [203.0.113.6])\r\n\tby mx.google.com with ESMTPS; Thu, 17 Dec 2026 09:11:00 +0000\r\nAuthentication-Results: mx.google.com; dmarc=pass header.from=example.org\r\nReceived: from app01.internal (app01.internal [10.0.0.5])');
  const r = run(raw);
  assert.equal(r.auth.dmarc.result, 'fail');
  assert.equal(r.hops[r.hops.length - 2].fromIp, '203.0.113.5');
});

test('a genuine Google-internal hop (reverse DNS at google.com) is internal', () => {
  const raw = gmail()
    .replace('Received: from mail.example.org (mail.example.org. [192.0.2.10])', 'Received: from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41])');
  const r = run(raw);
  assert.equal(r.level, 'ok');
});

test('a very long display name is reported and its end is still checked', () => {
  const r = run(gmail({ from: `"${'x'.repeat(5000)} PayPal" <alice@example.org>` }));
  assert.ok(ids(r).includes('display_name_long:warn'));
  assert.ok(ids(r).includes('brand_mismatch:warn'));
});

test('a header over 32 KB is reported, not cut', () => {
  const r = run(gmail({ extra: ['X-Filler: ' + 'a'.repeat(40000)] }));
  assert.ok(ids(r).includes('header_too_long:warn'));
});

test('an address inside a comment is not the From address', () => {
  const r = run(gmail({ from: '"x"@evil.example (y <ceo@example.org>)', ar: 'dkim=pass header.i=@evil.example; spf=pass smtp.mailfrom=evil.example; dmarc=pass (p=NONE) header.from=evil.example' }));
  assert.equal(r.from.domain, 'evil.example');
  assert.notEqual(r.level, 'ok');
});

test('DMARC passed for another domain than the From shown is danger', () => {
  const r = run(gmail({ from: 'CEO <ceo@example.org>', ar: 'dkim=pass header.i=@evil.example; spf=pass smtp.mailfrom=evil.example; dmarc=pass (p=NONE) header.from=evil.example' }));
  assert.ok(ids(r).includes('from_auth_mismatch:danger'));
  assert.equal(r.level, 'danger');
});

test('"via" does not hide a brand', () => {
  const r = run(gmail({ from: '"Security Alert via PayPal" <a@example.org>' }));
  assert.ok(ids(r).includes('brand_mismatch:warn'));
});

test('product names and the same brand on another country domain are not domain warnings', () => {
  for (const [from, d] of [['ASP.NET Weekly <hello@aspnetweekly.example>', 'aspnetweekly.example'], ['Amazon.com <store@amazon.es>', 'amazon.es']]) {
    const r = run(gmail({ from, ar: `dkim=pass header.i=@${d}; dmarc=pass header.from=${d}` }));
    assert.deepEqual(ids(r), [], from);
  }
});

test('the HELO literal is not taken as the sending IP', () => {
  const hop = WS.parse.parseReceived('from [192.168.1.5] (host.sender.example. [198.51.100.7]) by mx.google.com with ESMTPS id abc; Thu, 17 Dec 2026 09:00:00 +0000');
  assert.equal(hop.fromIp, '198.51.100.7');
  assert.equal(hop.fromRdns, 'host.sender.example');
});

test('a HELO with a fake reverse DNS inside it is not trusted', () => {
  const hop = WS.parse.parseReceived('from a(mail-sor-f41.google.com[209.85.220.41]) (attacker.example. [203.0.113.5]) by mx.google.com; Thu, 17 Dec 2026 09:00:00 +0000');
  assert.equal(hop.fromRdns, 'attacker.example');
  assert.equal(hop.fromTcpIp, '203.0.113.5');
});

test('a domain with thousands of labels does not slow the analysis', () => {
  const t0 = Date.now();
  run(gmail({ extra: ['Reply-To: x@' + 'b.'.repeat(15000) + 'com'] }));
  assert.ok(Date.now() - t0 < 1500);
});

test('upper case or a cheap ending does not hide a domain in the display name', () => {
  for (const [from, d] of [['PAYPAL.COM <x@evil.example>', 'evil.example'], ['Acme.com Billing <x@acme.tk>', 'acme.tk']]) {
    const r = run(gmail({ from, ar: `dkim=pass header.i=@${d}; dmarc=pass header.from=${d}` }));
    assert.ok(ids(r).includes('display_name_domain:warn'), from);
  }
});

const FWD_AR = 'dkim=pass header.i=@cloudflare-email.net; arc=pass (i=2 spf=pass spfdomain=example.org dkim=pass dkdomain=example.org dmarc=pass fromdomain=example.org); spf=pass smtp.mailfrom=bounce@phishunt.example; dmarc=fail (p=NONE) header.from=example.org';
const seals = d => ['ARC-Seal: i=3; a=rsa-sha256; t=1; cv=pass; d=google.com; s=arc-20240605; b=x', `ARC-Seal: i=2; a=rsa-sha256; t=1; cv=pass; d=${d}; s=arc; b=x`, 'ARC-Seal: i=1; a=rsa-sha256; t=1; cv=none; d=google.com; s=arc-20240605; b=x'];

test('a known forwarder that saw DMARC pass makes a forwarded DMARC fail information only', () => {
  const r = run(gmail({ ar: FWD_AR, below: seals('cloudflare-email.net') }));
  assert.deepEqual(ids(r), ['dmarc_fail_forward:info']);
  assert.equal(r.findings[0].params.sealer, 'cloudflare-email.net');
});

test('an unknown forwarder stays a warning even when it says DMARC passed', () => {
  const r = run(gmail({ ar: FWD_AR, below: seals('forwarder.example') }));
  assert.deepEqual(ids(r), ['dmarc_fail_list:warn']);
  assert.equal(r.findings[0].params.sealer, 'forwarder.example');
});

test('a known forwarder that saw DMARC fail, or another domain, is not trusted', () => {
  const failed = run(gmail({ ar: FWD_AR.replace('dmarc=pass fromdomain', 'dmarc=fail fromdomain'), below: seals('cloudflare-email.net') }));
  assert.deepEqual(ids(failed), ['dmarc_fail_list:warn']);
  const other = run(gmail({ ar: FWD_AR.replace('fromdomain=example.org', 'fromdomain=evil.example'), below: seals('cloudflare-email.net') }));
  assert.deepEqual(ids(other), ['dmarc_fail_list:warn']);
});

test('a sealer name hidden inside another tag of the ARC-Seal is not read', () => {
  const forged = ['ARC-Seal: i=2; cv=pass; z=d=cloudflare-email.net; d=forwarder.example; s=arc; b=x'];
  const r = run(gmail({ ar: FWD_AR, below: forged }));
  assert.deepEqual(ids(r), ['dmarc_fail_list:warn']);
  assert.equal(r.findings[0].params.sealer, 'forwarder.example');
});

test('an internationalised From and its xn-- form, in any case, are the same domain', () => {
  const r = run(gmail({ from: 'Tienda <hola@españa.example>', ar: 'dkim=pass header.i=@XN--ESPAA-RTA.example; spf=pass smtp.mailfrom=xn--espaa-rta.example; dmarc=pass (p=NONE) header.from=XN--ESPAA-RTA.EXAMPLE' }));
  assert.ok(!ids(r).includes('from_auth_mismatch:danger'), ids(r).join());
  assert.ok(!ids(r).some(x => x.startsWith('not_aligned')), ids(r).join());
});

test('repeated ARC-Seal tags or instance numbers are not trusted', () => {
  const dupTag = run(gmail({ ar: FWD_AR, below: ['ARC-Seal: i=2; d=cloudflare-email.net; d=forwarder.example; cv=pass; b=x'] }));
  assert.deepEqual(ids(dupTag), ['dmarc_fail_list:warn']);
  const dupI = run(gmail({ ar: FWD_AR, below: ['ARC-Seal: i=2; d=cloudflare-email.net; cv=pass; b=x', 'ARC-Seal: i=2; d=forwarder.example; cv=pass; b=x'] }));
  assert.deepEqual(ids(dupI), ['dmarc_fail_list:warn']);
});
