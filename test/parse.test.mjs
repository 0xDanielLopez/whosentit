import { test } from 'node:test';
import assert from 'node:assert/strict';
import { domainToUnicode } from 'node:url';
import { WS } from './load.mjs';

const P = WS.parse;
const D = WS.domains;

test('header block stops at the first empty line and unfolds', () => {
  const { fields, text } = P.splitHeaders('From: a@b.example\r\nSubject: one\r\n two\r\n\r\nX-Not: header\r\n');
  assert.equal(fields.length, 2);
  assert.equal(fields[1].value, 'one two');
  assert.ok(!text.includes('X-Not'));
});

test('mbox separator line is skipped', () => {
  const { fields } = P.splitHeaders('From someone@example.org Thu Dec 17 09:00:00 2026\nFrom: a@b.example\n\n');
  assert.equal(fields.length, 1);
  assert.equal(fields[0].lname, 'from');
});

test('RFC 2047 words: base64, quoted-printable, joined, other charsets', () => {
  assert.equal(P.decodeWords('=?UTF-8?B?Q29ycmVvcyBFc3Bhw7Fh?='), 'Correos España');
  assert.equal(P.decodeWords('=?utf-8?q?Banco_de_Espa=C3=B1a?='), 'Banco de España');
  assert.equal(P.decodeWords('=?UTF-8?Q?a?= =?UTF-8?Q?b?='), 'ab');
  assert.equal(P.decodeWords('=?iso-8859-1?q?Jos=E9?='), 'José');
  assert.equal(P.decodeWords('plain text'), 'plain text');
});

test('address lists: names, quotes, comments, groups', () => {
  const l = P.parseAddressList('"Doe, John" <john@example.org>, jane@example.net (Jane), Team: a@x.example, b@y.example;, =?UTF-8?B?w4FsdmFybw==?= <alvaro@example.es>');
  assert.deepEqual(l.map(a => a.address), ['john@example.org', 'jane@example.net', 'a@x.example', 'b@y.example', 'alvaro@example.es']);
  assert.equal(l[0].name, 'Doe, John');
  assert.equal(l[1].name, 'Jane');
  assert.equal(l[4].name, 'Álvaro');
  assert.equal(P.parseAddressList('undisclosed-recipients:;').length, 0);
});

test('dates: zones, obsolete names, fractions, two-digit years, no zone', () => {
  const utc = Date.UTC(2026, 11, 17, 6, 24, 2);
  assert.equal(P.parseDate('Wed, 16 Dec 2026 22:24:02 -0800 (PST)'), utc);
  assert.equal(P.parseDate('Wed, 16 Dec 2026 22:24:02 PST'), utc);
  assert.equal(P.parseDate('16 Dec 2026 22:24:02.123456789 -0800'), utc);
  assert.equal(P.parseDate('Thu, 17 Dec 26 06:24:02 GMT'), utc);
  assert.equal(P.parseDate('Thu, 17 Dec 2026 06:24:02'), utc);
  assert.equal(P.parseDate('2026-12-17T06:24:02Z'), utc);
  assert.equal(P.parseDate('not a date'), null);
});

test('Received: Gmail ingress line', () => {
  const r = P.parseReceived('from smtp.lax.example.org (smtp.lax.example.org. [2001:db8::1:81]) by mx.google.com with ESMTPS id 6a18si1 for <x@example.net> (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256); Wed, 16 Dec 2026 22:24:02 -0800 (PST)');
  assert.equal(r.fromHost, 'smtp.lax.example.org');
  assert.equal(r.fromIp, '2001:db8::1:81');
  assert.equal(r.fromRdns, 'smtp.lax.example.org');
  assert.equal(r.byHost, 'mx.google.com');
  assert.equal(r.with, 'ESMTPS');
  assert.equal(r.date, Date.UTC(2026, 11, 17, 6, 24, 2));
});

test('Received: keywords inside comments are ignored', () => {
  const r = P.parseReceived('(qmail 1234 invoked by uid 1001); 17 Dec 2026 09:00:00 -0000');
  assert.equal(r.byHost, '');
  const r2 = P.parseReceived('from host.example (HELO helo.example) (198.51.100.7) by mail.example.net (Postfix (by mistake)) with SMTP id ABC; Thu, 17 Dec 2026 09:00:00 +0000');
  assert.equal(r2.fromHost, 'host.example');
  assert.equal(r2.fromIp, '198.51.100.7');
  assert.equal(r2.byHost, 'mail.example.net');
  assert.equal(r2.id, 'ABC');
});

test('Received: "id" inside a host name is not a keyword', () => {
  const r = P.parseReceived('from mail.shop.co.id (mail.shop.co.id [203.0.113.9]) by mx.example.net with ESMTP id QQ1; Thu, 17 Dec 2026 09:00:00 +0000');
  assert.equal(r.fromHost, 'mail.shop.co.id');
  assert.equal(r.id, 'QQ1');
});

test('Received: Gmail internal hop without from', () => {
  const r = P.parseReceived('by 2002:a05:6a10:8c4e:b0:64d:af8b:c010 with SMTP id fb14csp2817384pxb; Wed, 16 Dec 2026 22:24:02 -0800 (PST)');
  assert.equal(r.fromHost, '');
  assert.equal(r.byHost, '2002:a05:6a10:8c4e:b0:64d:af8b:c010');
});

test('Authentication-Results: Gmail format with policy in a comment', () => {
  const ar = P.parseAuthResults('mx.google.com; dkim=pass header.i=@example.org header.s=s1 header.b=abc; spf=pass (google.com: domain of x@example.org designates 192.0.2.1 as permitted sender) smtp.mailfrom=x@example.org; dmarc=pass (p=REJECT sp=NONE dis=NONE) header.from=example.org');
  assert.equal(ar.authservId, 'mx.google.com');
  assert.deepEqual(ar.results.map(r => r.method + '=' + r.result), ['dkim=pass', 'spf=pass', 'dmarc=pass']);
  assert.equal(ar.results[2].props['policy.dmarc'], 'reject');
  assert.equal(ar.results[0].props['header.i'], '@example.org');
});

test('Authentication-Results: Microsoft format without authserv-id or spaces', () => {
  const ar = P.parseAuthResults('spf=pass (sender IP is 192.0.2.20) smtp.mailfrom=example.org; dkim=pass (signature was verified) header.d=example.org;dmarc=fail action=oreject header.from=example.org;compauth=fail reason=000');
  assert.equal(ar.authservId, '');
  assert.deepEqual(ar.results.map(r => r.method + '=' + r.result), ['spf=pass', 'dkim=pass', 'dmarc=fail', 'compauth=fail']);
  assert.equal(ar.results[2].props.action, 'oreject');
  assert.equal(ar.results[3].props.reason, '000');
});

test('Authentication-Results: dmarc=fail(p=reject) with no space, and "none"', () => {
  const ar = P.parseAuthResults('mx.example.net; dmarc=fail(p=reject) header.from=example.org');
  assert.equal(ar.results[0].result, 'fail');
  assert.equal(ar.results[0].props['policy.dmarc'], 'reject');
  assert.equal(P.parseAuthResults('mx.example.net 1; none').results[0].method, 'none');
});

test('ARC-Authentication-Results: instance before the authserv-id', () => {
  const ar = P.parseAuthResults('i=1; mx.google.com; dkim=pass header.i=@example.org', true);
  assert.equal(ar.instance, 1);
  assert.equal(ar.authservId, 'mx.google.com');
});

test('punycode decode matches Node', () => {
  for (const d of ['xn--mnchen-3ya.de', 'xn--pypal-4ve.com', 'xn--80ak6aa92e.com', 'xn--espaa-rta.es', 'example.com']) {
    assert.equal(D.toUnicode(d), domainToUnicode(d), d);
  }
});

test('organisational domain from the Public Suffix List', () => {
  assert.equal(D.orgDomain('mail.news.example.co.uk'), 'example.co.uk');
  assert.equal(D.orgDomain('bounces.example.com'), 'example.com');
  assert.equal(D.orgDomain('alice.github.io'), 'alice.github.io');
  assert.equal(D.orgDomain('a.b.alice.github.io'), 'alice.github.io');
  assert.equal(D.orgDomain('www.example.es'), 'example.es');
  assert.equal(D.orgDomain('example.com'), 'example.com');
  assert.ok(D.sameOrg('em.example.com', 'example.com'));
  assert.ok(!D.sameOrg('example.com.evil.example', 'example.com'));
});

test('look-alike domains', () => {
  assert.equal(D.lookalike('xn--pypal-4ve.com').mixed, true);
  assert.equal(D.lookalike('xn--80ak6aa92e.com').mixed, false);
  assert.equal(D.lookalike('example.com').idn, false);
});
