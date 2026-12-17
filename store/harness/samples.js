// Synthetic header stacks for the store screenshots. Every name, domain and address is fictional
// (.example, 192.0.2.x, 2001:db8::/32 and documentation ranges).
(function (NS) {
  'use strict';
  function gmail(o) {
    const d = o.domain;
    const lines = [
      'Delivered-To: reader@example.net',
      'Received: by 2002:a05:6a10:8c4e:b0:64d:af8b:c010 with SMTP id fb14csp1;',
      '        Thu, 17 Dec 2026 01:12:04 -0800 (PST)',
      'Return-Path: <bounce@' + d + '>',
      'Received: from mail.' + d + ' (mail.' + d + '. [' + o.ip + '])',
      '        by mx.google.com with ESMTPS id y12si1 for <reader@example.net>',
      '        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);',
      '        Thu, 17 Dec 2026 09:12:03 +0000',
      'Authentication-Results: mx.google.com;',
      '       ' + o.ar,
      'Received: from app01.internal (app01.internal [10.0.0.5])',
      '\tby mail.' + d + ' (Postfix) with ESMTP id 4dXyZ; Thu, 17 Dec 2026 09:12:01 +0000 (UTC)',
      'Date: Thu, 17 Dec 2026 09:12:00 +0000',
      'From: ' + o.from,
      ...(o.extra || []),
      'To: reader@example.net',
      'Message-ID: <a1b2c3@' + d + '>',
      'Subject: ' + (o.subject || 'Test'),
      '',
      'Body.',
    ];
    return lines.join('\r\n');
  }
  const pass = d => 'dkim=pass header.i=@' + d + ' header.s=s1 header.b=abc; spf=pass (google.com: domain of bounce@' + d + ' designates 192.0.2.25 as permitted sender) smtp.mailfrom=bounce@' + d + '; dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=' + d;
  NS.SAMPLES = {
    amber: () => gmail({ domain: 'secure-billing-mail.example', ip: '192.0.2.25', ar: pass('secure-billing-mail.example'),
      from: '"billing@yourbank.example" <notice@secure-billing-mail.example>' }),
    red: () => gmail({ domain: 'mailer.fast-send.example', ip: '203.0.113.45',
      ar: 'dkim=none; spf=pass (google.com: domain of bounce@mailer.fast-send.example designates 203.0.113.45 as permitted sender) smtp.mailfrom=bounce@mailer.fast-send.example; dmarc=fail (p=REJECT sp=REJECT dis=QUARANTINE) header.from=acme-corp.example',
      from: '"Laura Martin, CEO" <ceo@acme-corp.example>', extra: ['Reply-To: ceo.acme.private@gmail.com'] }),
    green: () => gmail({ domain: 'shop.example', ip: '198.51.100.20', ar: pass('shop.example').replace(/192\.0\.2\.25/g, '198.51.100.20'),
      from: 'Shop Example <invoices@shop.example>' }),
    ms: () => [
      'Received: from AM9PR01MB1234.eurprd01.prod.exchangelabs.com (2603:10a6:20b:1::1) by DB9PR01MB5678.eurprd01.prod.exchangelabs.com with HTTPS; Thu, 17 Dec 2026 09:12:05 +0000',
      'Received: from DU2PEPF0001.eurprd01.prod.outlook.com (2603:10a6:10:1::2) by AM9PR01MB1234.eurprd01.prod.outlook.com (2603:10a6:20b:1::1) with Microsoft SMTP Server; Thu, 17 Dec 2026 09:12:04 +0000',
      'Authentication-Results: spf=pass (sender IP is 192.0.2.20) smtp.mailfrom=parcel-track.example; dkim=none (message not signed) header.d=none;dmarc=fail action=oreject header.from=northwind-traders.example;compauth=fail reason=000',
      'X-Forefront-Antispam-Report: CIP:192.0.2.20;CTRY:;LANG:en;SCL:5;SRV:;IPV:NLI;SFV:SPM;H:mail.parcel-track.example;PTR:mail.parcel-track.example;CAT:SPOOF;SFS:;DIR:INB;',
      'Received-SPF: Pass (protection.outlook.com: domain of parcel-track.example designates 192.0.2.20 as permitted sender) receiver=protection.outlook.com; client-ip=192.0.2.20; helo=mail.parcel-track.example; pr=C',
      'Received: from mail.parcel-track.example (192.0.2.20) by DU2PEPF0001.mail.protection.outlook.com (10.167.8.1) with Microsoft SMTP Server; Thu, 17 Dec 2026 09:12:03 +0000',
      'Date: Thu, 17 Dec 2026 09:12:00 +0000',
      'From: Accounts Team <accounts@northwind-traders.example>',
      'To: reader@example.net',
      'Message-ID: <ms1@parcel-track.example>',
      'Subject: Updated bank details for invoice 4471',
      '',
    ].join('\r\n'),
  };
})(globalThis.WhoSentIt = globalThis.WhoSentIt || {});
