// Who Sent It - brands that phishing often names in the display name, with the domains
// they really send from. A brand name in the display name with an unrelated domain is a
// common sign of impersonation, even when SPF, DKIM and DMARC pass for that domain.
// Only distinctive names are listed: words that are also common names or words
// (Chase, Wise, Orange, Visa, Apple Valley...) would give false warnings.
(function (NS) {
  'use strict';

  const MS = ['microsoft.com', 'microsoftonline.com', 'office.com', 'office365.com', 'microsoft365.com', 'onmicrosoft.com', 'sharepointonline.com', 'azure.com', 'skype.com', 'xbox.com'];
  const GOOGLE = ['google.com', 'youtube.com', 'googlegroups.com', 'withgoogle.com', 'android.com'];
  const META = ['facebook.com', 'facebookmail.com', 'meta.com', 'metamail.com', 'instagram.com', 'whatsapp.com', 'messenger.com'];

  // [names shown to people, domains they send from]. A domain whose first label equals
  // the brand key (paypal.es, amazon.de) is accepted as well.
  const LIST = [
    [['paypal'], ['paypal.com', 'paypal-communication.com', 'paypal.me']],
    [['microsoft', 'office 365', 'microsoft 365', 'microsoft outlook', 'onedrive', 'sharepoint', 'hotmail'], MS],
    [['google', 'gmail', 'youtube'], GOOGLE],
    [['icloud', 'apple id', 'apple support', 'app store', 'itunes'], ['apple.com', 'icloud.com', 'me.com', 'mac.com']],
    [['amazon', 'aws', 'prime video'], ['amazon.com', 'amazonaws.com', 'amazonses.com', 'primevideo.com', 'a2z.com']],
    [['facebook', 'instagram', 'whatsapp'], META],
    [['linkedin'], ['linkedin.com']],
    [['netflix'], ['netflix.com']],
    [['spotify'], ['spotify.com']],
    [['disney+', 'disney plus'], ['disneyplus.com', 'disney.com']],
    [['dropbox'], ['dropbox.com', 'dropboxmail.com']],
    [['docusign'], ['docusign.net', 'docusign.com']],
    [['adobe', 'adobe sign', 'acrobat'], ['adobe.com', 'adobesign.com', 'echosign.com']],
    [['wetransfer'], ['wetransfer.com']],
    [['zoom'], ['zoom.us', 'zoom.com']],
    [['github'], ['github.com']],
    [['namecheap'], ['namecheap.com']],
    [['godaddy'], ['godaddy.com', 'secureserver.net']],
    [['cloudflare'], ['cloudflare.com']],
    [['hostinger'], ['hostinger.com']],
    [['ionos'], ['ionos.com', 'ionos.es', 'ionos.de', '1and1.com']],
    [['shopify'], ['shopify.com']],
    [['stripe'], ['stripe.com']],
    [['coinbase'], ['coinbase.com']],
    [['binance'], ['binance.com']],
    [['metamask'], ['metamask.io', 'consensys.net', 'consensys.io']],
    [['trezor'], ['trezor.io']],
    [['revolut'], ['revolut.com']],
    [['santander'], ['santander.com', 'santander.es', 'bancosantander.es', 'gruposantander.es', 'santander.co.uk', 'santanderconsumer.es', 'openbank.es']],
    [['bbva'], ['bbva.com', 'bbva.es']],
    [['caixabank', 'la caixa'], ['caixabank.com', 'caixabank.es', 'lacaixa.es', 'imaginbank.com']],
    [['banco sabadell'], ['bancsabadell.com', 'sabadell.com']],
    [['bankinter'], ['bankinter.com', 'bankinter.es']],
    [['unicaja'], ['unicajabanco.es', 'unicaja.es']],
    [['ibercaja'], ['ibercaja.es']],
    [['kutxabank'], ['kutxabank.es']],
    [['abanca'], ['abanca.com', 'abanca.es']],
    [['correos'], ['correos.es', 'correos.com', 'correosexpress.com']],
    [['seur'], ['seur.com', 'seur.es']],
    [['dhl'], ['dhl.com', 'dhl.de', 'dhl.es', 'dpdhl.com', 'dhl-news.com', 'deutschepost.de']],
    [['fedex'], ['fedex.com']],
    [['usps'], ['usps.com', 'usps.gov']],
    [['royal mail'], ['royalmail.com']],
    [['agencia tributaria'], ['agenciatributaria.gob.es', 'agenciatributaria.es', 'aeat.es']],
    [['seguridad social'], ['seg-social.es', 'seg-social.gob.es']],
    [['dgt'], ['dgt.es', 'dgt.gob.es']],
    [['endesa'], ['endesa.com', 'endesa.es', 'endesaclientes.com']],
    [['iberdrola'], ['iberdrola.com', 'iberdrola.es']],
    [['naturgy'], ['naturgy.com', 'naturgy.es']],
    [['movistar', 'telefonica', 'telefónica'], ['movistar.es', 'movistarplus.es', 'movistar.com', 'telefonica.com', 'telefonica.es', 'telefonica.net']],
    [['vodafone'], ['vodafone.com', 'vodafone.es', 'vodafone.co.uk', 'vodafone.de']],
    [['booking.com'], ['booking.com']],
    [['airbnb'], ['airbnb.com']],
    [['ebay'], ['ebay.com']],
    [['aliexpress', 'alibaba'], ['aliexpress.com', 'alibaba.com', 'alibaba-inc.com']],
    [['temu'], ['temu.com', 'temuemail.com']],
    [['shein'], ['shein.com', 'sheinemail.com']],
    [['wallapop'], ['wallapop.com']],
    [['vinted'], ['vinted.com', 'vinted.es', 'vinted.fr']],
    [['norton lifelock', 'norton antivirus', 'norton 360'], ['norton.com', 'nortonlifelock.com', 'gen.com']],
    [['mcafee'], ['mcafee.com']],
    [['bitdefender'], ['bitdefender.com']],
    [['wells fargo'], ['wellsfargo.com']],
    [['bank of america'], ['bankofamerica.com', 'bofa.com']],
    [['american express', 'amex'], ['americanexpress.com', 'aexp.com']],
    [['mastercard'], ['mastercard.com']],
    [['hsbc'], ['hsbc.com', 'hsbc.co.uk']],
    [['barclays'], ['barclays.com', 'barclays.co.uk', 'barclaycard.co.uk']],
    [['steam support', 'steam community'], ['steampowered.com', 'valvesoftware.com', 'steamcommunity.com']],
    [['epic games'], ['epicgames.com']],
    [['playstation'], ['playstation.com', 'sony.com']],
    [['nintendo'], ['nintendo.com', 'nintendo.net']],
    [['roblox'], ['roblox.com']],
    [['glovo'], ['glovoapp.com']],
    [['deliveroo'], ['deliveroo.com', 'deliveroo.es', 'deliveroo.co.uk']],
    [['uber'], ['uber.com']],
  ].map(([names, domains]) => ({
    names,
    res: names.map(n => new RegExp('(^|[^\\p{L}\\p{N}])' + n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '($|[^\\p{L}\\p{N}])', 'iu')),
    keys: names.map(n => n.replace(/[^a-z0-9]/gi, '').toLowerCase()),
    domains: new Set(domains),
  }));

  const CC = new Set(['com', 'es', 'de', 'fr', 'it', 'pt', 'nl', 'be', 'at', 'ch', 'ie', 'se', 'dk', 'no', 'fi', 'pl', 'cz', 'gr',
    'co.uk', 'ca', 'com.au', 'co.nz', 'com.mx', 'com.br', 'com.ar', 'cl', 'com.co', 'com.pe', 'co.jp', 'jp', 'in', 'co.in',
    'sg', 'com.sg', 'hk', 'com.hk', 'tw', 'com.tw', 'ae', 'sa', 'com.sa', 'com.tr', 'co.za', 'us', 'eu']);

  // Returns the brand name the display name uses when the sender domain is not one of
  // that brand's domains, or ''.
  function brandMismatch(displayName, fromDomain) {
    if (!displayName || !fromDomain) return '';
    const name = String(displayName).slice(0, 500).replace(/\S+@\S+/g, ' ').trim();
    if (!name) return '';
    const D = NS.domains;
    const org = D.orgDomain(fromDomain);
    const free = D.isFreeMail(org);
    const firstLabel = org.split('.')[0];
    // brand.<country domain> (paypal.es, amazon.co.uk) counts as the brand's own, but only
    // for country domains of large markets: cheap or free endings are not accepted.
    const cc = CC.has(org.slice(firstLabel.length + 1));
    for (const b of LIST) {
      const i = b.res.findIndex(re => re.test(name));
      if (i === -1) continue;
      if (!free && b.domains.has(org)) return '';
      if (!free && cc && b.keys.indexOf(firstLabel) !== -1) return '';
      const m = b.res[i].exec(name);
      return m ? m[0].replace(/^[^\p{L}\p{N}]+|[^\p{L}\p{N}+]+$/gu, '') : b.names[i];
    }
    return '';
  }

  // True when the organisational domain is <name>.<large-market country ending>.
  function isCountryEnding(org) {
    const i = String(org || '').indexOf('.');
    return i > 0 && CC.has(org.slice(i + 1));
  }

  NS.brands = { brandMismatch, isCountryEnding, LIST };
})(globalThis.WhoSentIt = globalThis.WhoSentIt || {});
