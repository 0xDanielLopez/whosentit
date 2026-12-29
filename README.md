# Who Sent It

[Leer en español](README.es.md)

A browser extension that shows the headers of an email with one button, and tells you when something does not add up.

- **SPF, DKIM and DMARC** as the receiving provider reported them, for which domain, and the DMARC policy.
- **The path** of the email: each hop (Received) from the sender to your provider, with its IP address and time.
- **Warnings** when something is off: the domain in From is not authenticated, the display name shows another address or a brand that is not the sender, replies go to a free email account, the domain mixes alphabets, there are two From headers, and more (list below).
- **Nothing leaves your browser.** No servers, no analytics, no lookups. In Gmail it reads the same data as "Show original", from Gmail itself.

In English, Spanish, French, German, Italian and Portuguese (it follows the browser; you can change it in the extension menu). The French, German, Italian and Portuguese texts are machine-assisted: corrections are welcome in the issues.

## Where it works

| Where | How |
|---|---|
| Gmail (web) | A **Headers** button next to the sender of each open email. By default it checks each email when you open it and turns green, amber or red. |
| Any other provider or mail program | Toolbar icon > **Analyze pasted headers or an .eml file**. Paste the headers (Outlook, Yahoo, iCloud, Proton, Thunderbird, Apple Mail...) or drop an `.eml` file. |

Colours of the button:

- **Green ✓**: the provider authenticated the domain in From and nothing looks odd. This does not prove that the email is legitimate: a phishing email sent from the attacker's own domain also passes SPF, DKIM and DMARC.
- **Amber ⚠️ / red ⛔**: something does not add up. The number is how many warnings there are.
- **Grey**: no authentication results (for example, an email you sent).

## Install

**Chrome, Edge or Brave:** [install it from the Chrome Web Store](https://chromewebstore.google.com/detail/who-sent-it-email-header/hpljlilhijldacenkflpibogeibkcbmc).

It is not in the Firefox store yet. To run it from the code (Firefox, or the latest changes in any browser):

1. Download the code (`Code > Download ZIP`) and unzip it, or clone the repo.
2. Chrome, Edge or Brave: open `chrome://extensions`, turn on **Developer mode**, click **Load unpacked** and pick the `src` folder.
3. Firefox: run `npm run build`, open `about:debugging#/runtime/this-firefox`, click **Load Temporary Add-on** and pick `dist/firefox/manifest.json`. The Firefox build passes `web-ext lint`, but I have not tested it in Firefox yet.

## What it checks

It does not re-verify signatures or query DNS: it reads what your provider wrote in the headers and compares the fields with each other.

| Check | Level |
|---|---|
| DMARC fails and the domain asks to reject or quarantine | danger |
| The provider authenticated another domain, not the one shown in From | danger |
| DMARC fails (policy none) | warning |
| Nothing authenticates the domain in From (no DMARC, and SPF and DKIM pass only for other domains) | warning |
| Display name shows another address or domain | warning, danger if the domain is not authenticated |
| Display name says a known brand, but the domain is not that brand's | warning, danger if the domain is not authenticated |
| Two From headers | danger |
| DMARC fails or nothing authenticates the From domain, but the email came through a forwarding chain (ARC) | warning, with the name of the forwarder |
| Very long display name, or a header longer than 32 KB | warning |
| From with several addresses, no Date, Date long after arrival | warning |
| Replies go to a free email account (Gmail, Outlook...) from a company domain | warning |
| Domain mixes alphabets or uses letters that look like Latin ones | warning |
| Microsoft marked it as phishing or spoofing, or compauth fails | warning |
| Replies go to another domain, sent on behalf of another domain, internationalised domain, no Message-ID | information |

Forwarding and mailing lists often break DMARC. Anyone can add a forwarding chain (ARC), so a DMARC failure after a forward stays a warning. It is only information when a known forwarding service (Cloudflare Email Routing, Google, Microsoft, iCloud, Fastmail and a few more) sealed the chain and recorded that DMARC passed for the same domain before the forward. List-Id and similar headers are written by the sender, so they do not change anything.

Only the **receiving provider's** results count. Authentication-Results headers that were already in the email when it arrived (someone can write them) are ignored and reported.

## Development

No dependencies. Node 20 or later for the tests and the build.

```sh
npm test            # unit tests with synthetic headers
npm run build       # dist/chrome and dist/firefox, plus a zip for each
npm run psl:download   # refresh the Public Suffix List copy
```

- `src/core/`: parser, analysis, brands, texts. Plain scripts, also used by the tests.
- `src/content/gmail.js`: the Gmail button.
- `src/ui/panel.js`: the panel. It builds the DOM with `textContent` only, because every header value comes from the sender.
- `src/analyzer/`: the page for pasted headers and `.eml` files.

## Licence

MIT. The copy of the [Public Suffix List](https://publicsuffix.org/) is under the Mozilla Public License 2.0.
