# Privacy

Who Sent It reads email headers on your device and nowhere else.

- **What it reads.** In Gmail, the header block of the messages you open, from Gmail itself (the same data as "Show original"). In the analyzer page, the text or `.eml` file you give it.
- **Where it sends data.** Nowhere. The only network requests go to `mail.google.com`, with the session your browser already has, to get the original message. It does not look up domains, IP addresses or reputation services.
- **What it stores.** Two settings in the extension's local storage on this device (not synced): "check each email when I open it" and the language. It does not store email content; results stay in memory until you close or reload the page.
- **Analytics.** None.
- **Permissions.**
  - `storage`: the two settings above.
  - Access to `https://mail.google.com/*`: to add the button and read the headers of the open message.

Questions or problems: open an issue at https://github.com/0xDanielLopez/whosentit/issues or write to hi@daniel.tools.

The use of information received by this extension adheres to the [Chrome Web Store User Data Policy](https://developer.chrome.com/docs/webstore/program-policies/), including the Limited Use requirements.
