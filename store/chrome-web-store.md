# Chrome Web Store submission

Everything the dashboard asks for, in the order it asks. Regenerate the images with `bash store/harness/render.sh`.

## Package

- `npm run build`, then upload `dist/whosentit-<version>-chrome.zip`.

## Store listing (per language)

- Name and short description come from `src/_locales/<lang>/messages.json` (Portuguese: `pt_BR` and `pt_PT`).
- Detailed description: `store/description.<lang>.txt` (en, es, fr, de, it, pt).
- Category: Privacy & Security (if missing, Tools). Default language: English.
- Icon: `src/icons/icon-128.png`.
- Screenshots (1280x800): `store/screenshots/<lang>/1-amber.png` … `4-ms.png`. Upload in that order.
- Small promo tile (440x280): `store/promo/small-<lang>.png`.
- All names, domains and addresses in the images are fictional (`.example`, documentation IP ranges).

## Privacy practices

- Single purpose: Show the headers of the email the user opens and warn when its sender or its authentication does not add up.
- Permission justification:
  - `storage`: saves two settings on the device (check each email on open; interface language).
  - Host access (content script on `https://mail.google.com/*`): adds the button next to the sender in Gmail and reads the headers of the email the user opens, from Gmail's own page, to check them on the device.
- Remote code: No. All code is in the package.
- Data usage. The Chrome Web Store counts data that is only handled on the device, so declare it:
  - Personally identifiable information (email addresses in the headers).
  - Personal communications (headers of the opened email).
  - Certify the three statements: not sold, not used or transferred for purposes unrelated to the single purpose, not used for creditworthiness or lending.
- Privacy policy URL: https://github.com/0xDanielLopez/whosentit/blob/main/PRIVACY.md

## After approval

- Add the store link to both READMEs.
- Firefox (AMO): `dist/whosentit-<version>-firefox.zip`, same texts and images; test it in Firefox before submitting.
