# sym2fa key export

A single-page web app that turns a **Google Authenticator export QR** into a
`sym2fa-keys.txt` file for [sym2fa](https://github.com/resymbian/Sym2FA), the
J2ME authenticator for feature phones.

It runs entirely in the browser: the QR code, the protobuf payload and the
secrets never leave the phone or computer. There is no backend and no
analytics.

## What it does

1. Reads the export QR with the rear camera, from an uploaded photo, or from a
   pasted `otpauth-migration://` link.
2. Decodes the `otpauth-migration` protobuf (the format Google Authenticator
   uses for "Transfer accounts → Export accounts").
3. Merges multiple QR codes when the export is split into batches.
4. Shows every account, hides the secrets by default, and marks accounts that
   sym2fa cannot generate (anything other than SHA1 with 6 or 8 digits).
5. Downloads a plain-text key file with one `otpauth://` URI per line — the
   format accepted by **sym2fa → Import TXT**.

## Camera access needs HTTPS

Browsers only allow `getUserMedia` in a secure context. The production
deployment on Cloudflare Pages is HTTPS, so the camera works there. For local
development, serve the directory from `localhost`:

```sh
python3 -m http.server 8000
# open http://localhost:8000
```

`file://` pages cannot use the camera; image upload and pasted links still
work, but use the local server for the full experience.

## Reading photos

Image decoding tries the full image at several resolutions, two centre crops
and three rotations, using [jsQR](https://github.com/cozmo/jsQR) with both
normal and inverted bitmaps. For a photo, keep the whole QR in frame, hold the
phone parallel to the screen and avoid glare: a screenshot of the export
screen is the most reliable input.

On browsers with the native `BarcodeDetector` (Chrome on Android), the live
camera uses it and falls back to jsQR; the rest use jsQR for every frame.
Camera frames are scanned at up to 1400 px so dense export codes stay legible.

## Layout

The page is a phone column: `max-width: 430px` centred, and it stays that
width on desktop instead of stretching. Navigation happens in bottom sheets
that slide up from the bottom edge (camera, paste link, results); each one can
be dragged down to dismiss, and dropping the results sheet starts over.
The hero uses the resymbian logo from `hosted.inled.es`.

## Deployment

The site is deployed with **Cloudflare Pages**, connected to this repository.
There is no build step: the publish directory is the repository root, so
`index.html`, `styles.css`, `app.js`, `migration.js` and `vendor/` are served
as they are. Every push to `main` redeploys automatically. No GitHub Actions
workflow is needed, and GitHub Pages is not used.

## Development

No build step or dependencies. The QR decoder is vendored as
`vendor/jsQR.js` (Apache-2.0, see `vendor/LICENSE-jsQR`).

```sh
node --test test/migration.test.mjs
```

The tests cover the base32 encoder, a Google Authenticator payload, the
migration URI parser, unsupported algorithms, 8-digit keys, HOTP counters and
the generated TXT.

## TXT format

```
# sym2fa key export
# One otpauth:// URI per line. Keep this file private; it contains your secrets.
otpauth://totp/Google:alice%40gmail.com?secret=JBSWY3DPEHPK3PXP&issuer=Google&algorithm=SHA1&digits=6&period=30
otpauth://hotp/GitHub:alice?secret=MZXW6YTBOI&issuer=GitHub&algorithm=SHA1&digits=6&counter=3
```

Only SHA1 keys with 6 or 8 digits are written. Accounts using SHA256, SHA512
or MD5 remain in Google Authenticator; the page lists them as "Not
compatible" rather than exporting codes that would not work.

## License

MIT for this app. jsQR is Apache-2.0 and keeps its own license in
`vendor/LICENSE-jsQR`.
