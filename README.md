# Ashleaf

> **WORK IN PROGRESS – version 0.0.1.** Not tested on real phones and not audited. Testing on GrapheneOS
> Pixels starts in 2027. Do not rely on Ashleaf to protect real communication before the hardware tests and an
> independent audit are published.

Serverless peer-to-peer messenger for Android. Runs only on official **GrapheneOS on a Google Pixel**, checked
with hardware attestation. No servers, no accounts, no phone numbers. Messages travel over Tor onion services
inside post-quantum libsignal sessions, with cover traffic.

- **Text messages**: typed with the app's own keyboard, sent as fixed-size frames, shown only while your finger
  is on the message, kept for at most 7 days.
- **Pad messages** (optional): encrypted by hand on paper with a one-time pad; the phone only carries
  five-digit groups.

**Website:** https://finland93.github.io/ashleaf/ – user guide, security design, development and testing.

## Repository

| Path | Contents |
|---|---|
| `apk/` | Signed APK and its `SHA256SUMS` |
| `source/` | Full source code of the app |
| `*.html` | The website (GitHub Pages) |
| `LICENSE` | GNU AGPL v3 |

## Verify the APK

Signing certificate SHA-256 fingerprint:

```
5e78b8f615bbd381fa28ca58a2128aa0770dadfd643ed8d45395d17a30909a2c
```

Check it with `apksigner verify --print-certs ashleaf-0.0.1.apk`. If it differs, do not install. The same
value is on the website. Android refuses any update signed with a different key.

## Build it yourself

The build is reproducible: your APK must match the published one exactly, apart from the signature.

1. In `source/`, run `scripts/release/release-build.sh` (Linux) or `scripts/release/release-build.ps1` (Windows).
   It builds the release APK twice from a clean state and requires identical results.
2. Compare with the published APK (Linux):
   `scripts/release/compare-apk.sh ../apk/ashleaf-0.0.1.apk app/build/outputs/apk/release/app-release-unsigned.apk 5e78b8f615bbd381fa28ca58a2128aa0770dadfd643ed8d45395d17a30909a2c`
   On Windows: `scripts/release/compare-apk.ps1 -Published ..\apk\ashleaf-0.0.1.apk -Built app\build\outputs\apk\release\app-release-unsigned.apk`

Requirements are listed on the website under Development and testing.

## Reporting problems

- **Security vulnerabilities:** privately via **Security → Report a vulnerability**. Never in a public issue.
  See `SECURITY.md`.
- **Bugs:** Issues, using the bug report form. Never include pairing words, safety numbers, onion addresses,
  message text or any personal data.
- **Questions and ideas:** Discussions.

## License

Copyright (C) 2026 The Ashleaf authors.

This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero
General Public License as published by the Free Software Foundation, version 3 only.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the
implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU Affero General Public
License (sections 15 and 16: disclaimer of warranty and limitation of liability). The full text is in `LICENSE`.
