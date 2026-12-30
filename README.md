# HarmonyOS Web Installer (Web-Pairing Console)

Static **web-only** Rosé Pine web pairing & local WebCrypto HAP signing console for HarmonyOS wireless debugging.

## What Is Included

- Static HTML/CSS/ES module assets (`index.html`, `app.html`, `auth-done.html`, Rosé Pine Dawn/Main design tokens, pairing state machine, and local IndexedDB/WebCrypto vault).
- Pure-JS browser WebCrypto HAP signer (`vendor/hap_signer.mjs`).
- Deterministic file checksums (`SHA256SUMS.txt`, verifiable via `sha256sum -c SHA256SUMS.txt`).

## Security & Privacy

- All cryptographic operations and credentials remain local in your browser (`127.0.0.1:41761` local console or offline demo mode at `app.html?demo=1`).
- This repository contains static web assets only — no `.hap` binaries, no native binaries, and no signing keys or certificates.
