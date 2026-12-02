# Palimpsest

Palimpsest encrypts short text in your browser. It supports passphrase-based AES-256-GCM and post-quantum ML-KEM-768 encryption with ML-DSA-65 signatures.

## Back up and restore keys

1. Open **Generate ML-KEM and ML-DSA key pairs** and generate your keys.
2. Set a unique backup passphrase of at least 16 characters, confirm it, and select **Download encrypted backup**.
3. Keep the backup file and its passphrase in separate secure locations. The file is encrypted in your browser and is not uploaded.
4. To restore, enter the backup passphrase, select **Restore from backup file**, and choose the JSON backup.

Losing the backup passphrase means losing access to its keys. Do not send a private key or backup passphrase to anyone. Backups protect against loss, but malware or a compromised device can still expose keys while they are in use.

## Verify public keys

The app displays the SHA-256 fingerprint of public keys it generates or accepts. Before encrypting or verifying a signature, compare the displayed fingerprint with the key owner through a separate trusted channel, such as an in-person exchange or a call to a number you already trust. A fingerprint received in the same message as the key does not establish trust.

## Protect this project

- Enable GitHub two-factor authentication under **Profile → Settings → Password and authentication → Two-factor authentication**. Prefer a passkey/security key or authenticator app, and store GitHub recovery codes somewhere safe and offline.
- In the repository's **Settings → Rules → Rulesets**, consider a ruleset for `main` that requires pull requests and blocks force pushes and branch deletion. Review each change before merging.
- Enable available secret-scanning and push-protection options under **Settings → Code security and analysis**.
- Review repository changes and the GitHub Pages deployment before relying on an update.

## Hosting and limitations

The page uses a restrictive Content Security Policy and local, pinned cryptography bundles. GitHub Pages does not let this project set all response security headers; in particular, the page cannot enforce `frame-ancestors` with a meta CSP. Moving to a host that supports response headers would allow stricter framing and related controls.

This application and its cryptographic implementation have not had an independent security audit. It has no server-side key storage or recovery. Treat the browser, device, hosting account, published source, and public-key exchange as part of the trust boundary; do not rely on this app alone for highly sensitive or irreplaceable material.

## Vendored cryptography

The local ESM bundles are pinned to `@noble/post-quantum` 0.7.1 and were retrieved from the versioned esm.sh bundle endpoints. They have no external module imports:

- `ml-kem.bundle.mjs` — SHA-256 `31AF65690124D49C0C7D348870724C0ABEAC586DFCC059C0CC2547DD119F7D24`
- `ml-dsa.bundle.mjs` — SHA-256 `2A94C77DC60E2322E421671FA0761D3292349A1BC55F1271F0302C1F7B7060B2`

Bundle headers retain upstream MIT attribution. The MIT license texts for `@noble/post-quantum` and bundled `@noble/curves` code are included in this repository. Review upstream source and rebuild or re-verify the bundles before updating the pinned version.
