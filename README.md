# NPVT to V2Ray Web Converter

A lightweight Persian web app that:

- accepts VPV Tunnel-like NPVT input,
- understands NPVT1 encrypted container format (`NPVT1 + base64 chunks`),
- tries to decrypt NPVT1 with user-provided passphrase (best effort),
- extracts critical fields like `IP/Host`, `SNI`, and `Method`,
- generates a best-effort V2Ray outbound JSON when enough fields are detected.

## Run locally

No build step needed:

```bash
python3 -m http.server 8000
```

Then open `http://localhost:8000/index.html`.

## Notes

- NPVT can be proprietary/encrypted with vendor-specific algorithm.
- For NPVT1, this project attempts common AES derivation/decrypt patterns in-browser.
- If decryption fails, the app still reports NPVT container structure and extracted hints.
