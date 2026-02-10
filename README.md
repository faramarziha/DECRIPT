# NPVT to V2Ray Web Converter

A lightweight Persian web app that:

- accepts VPV Tunnel-like NPVT input,
- tries to parse JSON / URI / key-value / base64-wrapped payloads,
- extracts critical fields like `IP/Host`, `SNI`, and `Method`,
- generates a best-effort V2Ray outbound JSON when enough fields are detected.

## Run locally

No build step needed:

```bash
python3 -m http.server 8000
```

Then open `http://localhost:8000`.

## Notes

NPVT can be proprietary or encrypted. If full conversion is not possible, the app still reports extracted fields for manual use.
