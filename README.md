# 🛡️ secret-leak-guard

**A [Screenpipe](https://screenpipe.com) pipe that watches your screen and alerts you the moment a credential is exposed** — an API key, a `.env` value, a private key, a JWT, a wallet seed phrase. Local, private, on-device.

Screenpipe already redacts PII (cards, SSNs) before storage. This extends that idea to the thing developers actually leak: **credentials.** You paste a key into the wrong window, screen-share a `.env`, reveal a MetaMask recovery phrase on a call — and within a couple of seconds, a desktop notification tells you, *before* it lands in a recording, a stream, or someone else's eyes.

> One operation a human should never have to think about: *"did I just leak a secret?"*

---

## Demo

`secret-leak-guard` reads the text Screenpipe OCRs off your screen, scans it with a precision-tuned detection engine, and fires a native desktop alert (plus a live dashboard) for any real credential — redacting the value before it's ever stored.

```
┌──────────────┐    ┌───────────────┐    ┌──────────────────┐    ┌──────────────────────┐
│  your screen │ ─▶ │  Screenpipe   │ ─▶ │  secret-leak-    │ ─▶ │  🔔 desktop alert    │
│ (any app)    │    │  OCR @ :3030  │    │  guard engine    │    │  + live dashboard    │
└──────────────┘    └───────────────┘    └──────────────────┘    └──────────────────────┘
                                          regex · entropy · Luhn
                                          BIP39 · redaction · dedup
```

---

## What it catches

| Category | Examples |
|---|---|
| **Cloud / vendor keys** | AWS access keys, Anthropic, OpenAI, GitHub & GitLab tokens, Stripe, Google, Slack, Twilio, SendGrid |
| **Structural secrets** | PEM private keys, JWTs, credentials embedded in URLs |
| **Web3 / wallets** | Ethereum private keys (`0x…`), bare 64-hex keys (MetaMask/Ledger export), and **BIP39 seed / recovery phrases** validated against the real 2048-word wordlist |
| **Config** | `.env`-style `DATABASE_PASSWORD=…`, `API_KEY=…` assignments |
| **Payment** | Luhn-valid card numbers |

**Precision over recall.** A security *alert* tool is only useful if you trust the alerts, so the engine is tuned hard against false positives:

- Placeholders (`your_api_key_here`, `changeme`, `${VAR}`) and low-entropy values are ignored.
- `.env` matching requires real `SCREAMING_SNAKE_CASE` syntax with a secret keyword token — so webpage prose like `Password: subscribe below` never fires.
- There is **no** generic "high-entropy string" catch-all, because a real dev screen is full of high-entropy junk (URLs, hashes, minified JS).
- Every matched value is **redacted before it's stored or displayed** — the guard never persists your actual secret.

## Built for real OCR, not clean test strings

The interesting engineering here is that **real screen OCR is messy**, and the detectors are built to survive it:

- **Glued tokens.** OCR routinely concatenates adjacent text (`…EXAMPLEsk-ant-api03…`). Detectors match without word-boundary anchors so fused keys are still caught.
- **Merged words.** OCR drops spaces inside seed phrases (`abandonabandon`). The BIP39 detector greedily decomposes glued tokens back into valid words before counting the 12-word run.
- **Character noise.** Long random keys get mangled, so detection leans on distinctive prefixes (`AKIA`, `ghp_`, `sk-ant-`) and dictionary words (seed phrases) that survive OCR.

These aren't hypotheticals — each was found by running the engine against Screenpipe's actual captured frames, and each has a regression test.

## Architecture

```
src/lib/detectors.ts   — the detection engine: ~18 vendor/structural detectors,
                         Shannon-entropy scoring, Luhn validation, BIP39
                         seed-phrase decomposition, redaction
src/lib/screenpipe.ts  — direct REST client for Screenpipe's local API
                         (localhost:3030), Bearer-auth aware
src/lib/guard.ts       — pulls recent OCR, scans it, raises alerts
src/lib/notify.ts      — native macOS notifications (osascript), zero deps
src/lib/store.ts       — file-backed detection log + 30-min dedup cooldown
src/app/page.tsx       — live dashboard (armed status, severity feed, flash-in)
src/app/api/scan       — scan endpoint (also the pipe cron entrypoint)
scripts/realtime.ts    — standalone watcher + offline `--demo` mode
```

It talks to Screenpipe's REST API **directly** rather than through `@screenpipe/js` (the published SDK can't send the Bearer token newer builds require), and fires **native** notifications, so alerts work regardless of Screenpipe's own notify endpoint.

## Run it

```bash
bun install
```

**See the engine instantly (no Screenpipe needed):**

```bash
bun run demo     # runs sample secrets through the real engine + fires alerts
```

**Live screen watching.** Install [Screenpipe](https://screenpipe.com) (free CLI for personal use) and start it:

```bash
npx screenpipe          # capture + OCR, serves localhost:3030
```

Newer builds require an API key (`screenpipe auth token`). Then launch the dashboard:

```bash
SCREENPIPE_API_KEY=<token> bun dev      # http://localhost:3000
```

Show a secret on screen — e.g. a BIP39 phrase, or `AKIAIOSFODNN7EXAMPLE` — and it appears in the dashboard with a desktop alert within a few seconds.

Generate a full set of **fabricated** test secrets (assembled at runtime so the repo never contains a real-looking key — which would trip secret scanners):

```bash
bun run gen:demo     # writes docs/demo-secrets.txt — Quick Look it on screen to test
```

Config via env: `SCREENPIPE_URL`, `SCREENPIPE_API_KEY`.

> **A note on latency:** detection is bounded by OCR — Screenpipe samples the screen, so a secret must be visible for a capture cycle (~1–5s depending on hardware). This guards against the real leak vectors — an open `.env` during a screen-share, a key pasted in the wrong window — which live on screen for seconds to minutes.

## Test

```bash
bun test     # 19 tests
```

Covers vendor-key detection, structural secrets, web3 keys, **and** the cases that matter most for a security tool: noise control (placeholders, prose, low-entropy strings must **not** fire) and OCR robustness (glued keys, merged seed-phrase words).

## Privacy

Everything runs on-device. The guard reads OCR that Screenpipe already captured locally, redacts any matched secret before writing it to `.data/detections.json`, and sends nothing anywhere. `.data/` is gitignored.

## Why this exists

I'm a GSoC mentor for [OWASP](https://owasp.org) and a DeFi founder — I live in terminals, `.env` files, and wallets, where leaked credentials are the most common and most damaging mistake in software. Screenpipe is the first tool that actually *sees what I see*, which makes it the right place to catch a leak at the source. So I built the thing I wanted: a guard that makes *"don't leak a secret"* something you no longer have to think about.

---

Built on [Screenpipe](https://screenpipe.com) by **Rudra Bhaskar** · [GitHub](https://github.com/RudraBhaskar9439)
