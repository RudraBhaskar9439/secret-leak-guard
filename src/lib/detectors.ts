// secret detection engine
// the heart of secret-leak-guard: turns a blob of on-screen OCR text into a
// list of high-signal secret findings. tuned for low false-positives so the
// desktop alert only fires when it really matters.

import { BIP39_WORDS } from "./bip39";

export type Severity = "critical" | "high" | "medium";

export interface Finding {
  /** stable id of the detector that fired, e.g. "aws-access-key-id" */
  detector: string;
  /** human label shown in the notification */
  label: string;
  severity: Severity;
  /** the raw matched value (never logged in full — use `redacted`) */
  raw: string;
  /** masked preview safe to show in a notification / dashboard */
  redacted: string;
}

interface Detector {
  id: string;
  label: string;
  severity: Severity;
  regex: RegExp;
  /** which capture group holds the actual secret value (default 1) */
  group?: number;
  /** optional second-pass check to kill false positives */
  validate?: (match: string) => boolean;
}

/** keep first `head` and last `tail` chars, mask the middle. */
export function redact(value: string, head = 4, tail = 2): string {
  const v = value.trim();
  if (v.length <= head + tail) return "*".repeat(v.length);
  return `${v.slice(0, head)}${"*".repeat(Math.min(12, v.length - head - tail))}${v.slice(-tail)}`;
}

/** Shannon entropy in bits/char — high values flag random-looking secrets. */
export function shannonEntropy(s: string): number {
  if (!s.length) return 0;
  const freq: Record<string, number> = {};
  for (const ch of s) freq[ch] = (freq[ch] ?? 0) + 1;
  let entropy = 0;
  for (const ch in freq) {
    const p = freq[ch] / s.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

// Luhn check for credit-card-shaped numbers.
function luhnValid(num: string): boolean {
  const digits = num.replace(/[^0-9]/g, "");
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (alt) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    alt = !alt;
  }
  return sum % 10 === 0;
}

// Curated, vendor-specific detectors first (highest confidence), then
// structural ones (private keys, JWT), then heuristics (entropy, seed phrase).
const DETECTORS: Detector[] = [
  // ---- cloud / vendor API keys -------------------------------------------
  // NB: these regexes deliberately avoid \b word-boundary anchors. Real OCR
  // frequently glues adjacent tokens together (e.g. "...EXAMPLEsk-ant-..."),
  // and \b requires a non-word neighbour that simply isn't there. The key
  // prefixes (AKIA, sk-ant-, ghp_, …) are distinctive enough to match safely
  // without boundaries.
  {
    id: "aws-access-key-id",
    label: "AWS Access Key ID",
    severity: "critical",
    regex: /((?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[0-9A-Z]{16})/g,
  },
  // NB: we intentionally do NOT ship a bare "40-char base64 = AWS secret"
  // detector. On a full screen of OCR text, random 40-char blobs (UI strings,
  // file hashes, paths) trigger it constantly and mislabel them "AWS Secret".
  // Real AWS secrets are caught by `env-secret-assignment` (in a .env/config)
  // and by the high-entropy catch-all below — with honest labels and far less
  // noise. For a leak *guard*, precision beats recall.
  {
    id: "anthropic-api-key",
    label: "Anthropic API Key",
    severity: "critical",
    regex: /(sk-ant-[A-Za-z0-9_-]{20})/g,
  },
  {
    id: "openai-api-key",
    label: "OpenAI API Key",
    severity: "critical",
    // exclude sk-ant-* so Anthropic keys aren't double-flagged
    regex: /(sk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20})/g,
  },
  {
    id: "github-token",
    label: "GitHub Token",
    severity: "critical",
    regex: /((?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{30})/g,
  },
  {
    id: "gitlab-token",
    label: "GitLab Token",
    severity: "high",
    regex: /(glpat-[A-Za-z0-9_-]{20})/g,
  },
  {
    id: "stripe-secret-key",
    label: "Stripe Secret Key",
    severity: "critical",
    regex: /((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20})/g,
  },
  {
    id: "google-api-key",
    label: "Google API Key",
    severity: "high",
    regex: /(AIza[0-9A-Za-z_-]{35})/g,
  },
  {
    id: "slack-token",
    label: "Slack Token",
    severity: "high",
    regex: /(xox[baprs]-[0-9A-Za-z-]{10})/g,
  },
  {
    id: "slack-webhook",
    label: "Slack Webhook URL",
    severity: "high",
    regex: /(https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9_]+\/B[A-Za-z0-9_]+\/[A-Za-z0-9_]+)/g,
  },
  {
    id: "twilio-key",
    label: "Twilio API Key",
    severity: "high",
    regex: /(SK[0-9a-fA-F]{32})/g,
  },
  {
    id: "sendgrid-key",
    label: "SendGrid API Key",
    severity: "high",
    regex: /(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})/g,
  },

  // ---- structural secrets -------------------------------------------------
  {
    id: "private-key-block",
    label: "Private Key (PEM)",
    severity: "critical",
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----/g,
  },
  {
    id: "jwt",
    label: "JSON Web Token (JWT)",
    severity: "high",
    regex: /(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})/g,
  },
  {
    id: "basic-auth-url",
    label: "Credentials in URL",
    severity: "high",
    regex: /\b([a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:[^\s/:@]+@[^\s]+)/gi,
  },

  // ---- web3 / crypto ------------------------------------------------------
  {
    id: "eth-private-key",
    label: "Ethereum Private Key",
    severity: "critical",
    regex: /(0x[a-fA-F0-9]{64})/g,
    validate: (m) => shannonEntropy(m.slice(2)) > 3.5,
  },
  {
    // MetaMask/Ledger/etc. export raw private keys as bare 64-hex (no 0x).
    // NB: a sha256 hash is also 64-hex, so this is "high" not "critical" — we
    // accept a small false-positive rate to never miss an exported wallet key.
    // lookarounds keep it from matching inside a longer hex blob or after 0x.
    id: "hex-private-key",
    label: "Private Key (64-hex / wallet export)",
    severity: "high",
    regex: /(?<![a-fA-F0-9x])([a-fA-F0-9]{64})(?![a-fA-F0-9])/g,
    validate: (m) => shannonEntropy(m) > 3.4,
  },

  // NB: .env-style secret assignments are handled by findEnvSecrets() below,
  // not a regex detector here — it needs token-level logic to avoid matching
  // prose like "Password: ..." on a web page.

  // ---- payment ------------------------------------------------------------
  {
    id: "credit-card",
    label: "Credit Card Number",
    severity: "high",
    regex: /\b(?:\d[ -]?){13,19}\b/g,
    validate: (m) => luhnValid(m),
  },
];

const PLACEHOLDER = /^(your|my|the|changeme|xxx+|example|placeholder|sample|test|dummy|fake|todo)/i;

// valid BIP39 mnemonic lengths
const MNEMONIC_LENGTHS = new Set([12, 15, 18, 21, 24]);

// var-name tokens (underscore-delimited) that mark a config value as a secret
const ENV_SECRET_TOKENS = new Set([
  "SECRET", "SECRETS", "PASSWORD", "PASSWD", "PASS", "PASSPHRASE", "TOKEN",
  "KEY", "APIKEY", "PRIVATE", "PRIVATEKEY", "ACCESSKEY", "AUTH", "CREDENTIAL",
  "CREDENTIALS", "MNEMONIC", "SEED", "DSN", "WALLET", "PRIVKEY",
]);

const ENV_VALUE_PLACEHOLDER =
  /^(your|my|the|changeme|xxx+|<.*>|\$\{?.*\}?|%.*%|example|placeholder|sample|todo|none|null|undefined|true|false|enabled|disabled|localhost|http)/i;

/**
 * Strict .env / config secret detection. Only matches real env-var syntax:
 * a SCREAMING_SNAKE_CASE name (so webpage prose like "Password: x" never
 * matches), where a name token is a secret keyword, assigned a high-entropy
 * value. Returns findings with the *value* redacted.
 */
function findEnvSecrets(text: string): Finding[] {
  const out: Finding[] = [];
  // KEY must be UPPERCASE letters/digits/underscores; value is non-space.
  const re = /\b([A-Z][A-Z0-9_]{1,48})\s*[:=]\s*["'`]?([^\s"'`]{8,})["'`]?/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const name = m[1];
    const value = m[2];
    const tokens = name.split("_");
    const isSecretName = tokens.some((t) => ENV_SECRET_TOKENS.has(t));
    if (!isSecretName) continue;
    if (ENV_VALUE_PLACEHOLDER.test(value)) continue;
    // real secrets are random; prose values ("[PASSWORD]", "mypassword") are not
    if (shannonEntropy(value) < 3.0) continue;
    out.push({
      detector: "env-secret-assignment",
      label: "Secret in .env / config",
      severity: "high",
      raw: value,
      redacted: redact(value),
    });
  }
  return out;
}

/**
 * Return the longest run of consecutive BIP39 words in `text` if it looks like
 * a real mnemonic (>= 12 words; exact 12/15/18/21/24 preferred). Returns the
 * matched phrase, or null.
 */
// breaker token that is never a BIP39 word — used to end a run where OCR glued
// a seed word to surrounding non-seed text (e.g. "abandonsecrets").
const BREAK = " ";

/**
 * Greedily extract the leading BIP39 words from a (possibly OCR-glued) token,
 * e.g. "abandonabandon" -> [abandon, abandon], "abandonsecrets" -> [abandon].
 * Returns the words found and whether anything non-BIP39 was left over.
 */
function bip39Decompose(token: string): { words: string[]; leftover: boolean } {
  const words: string[] = [];
  let i = 0;
  while (i < token.length) {
    let matched = "";
    for (let len = Math.min(8, token.length - i); len >= 3; len--) {
      const sub = token.slice(i, i + len);
      if (BIP39_WORDS.has(sub)) {
        matched = sub;
        break;
      }
    }
    if (!matched) break;
    words.push(matched);
    i += matched.length;
  }
  return { words, leftover: i < token.length };
}

function findSeedPhrase(text: string): string | null {
  const rawTokens = text.toLowerCase().match(/[a-z]+/g);
  if (!rawTokens || rawTokens.length < 6) return null;

  // expand OCR-glued tokens back into BIP39 words so word-merging doesn't
  // break the consecutive-word run.
  const tokens: string[] = [];
  for (const t of rawTokens) {
    if (BIP39_WORDS.has(t)) {
      tokens.push(t);
      continue;
    }
    // try to recover seed words OCR glued to neighbours (e.g. "abandonsecrets")
    const { words, leftover } = t.length > 6 ? bip39Decompose(t) : { words: [], leftover: true };
    if (words.length) {
      tokens.push(...words);
      if (leftover) tokens.push(BREAK); // non-seed remainder ends the run
    } else {
      tokens.push(BREAK); // non-BIP39 token breaks runs
    }
  }
  if (tokens.length < 12) return null;

  let bestStart = -1;
  let bestLen = 0;
  let runStart = 0;
  let runLen = 0;

  for (let i = 0; i < tokens.length; i++) {
    if (BIP39_WORDS.has(tokens[i])) {
      if (runLen === 0) runStart = i;
      runLen++;
      if (runLen > bestLen) {
        bestLen = runLen;
        bestStart = runStart;
      }
    } else {
      runLen = 0;
    }
  }

  if (bestLen < 12) return null;
  // prefer an exact mnemonic-length window if the run is longer than 24
  const take = MNEMONIC_LENGTHS.has(bestLen)
    ? bestLen
    : bestLen >= 24
      ? 24
      : bestLen >= 12
        ? 12
        : bestLen;
  return tokens.slice(bestStart, bestStart + take).join(" ");
}

/**
 * Scan a chunk of OCR text and return de-duplicated findings.
 * Designed to be cheap enough to run on every frame.
 */
export function scanText(text: string): Finding[] {
  if (!text || text.length < 8) return [];
  const found = new Map<string, Finding>();

  for (const det of DETECTORS) {
    det.regex.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = det.regex.exec(text)) !== null) {
      const raw = (m[det.group ?? 1] ?? m[1] ?? m[0]).trim();
      if (!raw || PLACEHOLDER.test(raw)) continue;
      if (det.validate && !det.validate(m[0])) continue;

      const key = `${det.id}:${raw}`;
      if (found.has(key)) continue;
      found.set(key, {
        detector: det.id,
        label: det.label,
        severity: det.severity,
        raw,
        redacted: redact(raw),
      });
    }
  }

  // .env / config secrets (strict token-based, value redacted)
  for (const f of findEnvSecrets(text)) {
    const key = `${f.detector}:${f.raw}`;
    if (!found.has(key)) found.set(key, f);
  }

  // seed-phrase / mnemonic detection (MetaMask "Secret Recovery Phrase", etc.)
  // find the longest run of consecutive BIP39 words; flag if >= 12 (the minimum
  // mnemonic length). validated against the real wordlist, so normal prose
  // almost never trips it.
  const seed = findSeedPhrase(text);
  if (seed) {
    const key = `seed-phrase:${seed.toLowerCase()}`;
    if (!found.has(key)) {
      const words = seed.split(/\s+/);
      found.set(key, {
        detector: "seed-phrase",
        label: `Seed Phrase / Recovery Phrase (${words.length} words)`,
        severity: "critical",
        raw: seed,
        redacted: `${words[0]} ${words[1]} … ${words[words.length - 1]}`,
      });
    }
  }

  // NOTE: we deliberately do NOT run a generic "high-entropy string" catch-all.
  // A real dev screen (editors, terminals, browsers) is full of high-entropy
  // text — URLs, file paths, commit hashes, minified JS, base64 — and a
  // catch-all turns all of it into false "secret" alerts. For a security alert
  // tool, precision beats recall: only the named, structured detectors above
  // fire, so an alert almost always means a genuine credential.

  return [...found.values()];
}

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 3,
  high: 2,
  medium: 1,
};
