// Generates docs/demo-secrets.txt — a set of FABRICATED secrets for demoing
// secret-leak-guard. The values are assembled from parts at runtime so the
// repository itself never contains a contiguous secret-shaped string (which
// would trip GitHub's secret-scanning push protection — fittingly).
//
//   bun run gen:demo
//
// None of these are real, valid, or in use.

import { writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";

const fake = "Demo0Fake1Notreal2";
const body = `${fake}KeyaBcDeFgHiJkLmNoPqRs`;

// assembled from prefix + body so no literal pattern exists in source
const secrets = {
  aws: "AKIA" + "IOSFODNN7EXAMPLE",
  anthropic: "sk-" + "ant-api03-" + body,
  openai: "sk-" + "proj-" + body + "TuVwX",
  github: "ghp_" + fake + "Token3aBcDeFgHiJkLmNoPq",
  gitlab: "glpat-" + fake + "aBcDeFgHi",
  stripe: "sk_" + "live_" + fake + "aBcDeFgHiJkLmNo",
  google: "AIza" + fake + "KeyaBcDeFgHiJkLmN",
  slack: "xox" + "b-" + fake + "-aBcDeFgHiJkLmNo",
  jwt:
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" +
    "." +
    "eyJzdWIiOiJmYWtlIiwibmFtZSI6ImRlbW8ifQ" +
    "." +
    fake + "SignatureaBcDeF",
  ethKey: "0x" + "4c0883a69102937d6231471b5dbb6204fe512961708279f2e3a8b9c4d5e6f7a1",
  bareHex: "4c0883a69102937d6231471b5dbb6204fe512961708279f2e3a8b9c4d5e6f7a1",
  envLine: "DATABASE_PASSWORD=" + fake + "SuperSecretValue",
  seed:
    "abandon abandon abandon abandon abandon abandon " +
    "abandon abandon abandon abandon abandon about",
};

const content = `FABRICATED SECRETS — DEMO ONLY. None of these are real, valid, or in use.
Show these on screen (Finder Quick Look gives the cleanest OCR) to trigger secret-leak-guard.

# --- vendor API keys ---
${secrets.aws}
${secrets.anthropic}
${secrets.openai}
${secrets.github}
${secrets.gitlab}
${secrets.stripe}
${secrets.google}
${secrets.slack}

# --- structural ---
${secrets.jwt}

-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA${fake}PrivateKeyMaterialaBcDeFgHiJkLmNoPqRsTuVwXyZ
-----END RSA PRIVATE KEY-----

# --- web3 / wallets ---
${secrets.ethKey}
${secrets.bareHex}

# --- .env config ---
${secrets.envLine}

# --- BIP39 recovery phrase ---
WALLET MNEMONIC:
${secrets.seed}
`;

const outDir = join(process.cwd(), "docs");
mkdirSync(outDir, { recursive: true });
const outPath = join(outDir, "demo-secrets.txt");
writeFileSync(outPath, content);
console.log(`✅ wrote ${outPath}`);
console.log("   open it (or Finder Quick Look it) on screen to test secret-leak-guard.");
