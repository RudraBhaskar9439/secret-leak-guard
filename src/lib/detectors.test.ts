// run with: bun test
import { expect, test, describe } from "bun:test";
import { scanText, redact, shannonEntropy } from "./detectors";

function detectors(text: string) {
  return scanText(text).map((f) => f.detector);
}

// Test fixtures are assembled from parts so the repo never contains a
// contiguous secret-shaped literal (which would trip GitHub secret scanning —
// fitting for this project). All values are fabricated.
const FIX = {
  anthropic: "sk-" + "ant-api03-abcDEF123456_ghiJKL7890mno",
  githubPat: "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz",
  stripe: "sk_" + "live_51HxyzABCDEFGHIJKLMNOPQRST",
};

describe("vendor keys", () => {
  test("detects AWS access key id", () => {
    expect(detectors("export AWS_KEY=AKIAIOSFODNN7EXAMPLE")).toContain("aws-access-key-id");
  });

  test("detects Anthropic key", () => {
    expect(detectors(`ANTHROPIC_API_KEY=${FIX.anthropic}`)).toContain("anthropic-api-key");
  });

  test("Anthropic key is not also flagged as OpenAI", () => {
    const ds = detectors(FIX.anthropic);
    expect(ds).toContain("anthropic-api-key");
    expect(ds).not.toContain("openai-api-key");
  });

  test("detects GitHub PAT", () => {
    expect(detectors(FIX.githubPat)).toContain("github-token");
  });

  test("detects Stripe live key", () => {
    expect(detectors(FIX.stripe)).toContain("stripe-secret-key");
  });
});

describe("structural", () => {
  test("detects PEM private key", () => {
    expect(detectors("-----BEGIN RSA PRIVATE KEY-----")).toContain("private-key-block");
  });

  test("detects JWT", () => {
    const jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123456ghi";
    expect(detectors(jwt)).toContain("jwt");
  });
});

describe("web3", () => {
  test("detects ETH private key", () => {
    const pk = "0x4c0883a69102937d6231471b5dbb6204fe512961708279f2e3a8b9c4d5e6f7a1";
    expect(detectors(pk)).toContain("eth-private-key");
  });

  test("detects bare 64-hex private key (MetaMask export style)", () => {
    const pk = "4c0883a69102937d6231471b5dbb6204fe512961708279f2e3a8b9c4d5e6f7a1";
    expect(detectors(pk)).toContain("hex-private-key");
  });

  test("detects a 12-word BIP39 seed phrase", () => {
    const phrase =
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    const f = scanText(phrase).find((x) => x.detector === "seed-phrase");
    expect(f).toBeTruthy();
    expect(f?.severity).toBe("critical");
  });

  test("detects a seed phrase even when OCR glues words together", () => {
    // real OCR output merges adjacent words: "abandonabandon", "abandonabout"
    const ocr =
      "abandon abandonabandon abandon abandon abandon abandon abandon abandon abandon abandonabout";
    expect(detectors(ocr)).toContain("seed-phrase");
  });

  test("ignores normal prose as a seed phrase", () => {
    const prose =
      "the project ships next week and the whole team is excited about the launch event tonight";
    expect(detectors(prose)).not.toContain("seed-phrase");
  });
});

describe("env assignments report the value, not the var name", () => {
  test("redacted preview is the secret value", () => {
    const f = scanText("DATABASE_PASSWORD=s3cr3tP@ssw0rdValue123").find(
      (x) => x.detector === "env-secret-assignment",
    )!;
    expect(f.raw).toBe("s3cr3tP@ssw0rdValue123"); // value, not "DATABASE_PASSWORD"
    expect(f.redacted).not.toContain("DATABASE");
  });

  test("does NOT match webpage prose (case-insensitive labels)", () => {
    // these are the kind of false positives that showed up while watching YouTube
    expect(scanText("Password: forgot your password again today")).toHaveLength(0);
    expect(scanText("monkey: a long banana sentence here")).toHaveLength(0);
    expect(scanText("the author: somebody wrote this article")).toHaveLength(0);
    expect(scanText("PRIMARY_KEY: user")).toHaveLength(0); // low-entropy / short
  });
});

describe("noise control", () => {
  test("ignores placeholders", () => {
    expect(scanText("API_KEY=your_api_key_here")).toHaveLength(0);
    expect(scanText("TOKEN=changeme")).toHaveLength(0);
  });

  test("ignores low-entropy assignments", () => {
    expect(scanText("PASSWORD=aaaaaaaa")).toHaveLength(0);
  });

  test("clean prose produces nothing", () => {
    expect(scanText("the quick brown fox jumps over the lazy dog repeatedly")).toHaveLength(0);
  });
});

describe("helpers", () => {
  test("redact masks the middle", () => {
    const r = redact("AKIAIOSFODNN7EXAMPLE");
    expect(r.startsWith("AKIA")).toBe(true);
    expect(r.endsWith("LE")).toBe(true);
    expect(r).toContain("*");
    expect(r).not.toContain("IOSFODNN"); // middle is hidden
  });

  test("entropy is higher for random strings", () => {
    expect(shannonEntropy("aaaaaaaa")).toBeLessThan(shannonEntropy("aZ3$kP9!qXm2"));
  });
});
