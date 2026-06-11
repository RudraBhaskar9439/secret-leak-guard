// realtime watcher — for live demos and anyone who wants sub-second alerts
// instead of the 1-minute cron. polls screenpipe OCR every 2s and alerts the
// instant a secret appears on screen.
//
//   bun run scripts/realtime.ts
//
// uses the exact same detection + alert path as the cron route.

import {
  scanRecent,
  ScreenpipeUnavailableError,
  ScreenpipeAuthError,
} from "../src/lib/guard";
import { scanText } from "../src/lib/detectors";
import { recordFindings } from "../src/lib/store";
import { desktopNotify } from "../src/lib/notify";

const POLL_MS = 2000;
const LOOKBACK_MS = 6000;
const BACKOFF_MS = 5000; // slower poll while screenpipe is down

let running = true;
let warnedDown = false;
process.on("SIGINT", () => {
  console.log("\n[secret-leak-guard] stopping realtime watcher…");
  running = false;
});

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// --demo: prove the detect → alert path end-to-end WITHOUT screenpipe.
// feeds a sample "screen" of text through the real engine and fires a real
// desktop notification. great for a guaranteed-working recording.
async function runDemo() {
  // secrets assembled from parts so no literal secret pattern sits in the repo
  const anthropic = "sk-" + "ant-api03-aBcDeF1234567890aBcDeF1234567890ghIJ";
  const sample = [
    "$ aws configure",
    "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
    `ANTHROPIC_API_KEY="${anthropic}"`,
    "ETH_PRIVATE_KEY=0x4c0883a69102937d6231471b5dbb6204fe512961708279f2e3a8b9c4d5e6f7a1",
    "this line is harmless prose and should not fire",
  ].join("\n");

  console.log("[secret-leak-guard] DEMO MODE — scanning a sample screen (no screenpipe needed)\n");
  const findings = scanText(sample);
  const fresh = recordFindings(findings, {
    appName: "Terminal",
    windowName: "demo",
    nowIso: new Date().toISOString(),
  });

  for (const d of fresh) {
    console.log(
      `⚠️  ${d.severity.toUpperCase().padEnd(8)} ${d.label.padEnd(28)} ${d.redacted}  (${d.appName})`,
    );
    await desktopNotify(
      d.severity === "critical"
        ? `🔴 Secret exposed on screen: ${d.label}`
        : `🟠 Possible secret on screen: ${d.label}`,
      `${d.redacted} — seen in ${d.appName}. rotate it if it's real.`,
    );
    await sleep(900); // stagger so each notification is visible
  }
  console.log(`\n[secret-leak-guard] demo done — ${fresh.length} secrets detected & alerted.`);
}

async function loop() {
  console.log("[secret-leak-guard] realtime watcher armed — polling every 2s.");
  console.log("flash an API key / .env / private key on screen to test.\n");

  while (running) {
    const started = Date.now();
    try {
      const { scanned, alerted } = await scanRecent(LOOKBACK_MS, { notify: true });
      if (warnedDown) {
        console.log("\n[secret-leak-guard] reconnected to screenpipe ✓\n");
        warnedDown = false;
      }
      if (alerted.length) {
        for (const d of alerted) {
          console.log(
            `⚠️  ${d.severity.toUpperCase().padEnd(8)} ${d.label.padEnd(28)} ${d.redacted}  (${d.appName})`,
          );
        }
      } else {
        process.stdout.write(`\r[ok] scanned ${scanned} frames — clean.   `);
      }
    } catch (err) {
      if (err instanceof ScreenpipeAuthError) {
        console.error(`\n🔑 ${err.message}\n`);
        running = false;
        break;
      }
      if (err instanceof ScreenpipeUnavailableError) {
        if (!warnedDown) {
          warnedDown = true;
          console.log(
            "\n⏳ waiting for screenpipe…\n" +
              "   the Screenpipe desktop app must be running and recording.\n" +
              "   open it (it serves the local API on http://localhost:3030), then this will pick up automatically.\n" +
              "   download: https://screenpipe.com\n",
          );
        }
        await sleep(BACKOFF_MS);
        continue;
      }
      console.error("[secret-leak-guard] poll error:", err instanceof Error ? err.message : err);
    }
    const elapsed = Date.now() - started;
    await sleep(Math.max(0, POLL_MS - elapsed));
  }
}

if (process.argv.includes("--demo")) {
  runDemo();
} else {
  loop();
}
