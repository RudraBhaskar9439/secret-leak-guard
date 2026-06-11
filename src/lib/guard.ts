// shared scan-and-alert routine used by both the cron route and the realtime
// watcher. pulls recent OCR from screenpipe's REST API, scans it, records
// detections, and fires a native desktop notification for anything fresh.

import { scanText, SEVERITY_RANK, type Finding } from "./detectors";
import { recordFindings, type Detection } from "./store";
import {
  queryOcr,
  ScreenpipeAuthError,
  ScreenpipeUnavailableError,
} from "./screenpipe";
import { desktopNotify } from "./notify";

export { ScreenpipeAuthError, ScreenpipeUnavailableError };

export interface ScanResult {
  scanned: number; // OCR frames scanned
  findings: number; // raw findings this pass
  alerted: Detection[]; // fresh detections we notified on
}

/**
 * Pull OCR text captured in the last `lookbackMs` and scan it.
 * `notify` controls whether we raise a desktop alert.
 */
export async function scanRecent(
  lookbackMs: number,
  opts: { notify?: boolean } = {},
): Promise<ScanResult> {
  const notify = opts.notify ?? true;
  const startTimeIso = new Date(Date.now() - lookbackMs).toISOString();

  const frames = await queryOcr({ startTimeIso, limit: 50, minLength: 8 });

  const alerted: Detection[] = [];
  let findingCount = 0;

  for (const frame of frames) {
    const findings: Finding[] = scanText(frame.text);
    if (!findings.length) continue;
    findingCount += findings.length;

    const fresh = recordFindings(findings, {
      appName: frame.appName,
      windowName: frame.windowName,
      nowIso: frame.timestamp,
    });

    for (const d of fresh) {
      alerted.push(d);
      if (notify) await raiseAlert(d);
    }
  }

  return { scanned: frames.length, findings: findingCount, alerted };
}

async function raiseAlert(d: Detection): Promise<void> {
  const where = d.windowName ? `${d.appName} — ${d.windowName}` : d.appName;
  const title =
    d.severity === "critical"
      ? `🔴 Secret exposed on screen: ${d.label}`
      : `🟠 Possible secret on screen: ${d.label}`;
  const body = `${d.redacted} — seen in ${where}. rotate it if it's real.`;

  try {
    await desktopNotify(title, body);
  } catch (err) {
    console.error("[secret-leak-guard] failed to alert:", err);
  }
}

export { SEVERITY_RANK };
