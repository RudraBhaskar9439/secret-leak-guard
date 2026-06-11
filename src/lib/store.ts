// tiny file-backed store for detections + a dedup cooldown so we don't
// re-alert on the same secret every scan. no database — a single JSON file
// in the pipe's working dir keeps the pipe self-contained.

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { Finding, Severity } from "./detectors";

export interface Detection {
  id: string; // hash of detector+secret
  detector: string;
  label: string;
  severity: Severity;
  redacted: string;
  appName: string;
  windowName: string;
  firstSeen: string; // ISO
  lastSeen: string; // ISO
  count: number;
}

const DATA_DIR = join(process.cwd(), ".data");
const DB_PATH = join(DATA_DIR, "detections.json");

// how long before the same secret can alert again (ms)
const COOLDOWN_MS = 1000 * 60 * 30; // 30 min

interface DB {
  detections: Record<string, Detection>;
}

function load(): DB {
  try {
    if (!existsSync(DB_PATH)) return { detections: {} };
    return JSON.parse(readFileSync(DB_PATH, "utf8")) as DB;
  } catch {
    return { detections: {} };
  }
}

function save(db: DB): void {
  if (!existsSync(DATA_DIR)) mkdirSync(DATA_DIR, { recursive: true });
  writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
}

export function fingerprint(f: Finding): string {
  return createHash("sha256").update(`${f.detector}:${f.raw}`).digest("hex").slice(0, 16);
}

/**
 * Record findings. Returns only the findings that are "fresh" — i.e. new, or
 * seen again after the cooldown — so callers know what to actually alert on.
 */
export function recordFindings(
  findings: Finding[],
  context: { appName: string; windowName: string; nowIso: string },
): Detection[] {
  const db = load();
  const fresh: Detection[] = [];
  const now = Date.parse(context.nowIso);

  for (const f of findings) {
    const id = fingerprint(f);
    const existing = db.detections[id];

    if (existing) {
      const sinceLast = now - Date.parse(existing.lastSeen);
      existing.lastSeen = context.nowIso;
      existing.count += 1;
      existing.appName = context.appName || existing.appName;
      existing.windowName = context.windowName || existing.windowName;
      if (sinceLast > COOLDOWN_MS) fresh.push(existing);
    } else {
      const det: Detection = {
        id,
        detector: f.detector,
        label: f.label,
        severity: f.severity,
        redacted: f.redacted,
        appName: context.appName,
        windowName: context.windowName,
        firstSeen: context.nowIso,
        lastSeen: context.nowIso,
        count: 1,
      };
      db.detections[id] = det;
      fresh.push(det);
    }
  }

  save(db);
  return fresh;
}

export function listDetections(): Detection[] {
  const db = load();
  return Object.values(db.detections).sort(
    (a, b) => Date.parse(b.lastSeen) - Date.parse(a.lastSeen),
  );
}

/** wipe all recorded detections (used by the dashboard "clear" button). */
export function clearDetections(): void {
  save({ detections: {} });
}
