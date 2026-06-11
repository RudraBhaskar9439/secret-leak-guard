// direct REST client for the screenpipe local API.
//
// we don't use @screenpipe/js at runtime because (a) the published SDK can't
// send the Bearer token that newer screenpipe builds require, and (b) talking
// to the documented REST endpoint directly keeps this pipe self-contained and
// version-proof. auth is optional: if SCREENPIPE_API_KEY is set we send it,
// otherwise we call the API unauthenticated (older builds / auth disabled).

const BASE_URL = process.env.SCREENPIPE_URL ?? "http://localhost:3030";
const API_KEY = process.env.SCREENPIPE_API_KEY ?? "";

export class ScreenpipeUnavailableError extends Error {
  constructor() {
    super(`cannot reach screenpipe on ${BASE_URL} — is it running and recording?`);
    this.name = "ScreenpipeUnavailableError";
  }
}

export class ScreenpipeAuthError extends Error {
  constructor() {
    super(
      "screenpipe rejected the request (401/403). this build requires an API key.\n" +
        "  1. get it:   screenpipe auth token\n" +
        "  2. run with: SCREENPIPE_API_KEY=<token> bun run realtime",
    );
    this.name = "ScreenpipeAuthError";
  }
}

export interface OcrFrame {
  text: string;
  appName: string;
  windowName: string;
  timestamp: string;
}

function headers(): Record<string, string> {
  return API_KEY ? { Authorization: `Bearer ${API_KEY}` } : {};
}

/** Pull OCR text captured since `startTimeIso`. Returns normalized frames. */
export async function queryOcr(params: {
  startTimeIso: string;
  limit?: number;
  minLength?: number;
}): Promise<OcrFrame[]> {
  const url = new URL("/search", BASE_URL);
  // OCR (screenshot text). NB: this Screenpipe build rejects "ocr+ui"; the UI
  // (accessibility) layer also requires a permission that's often off, so we
  // stick to OCR, which is universally available.
  url.searchParams.set("content_type", "ocr");
  url.searchParams.set("start_time", params.startTimeIso);
  url.searchParams.set("limit", String(params.limit ?? 50));
  url.searchParams.set("min_length", String(params.minLength ?? 8));

  let res: Response;
  try {
    res = await fetch(url, { headers: headers() });
  } catch {
    // connection refused / DNS / network — screenpipe isn't up
    throw new ScreenpipeUnavailableError();
  }

  if (res.status === 401 || res.status === 403) throw new ScreenpipeAuthError();
  if (!res.ok) throw new Error(`screenpipe API error: ${res.status} ${res.statusText}`);

  const json = (await res.json()) as { data?: unknown[] };
  const data = Array.isArray(json.data) ? json.data : [];

  const frames: OcrFrame[] = [];
  for (const raw of data) {
    const item = raw as { type?: string; content?: Record<string, unknown> };
    const kind = (item.type ?? "").toUpperCase();
    // accept both OCR (screenshot text) and UI (accessibility text) items
    if ((kind !== "OCR" && kind !== "UI") || !item.content) continue;
    const c = item.content;
    // REST returns snake_case; be defensive and accept camelCase too.
    // UI items sometimes carry text under `text` or `ocr_text`.
    const text = (c.text as string) ?? (c.ocr_text as string) ?? "";
    if (!text) continue;
    frames.push({
      text,
      appName: (c.app_name as string) ?? (c.appName as string) ?? "unknown app",
      windowName: (c.window_name as string) ?? (c.windowName as string) ?? "",
      timestamp: (c.timestamp as string) ?? new Date().toISOString(),
    });
  }
  return frames;
}
