// cron entrypoint — screenpipe calls this on the schedule in pipe.json.
// scans the last ~70s of OCR (slightly more than the 60s cron interval so we
// never miss a frame between runs) and alerts on anything fresh.

import { NextResponse } from "next/server";
import { scanRecent } from "@/lib/guard";

export const dynamic = "force-dynamic";
export const maxDuration = 30;

export async function GET() {
  try {
    const result = await scanRecent(70_000, { notify: true });
    return NextResponse.json({ ok: true, ...result });
  } catch (err) {
    console.error("[secret-leak-guard] scan failed:", err);
    return NextResponse.json(
      { ok: false, error: err instanceof Error ? err.message : String(err) },
      { status: 500 },
    );
  }
}

// allow manual trigger from the dashboard "scan now" button
export const POST = GET;
