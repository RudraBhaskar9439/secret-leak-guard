// feeds the dashboard. read-only list of recorded detections.

import { NextResponse } from "next/server";
import { clearDetections, listDetections } from "@/lib/store";

export const dynamic = "force-dynamic";

export async function GET() {
  const detections = listDetections();
  const counts = detections.reduce(
    (acc, d) => {
      acc[d.severity] += 1;
      return acc;
    },
    { critical: 0, high: 0, medium: 0 } as Record<string, number>,
  );
  return NextResponse.json({ detections, counts, total: detections.length });
}

// dashboard "clear" button — wipe the history for a clean slate / fresh take.
export async function DELETE() {
  clearDetections();
  return NextResponse.json({ ok: true });
}
