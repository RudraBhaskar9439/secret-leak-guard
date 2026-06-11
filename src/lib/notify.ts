// desktop notifications without any external dependency.
// on macOS we shell out to osascript; elsewhere we log. this keeps alerts
// working even if screenpipe's own notify endpoint is unavailable/authed.

import { execFile } from "node:child_process";
import { platform } from "node:os";

function sanitize(s: string): string {
  // osascript strings can't contain unescaped quotes/newlines
  return s.replace(/[\\"]/g, " ").replace(/\s+/g, " ").trim().slice(0, 200);
}

export async function desktopNotify(title: string, body: string): Promise<void> {
  if (platform() === "darwin") {
    const script = `display notification "${sanitize(body)}" with title "${sanitize(title)}" sound name "Funk"`;
    await new Promise<void>((resolve) => {
      execFile("osascript", ["-e", script], () => resolve());
    });
    return;
  }
  // non-macOS fallback: just log loudly
  console.log(`\n🔔 ${title}\n   ${body}\n`);
}
