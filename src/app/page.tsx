"use client";

import { useCallback, useEffect, useRef, useState } from "react";

type Severity = "critical" | "high" | "medium";

interface Detection {
  id: string;
  label: string;
  severity: Severity;
  redacted: string;
  appName: string;
  windowName: string;
  firstSeen: string;
  lastSeen: string;
  count: number;
}

const SEV: Record<Severity, { color: string; ring: string; tag: string }> = {
  critical: { color: "#ff4d4d", ring: "rgba(255,77,77,.18)", tag: "CRITICAL" },
  high: { color: "#ffa033", ring: "rgba(255,160,51,.16)", tag: "HIGH" },
  medium: { color: "#ffd633", ring: "rgba(255,214,51,.14)", tag: "MEDIUM" },
};

function timeAgo(iso: string): string {
  const s = Math.max(0, Math.floor((Date.now() - Date.parse(iso)) / 1000));
  if (s < 5) return "just now";
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  return `${Math.floor(s / 3600)}h ago`;
}

export default function Dashboard() {
  const [detections, setDetections] = useState<Detection[]>([]);
  const [counts, setCounts] = useState({ critical: 0, high: 0, medium: 0 });
  const [armed, setArmed] = useState(true);
  const [status, setStatus] = useState<"scanning" | "idle" | "error" | "auth">("idle");
  const [lastScanned, setLastScanned] = useState(0);
  const [tick, setTick] = useState(0); // re-render for relative times
  const seen = useRef<Set<string>>(new Set());
  const [flash, setFlash] = useState<Set<string>>(new Set());

  const refresh = useCallback(async () => {
    const res = await fetch("/api/detections", { cache: "no-store" });
    const data = await res.json();
    const list: Detection[] = data.detections ?? [];
    // flash rows we haven't seen before
    const fresh = list.filter((d) => !seen.current.has(d.id));
    if (fresh.length) {
      setFlash(new Set(fresh.map((d) => d.id)));
      setTimeout(() => setFlash(new Set()), 1500);
    }
    list.forEach((d) => seen.current.add(d.id));
    setDetections(list);
    setCounts(data.counts ?? { critical: 0, high: 0, medium: 0 });
  }, []);

  const clearAll = useCallback(async () => {
    await fetch("/api/detections", { method: "DELETE" });
    seen.current.clear();
    setDetections([]);
    setCounts({ critical: 0, high: 0, medium: 0 });
  }, []);

  const scan = useCallback(async () => {
    setStatus("scanning");
    try {
      const res = await fetch("/api/scan", { method: "POST" });
      const data = await res.json();
      if (!data.ok) {
        setStatus(/401|403|api key|auth/i.test(data.error ?? "") ? "auth" : "error");
      } else {
        setLastScanned(data.scanned ?? 0);
        setStatus("idle");
      }
      await refresh();
    } catch {
      setStatus("error");
    }
  }, [refresh]);

  // auto-scan loop
  useEffect(() => {
    refresh();
    if (!armed) return;
    const t = setInterval(scan, 1000);
    scan();
    return () => clearInterval(t);
  }, [armed, scan, refresh]);

  // tick for relative timestamps
  useEffect(() => {
    const t = setInterval(() => setTick((n) => n + 1), 1000);
    return () => clearInterval(t);
  }, []);
  void tick;

  const total = counts.critical + counts.high + counts.medium;

  return (
    <main className="wrap">
      <header className="hero">
        <div className="brand">
          <span className="logo">🛡️</span>
          <div>
            <h1>secret-leak-guard</h1>
            <p className="sub">
              watches your screen via Screenpipe OCR and alerts the instant a credential is
              exposed — API keys, <code>.env</code> values, private keys, JWTs, seed phrases.
            </p>
          </div>
        </div>

        <button
          className={`armed ${armed ? "on" : "off"}`}
          onClick={() => setArmed((a) => !a)}
          title="toggle watching"
        >
          <span className="pulse" />
          {armed ? "ARMED" : "PAUSED"}
        </button>
      </header>

      <section className="statusbar">
        <StatusPill status={status} />
        <span className="meta">
          last sweep: {lastScanned} frame{lastScanned === 1 ? "" : "s"} of OCR
        </span>
        <span className="meta dim">scanning every 1s · local · on-device</span>
        <button className="clear" onClick={clearAll} title="wipe history">
          clear
        </button>
      </section>

      {status === "auth" && (
        <div className="banner">
          🔑 Screenpipe needs an API key. Start the dashboard with{" "}
          <code>SCREENPIPE_API_KEY=&lt;token&gt; bun dev</code> (get it via{" "}
          <code>screenpipe auth token</code>).
        </div>
      )}

      <section className="stats">
        <Stat label="critical" value={counts.critical} sev="critical" />
        <Stat label="high" value={counts.high} sev="high" />
        <Stat label="medium" value={counts.medium} sev="medium" />
        <div className="stat total">
          <span className="num">{total}</span>
          <span className="lbl">total caught</span>
        </div>
      </section>

      <section className="feed">
        {detections.length === 0 ? (
          <div className="empty">
            <div className="empty-pulse" />
            watching your screen — nothing leaked yet.
            <br />
            <span className="dim">
              flash a key on screen (e.g. <code>AKIAIOSFODNN7EXAMPLE</code>) to see it caught live.
            </span>
          </div>
        ) : (
          detections.map((d) => (
            <article
              key={d.id}
              className={`row ${flash.has(d.id) ? "flash" : ""}`}
              style={{ borderColor: SEV[d.severity].color, background: SEV[d.severity].ring }}
            >
              <div className="row-main">
                <span className="badge" style={{ background: SEV[d.severity].color }}>
                  {SEV[d.severity].tag}
                </span>
                <span className="label">{d.label}</span>
                <code className="secret">{d.redacted}</code>
              </div>
              <div className="row-meta">
                <span>
                  {d.appName}
                  {d.windowName ? ` · ${d.windowName}` : ""}
                </span>
                <span className="dim">
                  {timeAgo(d.lastSeen)}
                  {d.count > 1 ? ` · seen ${d.count}×` : ""}
                </span>
              </div>
            </article>
          ))
        )}
      </section>

      <footer>
        <span>secrets are redacted before storage — the real value never leaves your machine</span>
        <span>built on Screenpipe · by Rudra Bhaskar</span>
      </footer>
    </main>
  );
}

function StatusPill({ status }: { status: "scanning" | "idle" | "error" | "auth" }) {
  const map = {
    scanning: { t: "scanning…", c: "#4da3ff" },
    idle: { t: "watching", c: "#33d17a" },
    error: { t: "screenpipe offline", c: "#888" },
    auth: { t: "needs API key", c: "#ffa033" },
  } as const;
  const s = map[status];
  return (
    <span className="pill" style={{ color: s.c }}>
      <span className="pill-dot" style={{ background: s.c }} />
      {s.t}
    </span>
  );
}

function Stat({ label, value, sev }: { label: string; value: number; sev: Severity }) {
  return (
    <div className="stat" style={{ borderColor: SEV[sev].color }}>
      <span className="num" style={{ color: SEV[sev].color }}>
        {value}
      </span>
      <span className="lbl">{label}</span>
    </div>
  );
}
