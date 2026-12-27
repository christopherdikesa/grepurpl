"use client";
import { useEffect, useState } from "react";
import { Bug } from "lucide-react";

const TIPS = ["Red looks for where an attacker would start.", "Green only calls a fix proven after a rescan.", "Your code is read, never executed.", "Large repositories can take several minutes."];

/** Waiting screen for queued and running scans, with a small squash-the-bug game. */
export default function ScanArena({ scans }: { scans: { repository: string; status: string; created_at: string }[] }) {
  const [now, setNow] = useState(0);
  const [bug, setBug] = useState(4);
  const [score, setScore] = useState(0);
  useEffect(() => {
    const clock = setInterval(() => setNow(Date.now()), 1000);
    const hop = setInterval(() => setBug((b) => (b + 1 + Math.floor(Math.random() * 14)) % 16), 1400);
    return () => { clearInterval(clock); clearInterval(hop); };
  }, []);
  const scan = scans[0];
  const queued = scan.status === "queued";
  const seconds = now ? Math.max(0, Math.floor((now - new Date(scan.created_at).getTime()) / 1000)) : 0;
  return (
    <section className="arena" aria-label="Scan in progress">
      <div className="radar" aria-hidden="true"><i /><i /><i /></div>
      <div className="arena-info">
        <p role="status"><b>{queued ? "Waiting for a scanner" : "Scanning"}</b> {scan.repository}{scans.length > 1 ? ` and ${scans.length - 1} more` : ""}</p>
        <ol><li data-s="done">Queued</li><li data-s={queued ? "now" : "done"}>Picked up</li><li data-s={queued ? "" : "now"}>Analyzing</li><li>Report</li></ol>
        <div className="beam" aria-hidden="true" />
        <small>{Math.floor(seconds / 60)}m {String(seconds % 60).padStart(2, "0")}s elapsed · {TIPS[Math.floor(seconds / 7) % TIPS.length]}</small>
      </div>
      <div className="game">
        <p>Squash the bug while you wait <b>{score}</b></p>
        <div>{Array.from({ length: 16 }, (_, i) => (
          <button key={i} type="button" aria-label={i === bug ? "Squash the bug" : "Empty cell"} data-bug={i === bug ? "" : undefined}
            onClick={() => { if (i !== bug) return; setScore((s) => s + 1); setBug((b) => (b + 5) % 16); }}>
            {i === bug && <Bug size={18} />}
          </button>
        ))}</div>
        <small>Just for fun, not part of your results.</small>
      </div>
    </section>
  );
}
