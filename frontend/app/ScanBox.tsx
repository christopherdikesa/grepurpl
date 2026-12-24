"use client";
import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { api } from "@/lib/api";

type Teaser = {
  status: string;
  repository: string;
  error: string | null;
  finding_total: number | null;
  finding_counts: Record<string, number> | null;
  score_status: string | null;
};

const ORDER = ["critical", "high", "medium", "low", "info"];

export default function ScanBox() {
  const [url, setUrl] = useState("");
  const [message, setMessage] = useState("");
  const [scanId, setScanId] = useState<string | null>(null);
  const [teaser, setTeaser] = useState<Teaser | null>(null);
  const timer = useRef<ReturnType<typeof setInterval> | null>(null);

  useEffect(() => {
    if (!scanId) return;
    let tries = 0;
    const poll = async () => {
      tries += 1;
      const result = await api<Teaser>(`/v1/public/scans/${scanId}`, {}, false);
      if (result.data) setTeaser(result.data);
      const done = result.data && ["completed", "failed"].includes(result.data.status);
      if (done || tries > 60) {
        if (timer.current) clearInterval(timer.current);
        if (!done) setMessage("This scan is taking longer than usual. Sign in to follow it.");
      }
    };
    void poll();
    timer.current = setInterval(poll, 3000);
    return () => {
      if (timer.current) clearInterval(timer.current);
    };
  }, [scanId]);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setTeaser(null);
    setScanId(null);
    if (!/^https:\/\/github\.com\/[\w.-]+\/[\w.-]+?(\.git)?\/?$/.test(url.trim())) {
      setMessage("Paste a public repository URL like https://github.com/owner/repo");
      return;
    }
    setMessage("Starting your scan...");
    const result = await api<{ scan_id: string }>(
      "/v1/public/scans",
      { method: "POST", body: JSON.stringify({ repository_url: url.trim() }) },
      false,
    );
    if (result.ok && result.data) {
      setMessage("");
      setScanId(result.data.scan_id);
    } else if (result.status === 429) {
      setMessage("You're scanning fast! Try again a bit later, or sign in for more.");
    } else if (result.status === 0) {
      setMessage("We can't reach the scanner right now. Try again in a minute.");
    } else {
      setMessage("We couldn't start that scan. Check the URL and try again.");
    }
  }

  const counts = teaser?.finding_counts ?? {};
  return (
    <>
      <form className="scan" onSubmit={submit}>
        <input aria-label="GitHub repository URL" placeholder="https://github.com/username/my-repo.git" value={url} onChange={(e) => setUrl(e.target.value)} />
        <button type="submit">Scan</button>
      </form>
      <div className="scan-msg" role="status">
        {message}
        {teaser && teaser.status !== "completed" && teaser.status !== "failed" && `Scanning ${teaser.repository} (${teaser.status})...`}
        {teaser?.status === "failed" && `We couldn't scan that repo: ${teaser.error ?? "unknown error"}`}
      </div>
      {teaser?.status === "completed" && (
        <div className="teaser">
          <b>{teaser.repository}</b>: {teaser.finding_total} finding{teaser.finding_total === 1 ? "" : "s"}
          <div className="chips">
            {ORDER.filter((k) => counts[k]).map((k) => <span key={k} className={`chip ${k}`}>{counts[k]} {k}</span>)}
          </div>
          <Link className="pill" href={`/login?claim=${scanId}`}>Sign in to unlock the full audit</Link>
        </div>
      )}
    </>
  );
}
