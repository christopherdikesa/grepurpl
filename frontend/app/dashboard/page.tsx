/* eslint-disable @next/next/no-img-element */
"use client";
import "../grepurpl.css";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useState } from "react";
import { Logo } from "../Logo";
import { agentImg } from "@/lib/agents";
import { api } from "@/lib/api";
import { supabase } from "@/lib/supabase";

type Audit = { audit_id: string; status: string; repository: string; source_kind: string; created_at: string; error: string | null };
type Schedule = { id: string; repository: string; interval_hours: number; enabled: boolean; next_run_at: string };
type Message = { id: string; sender: string; body: string };
type Agent = { key: string; team: string; role: string; tagline: string; can_do_now: string[]; coming: string[] };
const GITHUB = /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+?(\.git)?\/?$/;

function Dashboard() {
  const router = useRouter();
  const params = useSearchParams();
  const [ready, setReady] = useState(false);
  const [email, setEmail] = useState("");
  const [audits, setAudits] = useState<Audit[]>([]);
  const [schedules, setSchedules] = useState<Schedule[]>([]);
  const [messages, setMessages] = useState<Message[]>([]);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [url, setUrl] = useState("");
  const [hours, setHours] = useState("24");
  const [text, setText] = useState("");
  const [flash, setFlash] = useState("");

  const refresh = useCallback(async () => {
    const [a, s, m] = await Promise.all([
      api<{ audits: Audit[] }>("/v1/audits?limit=20"),
      api<{ schedules: Schedule[] }>("/v1/schedules"),
      api<{ messages: Message[] }>("/v1/inbox"),
    ]);
    if (a.data) setAudits(a.data.audits);
    if (s.data) setSchedules(s.data.schedules);
    if (m.data) setMessages([...m.data.messages].reverse());
  }, []);

  useEffect(() => {
    (async () => {
      const client = supabase();
      if (!client) return setFlash("Sign-in is not configured yet.");
      const { data } = await client.auth.getSession();
      if (!data.session) return router.replace("/login");
      setEmail(data.session.user.email ?? "");
      const claim = params.get("claim");
      if (claim) {
        const result = await api(`/v1/public/scans/${claim}/claim`, { method: "POST" });
        setFlash(result.ok ? "Your scan was added to your account." : "");
        router.replace("/dashboard");
      }
      const roster = await api<{ agents: Agent[] }>("/v1/agents", {}, false);
      if (roster.data) setAgents(roster.data.agents);
      await refresh();
      setReady(true);
    })();
  }, [params, refresh, router]);

  useEffect(() => {
    if (!ready || !audits.some((a) => ["queued", "running"].includes(a.status))) return;
    const t = setInterval(refresh, 5000);
    return () => clearInterval(t);
  }, [ready, audits, refresh]);

  async function scan(e: React.FormEvent) {
    e.preventDefault();
    if (!GITHUB.test(url.trim())) return setFlash("Paste a public https://github.com/owner/repo URL.");
    const r = await api("/v1/audits", { method: "POST", body: JSON.stringify({ repository_url: url.trim() }) });
    setFlash(r.ok ? "Scan queued." : r.status === 429 ? "Too many scans running. Let one finish." : "Could not start that scan.");
    if (r.ok) { setUrl(""); await refresh(); }
  }

  async function uploadZip(file: File) {
    const r = await api(`/v1/audits/zip?name=${encodeURIComponent(file.name)}`, { method: "POST", headers: { "Content-Type": "application/zip" }, body: file });
    setFlash(r.ok ? "ZIP uploaded, scan queued." : r.status === 501 ? "ZIP upload is not enabled on this server." : "Could not upload that ZIP.");
    if (r.ok) await refresh();
  }

  async function schedule(e: React.FormEvent) {
    e.preventDefault();
    if (!GITHUB.test(url.trim())) return setFlash("Paste a public GitHub URL above first.");
    const r = await api("/v1/schedules", { method: "POST", body: JSON.stringify({ repository_url: url.trim(), interval_hours: Number(hours) }) });
    setFlash(r.ok ? `Scheduled every ${hours}h.` : r.status === 409 ? "That repo is already scheduled." : "Could not schedule that.");
    if (r.ok) await refresh();
  }

  async function toggle(s: Schedule) {
    await api(`/v1/schedules/${s.id}`, { method: "PATCH", body: JSON.stringify({ enabled: !s.enabled }) });
    await refresh();
  }

  async function remove(s: Schedule) {
    await api(`/v1/schedules/${s.id}`, { method: "DELETE" });
    await refresh();
  }

  async function send(e: React.FormEvent) {
    e.preventDefault();
    if (!text.trim()) return;
    const body = text.trim();
    setText("");
    await api("/v1/inbox", { method: "POST", body: JSON.stringify({ message: body }) });
    await refresh();
  }

  if (!ready) return <div className="gp page"><p>{flash || "Loading your dashboard..."}</p></div>;
  return (
    <div className="gp dash">
      <aside className="side">
        <Link href="/" className="logo display" style={{ display: "flex", gap: 8, alignItems: "center", color: "#652d7c", fontSize: 20 }}><Logo size={26} />grepurpl</Link>
        <h3>Your purple team</h3>
        {agents.map((a) => (
          <div className="agent" key={a.key}>
            <img src={agentImg(a.key)} alt={a.team} className="av" />
            <span><b>{a.team}</b><br />{a.role}</span>
          </div>
        ))}
        <h3>Account</h3>
        <div style={{ fontSize: 12 }}>{email}</div>
        <button className="btn2 ghost" style={{ marginTop: 10 }} onClick={async () => { await supabase()?.auth.signOut(); router.push("/"); }}>Sign out</button>
      </aside>
      <main className="main">
        {flash && <div className="note" role="status">{flash}</div>}
        <section className="card">
          <h2>New scan</h2>
          <form className="row" onSubmit={scan}>
            <input aria-label="Repository URL" placeholder="https://github.com/owner/repo" value={url} onChange={(e) => setUrl(e.target.value)} />
            <button className="btn2" type="submit">Scan</button>
            <select aria-label="Repeat every" value={hours} onChange={(e) => setHours(e.target.value)}>
              {[["6", "every 6h"], ["12", "every 12h"], ["24", "every day"], ["168", "every week"]].map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select>
            <button className="btn2 ghost" type="button" onClick={schedule}>Schedule</button>
            <label className="btn2 ghost">Upload ZIP<input hidden type="file" accept=".zip,application/zip" onChange={(e) => e.target.files?.[0] && uploadZip(e.target.files[0])} /></label>
          </form>
        </section>
        <section className="card">
          <h2>Audits</h2>
          {audits.length === 0 ? <p style={{ fontSize: 13 }}>No audits yet. Paste a repo above.</p> : (
            <table className="tbl"><thead><tr><th>Repository</th><th>Status</th><th>When</th><th /></tr></thead><tbody>
              {audits.map((a) => (
                <tr key={a.audit_id}><td>{a.repository}</td><td>{a.status}{a.error ? `: ${a.error}` : ""}</td><td>{new Date(a.created_at).toLocaleString()}</td>
                  <td>{a.status === "completed" && <Link href={`/dashboard/audit?id=${a.audit_id}`}>Open</Link>}</td></tr>
              ))}
            </tbody></table>
          )}
        </section>
        <section className="card">
          <h2>Scheduled loops</h2>
          {schedules.length === 0 ? <p style={{ fontSize: 13 }}>Nothing scheduled. Pick a rhythm above and press Schedule.</p> : (
            <table className="tbl"><tbody>{schedules.map((s) => (
              <tr key={s.id}><td>{s.repository}</td><td>every {s.interval_hours}h</td><td>{s.enabled ? "on" : "paused"}</td>
                <td><button className="btn2 ghost" onClick={() => toggle(s)}>{s.enabled ? "Pause" : "Resume"}</button> <button className="btn2 ghost" onClick={() => remove(s)}>Delete</button></td></tr>
            ))}</tbody></table>
          )}
        </section>
        <section className="card">
          <h2>Inbox</h2>
          <div className="inbox">
            {messages.length === 0 && <p style={{ fontSize: 13 }}>Say hi: &quot;scan https://github.com/owner/repo every 12h&quot;, &quot;what changed?&quot;, &quot;fix my dependencies&quot;.</p>}
            {messages.map((m) => (
              <div key={m.id} className={`msg ${m.sender === "user" ? "user" : ""}`}>
                {m.sender !== "user" && <img src={agentImg(m.sender)} alt={m.sender} className="av sm" />}
                <div className="bubble">{m.body}</div>
              </div>
            ))}
          </div>
          <form className="row" onSubmit={send}>
            <input aria-label="Message the team" placeholder="Ask the team..." value={text} onChange={(e) => setText(e.target.value)} maxLength={2000} />
            <button className="btn2" type="submit">Send</button>
          </form>
        </section>
      </main>
    </div>
  );
}

export default function Page() {
  return <Suspense><Dashboard /></Suspense>;
}
