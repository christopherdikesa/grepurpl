"use client";
import { ArrowRight, BookMarked, FileArchive } from "lucide-react";
import { useState } from "react";

const MAX_ZIP_MB = 50;

type Props = {
  engines: string[][];
  onSubmit: (e: React.FormEvent<HTMLFormElement>) => void;
  onUpload: (file: File, engines: string[]) => void;
  repositories: { full_name: string; private: boolean }[];
  onPick: (fullName: string, engines: string[]) => void;
  onConnect?: () => void;
};

export default function ScanForm({ engines, onSubmit, onUpload, repositories, onPick, onConnect }: Props) {
  const [filter, setFilter] = useState("");
  const all = engines.map(([id]) => id);
  const [target, setTarget] = useState("repository");
  const [alsoDomain, setAlsoDomain] = useState(false);
  const [selected, setSelected] = useState(() => all.filter((id) => id !== "guarddog" && id !== "ai_review"));
  const isRepo = target === "repository";

  const toggle = (id: string) => setSelected((s) => s.includes(id) ? s.filter((x) => x !== id) : [...s, id]);
  const pick = (file?: File) => { if (file) onUpload(file, selected); };

  const consent = (
    <label className="scan-check"><input type="checkbox" name="domain_authorized" /><b>I own this domain or have permission to assess it</b></label>
  );

  return (
    <section className="panel scan">
      <div className="scan-head">
        <h2>Start a security assessment</h2>
        <p>Inspect a codebase or assess the public web surface of a domain.</p>
      </div>
      {isRepo && onConnect && (
        <div className="scan-block">
          {repositories.length ? (
            <>
              <label className="scan-field">Your GitHub repositories
                <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Search a repository" />
              </label>
              <ul className="rows" style={{ maxHeight: 240, overflowY: "auto" }}>
                {repositories.filter((r) => r.full_name.toLowerCase().includes(filter.toLowerCase())).map((r) => (
                  <li key={r.full_name} className="line between">
                    <span><b>{r.full_name}</b><small>{r.private ? "private" : "public"}</small></span>
                    <button type="button" className="b ghost" onClick={() => onPick(r.full_name, selected)}>Scan</button>
                  </li>
                ))}
              </ul>
            </>
          ) : (
            <div className="line between"><span>Pick a repository without copying its link.</span><button type="button" className="b ghost" onClick={onConnect}>Connect GitHub</button></div>
          )}
        </div>
      )}
      <form onSubmit={onSubmit}>
        <div className="scan-block">
          <div className="scan-main">
            <label className="scan-field">Source
              <span className="scan-source">
                <BookMarked size={16} aria-hidden />
                <select name="target_type" value={target} onChange={(e) => setTarget(e.target.value)}>
                  <option value="repository">Code repository</option>
                  <option value="domain">Website domain</option>
                </select>
              </span>
            </label>
            <label className="scan-field">{isRepo ? "Repository URL" : "Domain"}
              <input name="url" placeholder={isRepo ? "https://github.com/owner/repo" : "acme.com"} required />
            </label>
            <button className="b scan-start">Start scan <ArrowRight size={16} aria-hidden /></button>
          </div>
          <div className="scan-options">
            {isRepo ? (
              <>
                <label className="scan-field">Frequency
                  <select name="every">
                    <option value="0">Scan once</option>
                    <option value="24">Then every day</option>
                    <option value="168">Then every week</option>
                  </select>
                </label>
                <div className="scan-domain">
                  <label className="scan-check"><input type="checkbox" name="also_domain" checked={alsoDomain} onChange={(e) => setAlsoDomain(e.target.checked)} /><b>Also assess a website domain</b></label>
                  {alsoDomain && <input name="domain_url" aria-label="Website domain" placeholder="acme.com" required />}
                  <small>Run external surface checks in the same audit</small>
                </div>
                {alsoDomain && consent}
              </>
            ) : consent}
          </div>
        </div>
        {isRepo && (
          <fieldset className="scan-block">
            <legend className="sr">Scanners</legend>
            <div className="scan-bar">
              <b aria-hidden>Scanners</b>
              <span aria-live="polite">{selected.length}/{all.length} active</span>
              <button type="button" onClick={() => setSelected(all)}>Select all</button>
              <button type="button" onClick={() => setSelected([])}>Clear</button>
            </div>
            <div className="scan-grid">
              {engines.map(([id, name, detail]) => (
                <label key={id} className="scan-engine">
                  <input type="checkbox" name="engine" value={id} checked={selected.includes(id)} onChange={() => toggle(id)} />
                  <span><b>{name}</b><small>{detail}</small></span>
                </label>
              ))}
            </div>
          </fieldset>
        )}
      </form>
      {isRepo && (
        <div className="scan-block">
          <label className="drop" onDragOver={(e) => e.preventDefault()} onDrop={(e) => { e.preventDefault(); pick(e.dataTransfer.files[0]); }}>
            <FileArchive size={16} aria-hidden />
            Drop a .zip file here, or click to browse · Max {MAX_ZIP_MB} MB
            <input className="sr" type="file" accept=".zip" onChange={(e) => { pick(e.target.files?.[0]); e.target.value = ""; }} />
          </label>
        </div>
      )}
    </section>
  );
}
