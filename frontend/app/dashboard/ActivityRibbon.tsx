"use client";
import { useMemo, useState } from "react";

type Point = { label: string; value: number };
export default function ActivityRibbon({ data, label = "Scan activity", unit = "scans", color = "#9280ff" }: { data: Point[]; label?: string; unit?: string; color?: string }) {
  const [selected, setSelected] = useState(Math.max(0, data.length - 1));
  const points = useMemo(() => {
    const max = Math.max(1, ...data.map((p) => p.value));
    return data.map((p, i) => ({ ...p, x: data.length < 2 ? 50 : (i / (data.length - 1)) * 100, y: 92 - (p.value / max) * 78 }));
  }, [data]);
  if (!data.length) return <p className="empty">No scan activity yet.</p>;
  const current = points[Math.min(selected, points.length - 1)];
  const previous = points[Math.max(0, selected - 1)];
  const delta = selected > 0 ? current.value - previous.value : null;
  const path = points.map((p, i) => `${i ? "L" : "M"} ${p.x} ${p.y}`).join(" ");
  return <div className="activity-ribbon">
    <div className="activity-ribbon__head"><span>{label}</span><span>{current.label}</span></div>
    <div className="activity-ribbon__value"><strong>{current.value.toLocaleString()}</strong><small>{unit}{delta !== null && <em data-up={delta >= 0}>{delta > 0 ? "+" : ""}{delta} vs previous</em>}</small></div>
    <svg viewBox="0 0 100 100" preserveAspectRatio="none" role="img" aria-label={`${label}: ${current.value} ${unit} at ${current.label}`}>
      {[15, 50, 85].map((y) => <line key={y} x1="0" x2="100" y1={y} y2={y} className="activity-ribbon__grid" />)}
      <path d={path} fill="none" stroke={color} strokeWidth="1.8" vectorEffect="non-scaling-stroke" strokeLinecap="round" strokeLinejoin="round" />
      <line x1={current.x} x2={current.x} y1="5" y2="95" stroke={color} strokeDasharray="2 2" vectorEffect="non-scaling-stroke" />
      <circle cx={current.x} cy={current.y} r="2.2" fill={color} vectorEffect="non-scaling-stroke" />
    </svg>
    <input aria-label={`Select ${label} timestamp`} type="range" min="0" max={Math.max(0, points.length - 1)} value={selected} onChange={(e) => setSelected(Number(e.target.value))} />
    <div className="activity-ribbon__range"><span>{points[0].label}</span><span>{points[points.length - 1].label}</span></div>
  </div>;
}
