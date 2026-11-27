import { ReactNode } from "react";
import { Risk, RISK_COLOR } from "./api";
export const Badge = ({ level }: { level: Risk | string }) => {
  const c = RISK_COLOR[level as Risk] ?? "#94A3B8";
  return <span className="px-2 py-0.5 rounded text-xs font-medium capitalize" style={{ color: c, background: c + "22" }}>{level}</span>;
};
export const Kpi = ({ label, value, tone }: { label: string; value: ReactNode; tone?: string }) => (
  <div className="card p-4"><div className="text-xs text-mute">{label}</div><div className="text-2xl font-semibold mt-1" style={{ color: tone }}>{value}</div></div>);
export const Panel = ({ title, children, right }: { title: string; children: ReactNode; right?: ReactNode }) => (
  <div className="card"><div className="flex items-center justify-between px-4 py-3 border-b border-line"><h2 className="text-sm font-semibold">{title}</h2>{right}</div>{children}</div>);
export const State = ({ loading, error, empty }: { loading?: boolean; error?: string; empty?: boolean }) =>
  loading ? <div className="p-6 text-sm text-mute">Loading…</div> : error ? <div className="p-6 text-sm text-crit">{error}</div> : empty ? <div className="p-6 text-sm text-mute">No data yet. Run a simulation from Training Rounds.</div> : null;
export const tipStyle = { background: "#0D111B", border: "1px solid #202938", borderRadius: 6, fontSize: 12 };

export const SERIES = ["#3B82F6", "#06B6D4", "#22C55E", "#EF4444", "#F59E0B", "#A78BFA"];
/** rows [{round, client, <key>}] -> [{round, "CL-01": v, ...}] + client list */
export function pivot<T extends { round: number; client: string }>(rows: T[], key: keyof T) {
  const m = new Map<number, Record<string, number>>(); const clients = new Set<string>();
  rows.forEach((r) => { clients.add(r.client); m.set(r.round, { ...(m.get(r.round) ?? { round: r.round }), [r.client]: r[key] as number }); });
  return { data: [...m.values()].sort((a, b) => a.round - b.round), clients: [...clients].sort() };
}

export function Timeline({ events }: { events: import("./api").TLEvent[] }) {
  if (!events.length) return <div className="p-6 text-sm text-mute">No events match.</div>;
  return <div className="max-h-[420px] overflow-y-auto divide-y divide-line/60">{events.map((e, i) => (
    <div key={i} className="px-4 py-3 text-sm"><div className="flex flex-wrap items-center gap-2"><Badge level={e.severity} /><span className="font-medium">{e.title}</span>
      <span className="text-xs text-mute">{e.client ?? "system"}{e.round != null && ` · round ${e.round}`}{e.ref.alert_id ? ` · alert #${e.ref.alert_id}` : ""} · {e.type}</span>
      <span className="ml-auto text-xs text-mute">{e.timestamp ? new Date(e.timestamp).toLocaleString() : ""}</span></div>
      {e.detail && <p className="text-xs text-mute mt-1">{e.detail}</p>}</div>))}</div>;
}
