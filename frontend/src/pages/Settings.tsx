import { useEffect, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { api, errMsg } from "../api";
import { Panel, State } from "../ui";

type Msg = { ok: boolean; t: string } | null;
const Note = ({ m }: { m: Msg }) => (m ? <div className={`text-sm ${m.ok ? "text-ok" : "text-crit"}`}>{m.t}</div> : null);

export default function Settings() {
  const me = useQuery({ queryKey: ["me"], queryFn: async () => (await api.get("/auth/me")).data });
  const info = useQuery({ queryKey: ["sysinfo"], queryFn: async () => (await api.get("/system/info")).data });
  const health = useQuery({ queryKey: ["health"], queryFn: async () => (await api.get("/health")).data, refetchInterval: 10000 });
  const [w, setW] = useState<Record<string, number>>({}); const [th, setTh] = useState<Record<string, number>>({});
  const [pw, setPw] = useState({ current_password: "", new_password: "" });
  const [mw, setMw] = useState<Msg>(null); const [mt, setMt] = useState<Msg>(null); const [mp, setMp] = useState<Msg>(null);
  useEffect(() => { if (info.data) { setW(info.data.weights); setTh(info.data.thresholds); } }, [info.data]);
  const sum = Object.values(w).reduce((a, b) => a + (+b || 0), 0);
  const saveW = useMutation({ mutationFn: () => api.put("/settings/trust-weights", w), onSuccess: () => setMw({ ok: true, t: "Weights saved and persisted. Applies to future rounds." }), onError: (e) => setMw({ ok: false, t: errMsg(e) }) });
  const saveT = useMutation({ mutationFn: () => api.put("/settings/risk-thresholds", th), onSuccess: () => setMt({ ok: true, t: "Thresholds saved and persisted." }), onError: (e) => setMt({ ok: false, t: errMsg(e) }) });
  const savePw = useMutation({ mutationFn: () => api.post("/auth/change-password", pw), onSuccess: () => { setMp({ ok: true, t: "Password changed." }); setPw({ current_password: "", new_password: "" }); }, onError: (e) => setMp({ ok: false, t: errMsg(e) }) });
  const num = (st: Record<string, number>, set: (v: Record<string, number>) => void, k: string) => <input type="number" step="0.05" className="input w-28" value={st[k] ?? ""} onChange={(e) => set({ ...st, [k]: +e.target.value })} />;
  if (info.isLoading) return <State loading />; if (info.error) return <State error={errMsg(info.error)} />;
  return (<>
    <h1 className="text-xl font-semibold">Settings</h1>
    <div className="grid lg:grid-cols-2 gap-4">
      <Panel title="Profile"><div className="p-4 text-sm space-y-1"><div>Username: {me.data?.username}</div><div>Email: {me.data?.email}</div><div>Role: {me.data?.role}</div></div></Panel>
      <Panel title="Change password"><div className="p-4 space-y-3">
        <input className="input w-full" type="password" placeholder="Current password" value={pw.current_password} onChange={(e) => setPw({ ...pw, current_password: e.target.value })} />
        <input className="input w-full" type="password" placeholder="New password (min 8 chars)" value={pw.new_password} onChange={(e) => setPw({ ...pw, new_password: e.target.value })} />
        <Note m={mp} /><button className="btn btn-primary" disabled={pw.new_password.length < 8 || !pw.current_password || savePw.isPending} onClick={() => savePw.mutate()}>Update password</button></div></Panel>
      <Panel title="Trust scoring weights"><div className="p-4 space-y-3 text-sm">
        <p className="text-xs text-mute">Initial engineering choice, not validated scientific weights. Must sum to 1.</p>
        {["network", "update", "historical", "coordination"].map((k) => <div key={k} className="flex items-center justify-between"><span className="capitalize">{k}</span>{num(w, setW, k)}</div>)}
        <div className={Math.abs(sum - 1) < 1e-6 ? "text-ok" : "text-warn"}>Sum: {sum.toFixed(2)}</div><Note m={mw} />
        <button className="btn btn-primary" disabled={Math.abs(sum - 1) > 1e-6 || saveW.isPending} onClick={() => saveW.mutate()}>Save weights</button></div></Panel>
      <Panel title="Risk classification thresholds (risk score)"><div className="p-4 space-y-3 text-sm">
        <p className="text-xs text-mute">Risk at or above a threshold moves a client to that level. Need medium &lt; high &lt; critical.</p>
        {["medium", "high", "critical"].map((k) => <div key={k} className="flex items-center justify-between"><span className="capitalize">{k} from</span>{num(th, setTh, k)}</div>)}
        <Note m={mt} /><button className="btn btn-primary" disabled={saveT.isPending} onClick={() => saveT.mutate()}>Save thresholds</button></div></Panel>
      <Panel title="System information"><div className="p-4 text-sm space-y-1">
        <div>API version: {info.data.app_version}</div><div>Python: {info.data.python} ({info.data.platform})</div><div>Database engine: {info.data.database}</div>
        {Object.entries(info.data.counts).map(([k, v]) => <div key={k} className="text-mute capitalize">{k}: {String(v)}</div>)}</div></Panel>
      <Panel title="Health"><div className="p-4 text-sm space-y-1">
        <div>Backend: <span className={health.data?.status === "ok" ? "text-ok" : "text-crit"}>{health.data?.status ?? (health.isError ? "unreachable" : "checking…")}</span></div>
        <div>Database: <span className={health.data?.database === "ok" ? "text-ok" : "text-crit"}>{health.data?.database ?? (health.isError ? "unreachable" : "checking…")}</span></div></div></Panel>
    </div></>);
}
