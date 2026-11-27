import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { X } from "lucide-react";
import { Client, ClientDetail, api, errMsg } from "../api";
import { Badge, Panel, State, tipStyle } from "../ui";

function Detail({ code, onClose }: { code: string; onClose: () => void }) {
  const q = useQuery({ queryKey: ["client", code], queryFn: async () => (await api.get<ClientDetail>(`/clients/${code}`)).data });
  const last = q.data?.history.at(-1);
  return (
    <div className="fixed inset-0 bg-black/60 flex justify-end z-20" onClick={onClose}>
      <div className="w-full max-w-xl bg-bg2 border-l border-line h-full overflow-y-auto p-5 space-y-4" onClick={(e) => e.stopPropagation()}>
        <div className="flex justify-between items-center"><h2 className="font-semibold">{code} — risk history</h2><button onClick={onClose}><X size={18} /></button></div>
        {q.isLoading ? <State loading /> : q.error ? <State error={errMsg(q.error)} /> : !q.data?.history.length ? <State empty /> : <>
          <div className="h-56"><ResponsiveContainer><LineChart data={q.data.history}><CartesianGrid stroke="#202938" /><XAxis dataKey="round_id" stroke="#94A3B8" fontSize={12} />
            <YAxis domain={[0, 100]} stroke="#94A3B8" fontSize={12} /><Tooltip contentStyle={tipStyle} /><Legend />
            <Line dataKey="trust_score" name="Trust" stroke="#22C55E" dot={false} strokeWidth={2} /><Line dataKey="overall_risk" name="Risk" stroke="#EF4444" dot={false} strokeWidth={2} /></LineChart></ResponsiveContainer></div>
          <div className="card p-3 text-sm space-y-1"><div className="text-xs text-mute">Latest risk dimensions (0–100)</div>
            {last && (["network_risk", "update_risk", "historical_risk", "coordination_risk"] as const).map((k) => <div key={k} className="flex justify-between"><span className="capitalize">{k.replace("_", " ")}</span><span>{last[k].toFixed(1)}</span></div>)}</div>
          <div className="card p-3 text-xs text-mute"><div className="text-tx text-sm mb-1">Evidence / explanation</div>{last?.explanation}</div></>}
      </div></div>);
}

export default function Clients() {
  const qc = useQueryClient();
  const [search, setSearch] = useState(""); const [risk, setRisk] = useState(""); const [sel, setSel] = useState<string | null>(null);
  const [target, setTarget] = useState<Client | null>(null); const [reason, setReason] = useState(""); const [msg, setMsg] = useState("");
  const q = useQuery({ queryKey: ["clients", search, risk], queryFn: async () => (await api.get<Client[]>("/clients", { params: { search, risk_level: risk || undefined } })).data, refetchInterval: 5000 });
  const refresh = () => ["clients", "overview", "trust", "alerts", "client"].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
  const quarantine = useMutation({ mutationFn: () => api.post(`/clients/${target!.client_code}/quarantine`, { reason, confirm: true }),
    onSuccess: () => { setTarget(null); setReason(""); setMsg(""); refresh(); }, onError: (e) => setMsg(errMsg(e)) });
  const restore = useMutation({ mutationFn: (code: string) => api.post(`/clients/${code}/restore`), onSuccess: refresh, onError: (e) => alert(errMsg(e)) });
  return (<>
    <h1 className="text-xl font-semibold">Federated Clients</h1>
    <Panel title="Participants" right={<div className="flex gap-2">
      <input className="input" placeholder="Search client ID" value={search} onChange={(e) => setSearch(e.target.value)} />
      <select className="input" value={risk} onChange={(e) => setRisk(e.target.value)}><option value="">All risk levels</option>{["low", "medium", "high", "critical"].map((r) => <option key={r}>{r}</option>)}</select></div>}>
      {q.isLoading ? <State loading /> : q.error ? <State error={errMsg(q.error)} /> : !q.data?.length ? <State empty /> :
        <div className="overflow-x-auto"><table className="w-full"><thead><tr><th>Client</th><th>Name</th><th>Status</th><th>Trust</th><th>Risk</th><th>Level</th><th>Last seen</th><th>Actions</th></tr></thead>
          <tbody>{q.data.map((c) => <tr key={c.id}>
            <td className="font-medium">{c.client_code}</td><td>{c.name}</td>
            <td><span className={c.status === "quarantined" ? "text-warn" : "text-ok"}>{c.status}</span></td>
            <td>{c.trust_score.toFixed(1)}</td><td>{c.risk_score.toFixed(1)}</td><td><Badge level={c.risk_level} /></td>
            <td className="text-mute">{new Date(c.last_seen).toLocaleString()}</td>
            <td className="space-x-2 whitespace-nowrap"><button className="btn" onClick={() => setSel(c.client_code)}>Details</button>
              {c.status === "quarantined" ? <button className="btn" disabled={restore.isPending} onClick={() => restore.mutate(c.client_code)}>Restore</button>
                : <button className="btn btn-danger" onClick={() => { setTarget(c); setMsg(""); }}>Quarantine</button>}</td></tr>)}</tbody></table></div>}
    </Panel>
    {target && <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-30"><div className="card p-5 w-full max-w-md space-y-3">
      <h3 className="font-semibold">Quarantine {target.client_code}?</h3>
      <p className="text-sm text-mute">The client is excluded from aggregation until restored. The action is reversible and recorded in the audit log.</p>
      <input className="input w-full" placeholder="Reason (min 3 chars)" value={reason} onChange={(e) => setReason(e.target.value)} />
      {msg && <div className="text-sm text-crit">{msg}</div>}
      <div className="flex justify-end gap-2"><button className="btn" onClick={() => setTarget(null)}>Cancel</button>
        <button className="btn btn-danger" disabled={reason.length < 3 || quarantine.isPending} onClick={() => quarantine.mutate()}>Confirm quarantine</button></div></div></div>}
    {sel && <Detail code={sel} onClose={() => setSel(null)} />}
  </>);
}
