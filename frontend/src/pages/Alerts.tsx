import { Fragment, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, AlertDetail, api, errMsg } from "../api";
import { Badge, Panel, State } from "../ui";

const NEXT: Record<string, string | undefined> = { open: "acknowledged", acknowledged: "investigating", investigating: "resolved" };

function Detail({ a }: { a: Alert }) {
  const qc = useQueryClient(); const [note, setNote] = useState(""); const [msg, setMsg] = useState<{ ok: boolean; t: string } | null>(null);
  const q = useQuery({ queryKey: ["alert", a.id], queryFn: async () => (await api.get<AlertDetail>(`/alerts/${a.id}`)).data });
  const add = useMutation({ mutationFn: () => api.post(`/alerts/${a.id}/notes`, { content: note }), onSuccess: () => { setNote(""); setMsg(null); qc.invalidateQueries({ queryKey: ["alert", a.id] }); }, onError: (e) => setMsg({ ok: false, t: errMsg(e) }) });
  const inv = useMutation({ mutationFn: () => api.post("/forensics/investigations", { title: `Investigate alert #${a.id}: ${a.title}`.slice(0, 200), severity: a.severity, client: a.client, alert_ids: [a.id] }),
    onSuccess: () => { setMsg({ ok: true, t: "Investigation opened. See the Forensics page." }); qc.invalidateQueries({ queryKey: ["invs"] }); }, onError: (e) => setMsg({ ok: false, t: errMsg(e) }) });
  return (<div className="space-y-3"><div className="font-medium">{a.title}</div><p className="text-mute">{a.description}</p>
    <div className="text-xs text-mute">Evidence (from detector output):</div><pre className="text-xs bg-bg p-3 rounded border border-line overflow-x-auto">{JSON.stringify(a.evidence, null, 2)}</pre>
    <div className="text-xs text-mute">Investigation notes</div>
    {q.isLoading ? <div className="text-xs text-mute">Loading notes…</div> : q.data?.notes.length ? q.data.notes.map((n, i) => <div key={i} className="text-sm"><span className="text-xs text-mute">{n.user} · {new Date(n.created_at).toLocaleString()}</span><div>{n.content}</div></div>) : <div className="text-sm text-mute">No notes yet.</div>}
    <div className="flex gap-2"><input className="input flex-1" placeholder="Add an investigation note" value={note} onChange={(e) => setNote(e.target.value)} />
      <button className="btn btn-primary" disabled={!note.trim() || add.isPending} onClick={() => add.mutate()}>Add note</button>
      <button className="btn" disabled={inv.isPending} onClick={() => inv.mutate()}>Open investigation</button></div>
    {msg && <div className={`text-sm ${msg.ok ? "text-ok" : "text-crit"}`}>{msg.t}</div>}</div>);
}

export default function Alerts() {
  const qc = useQueryClient();
  const [status, setStatus] = useState(""); const [sev, setSev] = useState(""); const [open, setOpen] = useState<number | null>(null);
  const q = useQuery({ queryKey: ["alerts", status, sev], queryFn: async () => (await api.get<Alert[]>("/alerts", { params: { status: status || undefined, severity: sev || undefined } })).data, refetchInterval: 5000 });
  const adv = useMutation({ mutationFn: (a: Alert) => api.patch(`/alerts/${a.id}/status`, { status: NEXT[a.status] }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ["alerts"] }); qc.invalidateQueries({ queryKey: ["overview"] }); }, onError: (e) => alert(errMsg(e)) });
  return (<>
    <h1 className="text-xl font-semibold">Security Alerts</h1>
    <Panel title="Alerts" right={<div className="flex gap-2">
      <select className="input" value={status} onChange={(e) => setStatus(e.target.value)}><option value="">All statuses</option>{["open", "acknowledged", "investigating", "resolved"].map((s) => <option key={s}>{s}</option>)}</select>
      <select className="input" value={sev} onChange={(e) => setSev(e.target.value)}><option value="">All severities</option>{["low", "medium", "high", "critical"].map((s) => <option key={s}>{s}</option>)}</select></div>}>
      {q.isLoading ? <State loading /> : q.error ? <State error={errMsg(q.error)} /> : !q.data?.length ? <State empty /> :
        <div className="overflow-x-auto"><table className="w-full"><thead><tr><th>ID</th><th>Type</th><th>Severity</th><th>Client</th><th>Round</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody>{q.data.map((a) => <Fragment key={a.id}><tr>
            <td>#{a.id}</td><td>{a.alert_type}</td><td><Badge level={a.severity} /></td><td>{a.client}</td><td>{a.round_id}</td><td className="capitalize">{a.status}</td>
            <td className="space-x-2 whitespace-nowrap"><button className="btn" onClick={() => setOpen(open === a.id ? null : a.id)}>{open === a.id ? "Hide" : "Details"}</button>
              {NEXT[a.status] && <button className="btn btn-primary" disabled={adv.isPending} onClick={() => adv.mutate(a)}>Mark {NEXT[a.status]}</button>}</td></tr>
            {open === a.id && <tr><td colSpan={7} className="bg-bg2"><Detail a={a} /></td></tr>}</Fragment>)}</tbody></table></div>}
    </Panel></>);
}
