import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { X } from "lucide-react";
import { Client, Inv, InvDetail, TLEvent, api, errMsg } from "../api";
import { Badge, Panel, State, Timeline } from "../ui";

function Drawer({ id, onClose }: { id: number; onClose: () => void }) {
  const qc = useQueryClient(); const [note, setNote] = useState(""); const [err, setErr] = useState("");
  const q = useQuery({ queryKey: ["inv", id], queryFn: async () => (await api.get<InvDetail>(`/forensics/investigations/${id}`)).data });
  const refresh = () => { qc.invalidateQueries({ queryKey: ["inv", id] }); qc.invalidateQueries({ queryKey: ["invs"] }); };
  const addNote = useMutation({ mutationFn: () => api.post(`/forensics/investigations/${id}/notes`, { content: note }), onSuccess: () => { setNote(""); setErr(""); refresh(); }, onError: (e) => setErr(errMsg(e)) });
  const adv = useMutation({ mutationFn: (s: string) => api.patch(`/forensics/investigations/${id}/status`, { status: s }), onSuccess: refresh, onError: (e) => setErr(errMsg(e)) });
  const d = q.data; const next = d?.status === "open" ? "in_progress" : d?.status === "in_progress" ? "closed" : null;
  return (<div className="fixed inset-0 bg-black/60 flex justify-end z-20" onClick={onClose}>
    <div className="w-full max-w-2xl bg-bg2 border-l border-line h-full overflow-y-auto p-5 space-y-4" onClick={(e) => e.stopPropagation()}>
      <div className="flex justify-between"><h2 className="font-semibold">Investigation #{id}</h2><button onClick={onClose}><X size={18} /></button></div>
      {q.isLoading ? <State loading /> : q.error ? <State error={errMsg(q.error)} /> : d && <>
        <div className="card p-4 space-y-1 text-sm"><div className="font-medium">{d.title}</div>
          <div className="flex gap-3 items-center text-mute"><Badge level={d.severity} /><span>Status: <span className="text-tx">{d.status}</span></span><span>Client: {d.client ?? "—"}</span><span>Owner: {d.assigned_user}</span></div>
          {next && <button className="btn btn-primary mt-2" disabled={adv.isPending} onClick={() => adv.mutate(next)}>Mark {next.replace("_", " ")}</button>}</div>
        <Panel title={`Evidence timeline${d.client ? ` — ${d.client}` : ""}`}><Timeline events={d.timeline} /></Panel>
        <Panel title="Investigation notes"><div className="p-4 space-y-3">
          {d.notes.length ? d.notes.map((n, i) => <div key={i} className="text-sm"><div className="text-xs text-mute">{n.user} · {new Date(n.created_at).toLocaleString()}</div>{n.content}</div>) : <div className="text-sm text-mute">No notes yet.</div>}
          <textarea className="input w-full" rows={3} placeholder="Add a note" value={note} onChange={(e) => setNote(e.target.value)} />
          {err && <div className="text-sm text-crit">{err}</div>}
          <button className="btn btn-primary" disabled={!note.trim() || addNote.isPending} onClick={() => addNote.mutate()}>Add note</button></div></Panel></>}
    </div></div>);
}

export default function Forensics() {
  const qc = useQueryClient(); const [sel, setSel] = useState<number | null>(null);
  const [f, setF] = useState({ title: "", severity: "medium", client: "" }); const [err, setErr] = useState("");
  const [tf, setTf] = useState({ client: "", event_type: "", severity: "" });
  const cl = useQuery({ queryKey: ["clients", "", ""], queryFn: async () => (await api.get<Client[]>("/clients")).data });
  const inv = useQuery({ queryKey: ["invs"], queryFn: async () => (await api.get<Inv[]>("/forensics/investigations")).data });
  const tl = useQuery({ queryKey: ["timeline", tf], queryFn: async () => (await api.get<TLEvent[]>("/forensics/timeline", { params: { client: tf.client || undefined, event_type: tf.event_type || undefined, severity: tf.severity || undefined } })).data, refetchInterval: 5000 });
  const create = useMutation({ mutationFn: () => api.post("/forensics/investigations", { title: f.title, severity: f.severity, client: f.client || null }),
    onSuccess: () => { setF({ title: "", severity: "medium", client: "" }); setErr(""); qc.invalidateQueries({ queryKey: ["invs"] }); }, onError: (e) => setErr(errMsg(e)) });
  return (<>
    <div><h1 className="text-xl font-semibold">Forensics</h1><p className="text-xs text-mute">Timeline entries are built from recorded detector outputs, alerts and mitigation actions. Nothing is synthesized.</p></div>
    <Panel title="Investigations">
      <div className="p-4 flex flex-wrap gap-2 border-b border-line">
        <input className="input flex-1 min-w-48" placeholder="New investigation title" value={f.title} onChange={(e) => setF({ ...f, title: e.target.value })} />
        <select className="input" value={f.client} onChange={(e) => setF({ ...f, client: e.target.value })}><option value="">No client</option>{(cl.data ?? []).map((c) => <option key={c.id}>{c.client_code}</option>)}</select>
        <select className="input" value={f.severity} onChange={(e) => setF({ ...f, severity: e.target.value })}>{["low", "medium", "high", "critical"].map((s) => <option key={s}>{s}</option>)}</select>
        <button className="btn btn-primary" disabled={f.title.length < 3 || create.isPending} onClick={() => create.mutate()}>Open investigation</button>
        {err && <div className="w-full text-sm text-crit">{err}</div>}</div>
      {inv.isLoading ? <State loading /> : inv.error ? <State error={errMsg(inv.error)} /> : !inv.data?.length ? <div className="p-6 text-sm text-mute">No investigations yet.</div> :
        <table className="w-full"><thead><tr><th>ID</th><th>Title</th><th>Client</th><th>Severity</th><th>Status</th><th>Updated</th><th></th></tr></thead>
          <tbody>{inv.data.map((i) => <tr key={i.id}><td>#{i.id}</td><td>{i.title}</td><td>{i.client ?? "—"}</td><td><Badge level={i.severity} /></td><td>{i.status}</td><td className="text-mute">{new Date(i.updated_at).toLocaleString()}</td>
            <td><button className="btn" onClick={() => setSel(i.id)}>Open</button></td></tr>)}</tbody></table>}
    </Panel>
    <Panel title="Forensic timeline" right={<div className="flex gap-2">
      <select className="input" value={tf.client} onChange={(e) => setTf({ ...tf, client: e.target.value })}><option value="">All clients</option>{(cl.data ?? []).map((c) => <option key={c.id}>{c.client_code}</option>)}</select>
      <select className="input" value={tf.event_type} onChange={(e) => setTf({ ...tf, event_type: e.target.value })}><option value="">All types</option>{["alert", "network", "model_update", "mitigation", "trust_change"].map((t) => <option key={t}>{t}</option>)}</select>
      <select className="input" value={tf.severity} onChange={(e) => setTf({ ...tf, severity: e.target.value })}><option value="">All severities</option>{["low", "medium", "high", "critical"].map((s) => <option key={s}>{s}</option>)}</select></div>}>
      {tl.isLoading ? <State loading /> : tl.error ? <State error={errMsg(tl.error)} /> : <Timeline events={tl.data ?? []} />}</Panel>
    {sel && <Drawer id={sel} onClose={() => setSel(null)} />}
  </>);
}
