import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { ReportMeta, api, errMsg } from "../api";
import { Panel, State } from "../ui";

const TYPES = [["security_summary", "Security summary"], ["client_trust", "Client trust"], ["network_anomaly", "Network anomaly"], ["model_anomaly", "Model update anomaly"],
  ["training_round", "Training round"], ["forensic_investigation", "Forensic investigation"], ["mitigation_history", "Mitigation history"]];
export default function Reports() {
  const qc = useQueryClient(); const [t, setT] = useState("security_summary"); const [fmt, setFmt] = useState("pdf"); const [err, setErr] = useState("");
  const q = useQuery({ queryKey: ["reports"], queryFn: async () => (await api.get<ReportMeta[]>("/reports")).data });
  const gen = useMutation({ mutationFn: () => api.post("/reports/generate", { report_type: t, format: fmt }), onSuccess: () => { setErr(""); qc.invalidateQueries({ queryKey: ["reports"] }); }, onError: (e) => setErr(errMsg(e)) });
  const download = async (r: ReportMeta) => {
    try {
      const res = await api.get(`/reports/${r.id}/download`, { responseType: "blob" });
      const a = document.createElement("a"); a.href = URL.createObjectURL(res.data); a.download = `${r.report_type}_${r.id}.${r.format}`; a.click(); URL.revokeObjectURL(a.href);
    } catch (e) { setErr(errMsg(e)); }
  };
  return (<>
    <div><h1 className="text-xl font-semibold">Reports</h1><p className="text-xs text-mute">Generated from current backend data at request time and stored for download.</p></div>
    <Panel title="Generate report"><div className="p-4 flex flex-wrap gap-3 items-end">
      <label className="space-y-1 block"><div className="text-xs text-mute">Report</div><select className="input" value={t} onChange={(e) => setT(e.target.value)}>{TYPES.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select></label>
      <label className="space-y-1 block"><div className="text-xs text-mute">Format</div><select className="input" value={fmt} onChange={(e) => setFmt(e.target.value)}><option value="pdf">PDF</option><option value="csv">CSV</option><option value="json">JSON</option></select></label>
      <button className="btn btn-primary" disabled={gen.isPending} onClick={() => gen.mutate()}>{gen.isPending ? "Generating…" : "Generate"}</button>
      {err && <div className="text-sm text-crit">{err}</div>}</div></Panel>
    <Panel title="Generated reports">
      {q.isLoading ? <State loading /> : q.error ? <State error={errMsg(q.error)} /> : !q.data?.length ? <div className="p-6 text-sm text-mute">No reports generated yet.</div> :
        <table className="w-full"><thead><tr><th>ID</th><th>Title</th><th>Format</th><th>Size</th><th>Created</th><th>By</th><th></th></tr></thead>
          <tbody>{q.data.map((r) => <tr key={r.id}><td>#{r.id}</td><td>{r.title}</td><td className="uppercase">{r.format}</td><td>{(r.size_bytes / 1024).toFixed(1)} KB</td><td className="text-mute">{new Date(r.created_at).toLocaleString()}</td><td>{r.created_by}</td>
            <td><button className="btn flex items-center gap-1" onClick={() => download(r)}><Download size={14} />Download</button></td></tr>)}</tbody></table>}
    </Panel></>);
}
