import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { ModelMetrics, Similarity, Upd, api, errMsg } from "../api";
import { Kpi, Panel, SERIES, State, pivot, tipStyle } from "../ui";

function Chart({ title, rows, k, log }: { title: string; rows: Upd[]; k: keyof Upd; log?: boolean }) {
  const { data, clients } = pivot(rows, k);
  return <Panel title={title}><div className="h-64 p-3"><ResponsiveContainer><LineChart data={data}><CartesianGrid stroke="#202938" /><XAxis dataKey="round" stroke="#94A3B8" fontSize={12} />
    <YAxis stroke="#94A3B8" fontSize={12} scale={log ? "log" : "auto"} domain={log ? [0.01, "auto"] : ["auto", "auto"]} allowDataOverflow /><Tooltip contentStyle={tipStyle} formatter={(v: number) => v.toFixed(3)} /><Legend />
    {clients.map((c, i) => <Line key={c} dataKey={c} stroke={SERIES[i % 6]} dot={false} strokeWidth={2} />)}</LineChart></ResponsiveContainer></div></Panel>;
}
function Heatmap({ rounds }: { rounds: number[] }) {
  const [sel, setSel] = useState<number | null>(null); const round = sel ?? rounds[rounds.length - 1];
  const q = useQuery({ queryKey: ["similarity", round], queryFn: async () => (await api.get<Similarity>("/model/similarity", { params: { round_number: round } })).data });
  const color = (v: number) => (v >= 0 ? `rgba(6,182,212,${Math.max(0.08, v)})` : `rgba(239,68,68,${Math.min(1, -v)})`);
  return (
    <Panel title="Update similarity heatmap (cosine similarity between client updates)" right={
      <select className="input" value={round} onChange={(e) => setSel(+e.target.value)}>{rounds.map((x) => <option key={x} value={x}>Round {x}</option>)}</select>}>
      {q.isLoading ? <State loading /> : q.error ? <State error={errMsg(q.error)} /> : q.data && (
        <div className="p-4 overflow-x-auto"><table className="text-xs border-separate border-spacing-1"><thead><tr><th />{q.data.clients.map((c) => <th key={c} className="text-center">{c}</th>)}</tr></thead>
          <tbody>{q.data.matrix.map((row, i) => <tr key={i}><th>{q.data!.clients[i]}</th>{row.map((v, j) => (
            <td key={j} className="w-16 h-10 text-center rounded font-medium" style={{ background: color(v) }} title={`${q.data!.clients[i]} vs ${q.data!.clients[j]}: ${v}`}>{v.toFixed(2)}</td>))}</tr>)}</tbody></table>
          <p className="text-xs text-mute mt-3">Cyan = similar direction, red = opposing. A client whose row is far lower than its peers submitted an update pointing in a different direction. This is a similarity signal, not proof of coordination or malice.</p></div>)}
    </Panel>);
}

export default function Model() {
  const mm = useQuery({ queryKey: ["model-metrics"], queryFn: async () => (await api.get<ModelMetrics>("/model/metrics")).data, refetchInterval: 5000 });
  const up = useQuery({ queryKey: ["model-updates"], queryFn: async () => (await api.get<Upd[]>("/model/updates")).data, refetchInterval: 5000 });
  if (mm.isLoading) return <State loading />;
  if (mm.error) return <State error={errMsg(mm.error)} />;
  const r = mm.data!.rounds; const last = r.at(-1); const rows = up.data ?? []; const sus = rows.filter((x) => x.anomaly_flag);
  const acc = r.length ? r.reduce((s, x) => s + x.acceptance_rate, 0) / r.length : null;
  return (<>
    <div><h1 className="text-xl font-semibold">Model Analysis</h1><p className="text-xs text-mute">Outliers are statistical signals, not proof of malicious intent. Methods: robust z-score on update norm, cosine similarity to the median update, Isolation Forest (supporting signal).</p></div>
    {!r.length ? <Panel title="Model"><State empty /></Panel> : <>
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4"><Kpi label="Global accuracy" value={`${(last!.accuracy * 100).toFixed(1)}%`} tone="#3B82F6" /><Kpi label="Global loss" value={last!.loss.toFixed(3)} tone="#06B6D4" />
        <Kpi label="Suspicious updates" value={mm.data!.total_suspicious_updates} tone="#F59E0B" /><Kpi label="Avg update acceptance" value={acc === null ? "—" : `${(acc * 100).toFixed(0)}%`} /></div>
      <div className="grid lg:grid-cols-2 gap-4">
        <Panel title="Global accuracy and loss"><div className="h-64 p-3"><ResponsiveContainer><LineChart data={r}><CartesianGrid stroke="#202938" /><XAxis dataKey="round" stroke="#94A3B8" fontSize={12} /><YAxis stroke="#94A3B8" fontSize={12} />
          <Tooltip contentStyle={tipStyle} /><Legend /><Line dataKey="accuracy" stroke="#3B82F6" dot={false} strokeWidth={2} /><Line dataKey="loss" stroke="#06B6D4" dot={false} strokeWidth={2} /></LineChart></ResponsiveContainer></div></Panel>
        <Chart title="Update norm per client (log scale)" rows={rows} k="update_norm" log />
        <Chart title="Cosine similarity to median update" rows={rows} k="cosine" />
        <Chart title="Update anomaly score (0–100)" rows={rows} k="anomaly_score" />
      </div>
      <Heatmap rounds={r.map((x) => x.round)} />
      <Panel title={`Suspicious updates (${sus.length})`}>
        {!sus.length ? <div className="p-6 text-sm text-mute">No suspicious updates detected.</div> :
          <div className="overflow-x-auto"><table className="w-full"><thead><tr><th>Client</th><th>Round</th><th>Norm</th><th>Deviation (z)</th><th>Cosine</th><th>Isolation</th><th>Risk contribution</th><th>Explanation</th></tr></thead>
            <tbody>{sus.map((u, i) => <tr key={i}><td className="font-medium">{u.client}</td><td>{u.round}</td><td>{u.update_norm.toFixed(2)}</td><td>{u.deviation.toFixed(1)}</td><td>{u.cosine.toFixed(2)}</td><td>{u.isolation_score.toFixed(0)}</td><td>{u.anomaly_score.toFixed(0)}</td><td className="text-mute max-w-md">{u.explanation}</td></tr>)}</tbody></table></div>}
      </Panel></>}
  </>);
}
