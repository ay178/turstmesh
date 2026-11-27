import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { NetEvent, NetMetric, api, errMsg } from "../api";
import { Badge, Panel, SERIES, State, pivot, tipStyle } from "../ui";

const METRICS = [["latency", "Latency (ms)"], ["jitter", "Jitter (ms)"], ["packet_loss", "Packet loss (%)"], ["bandwidth", "Bandwidth (Mbps)"], ["communication_frequency", "Communication frequency"]] as const;
export default function Network() {
  const [m, setM] = useState<(typeof METRICS)[number][0]>("latency");
  const ev = useQuery({ queryKey: ["net-events"], queryFn: async () => (await api.get<NetEvent[]>("/network/events")).data, refetchInterval: 5000 });
  const mt = useQuery({ queryKey: ["net-metrics"], queryFn: async () => (await api.get<NetMetric[]>("/network/metrics")).data, refetchInterval: 5000 });
  if (ev.isLoading) return <State loading />;
  if (ev.error) return <State error={errMsg(ev.error)} />;
  const rows = ev.data ?? []; const { data, clients } = pivot(rows, m);
  const anoms = rows.filter((r) => r.anomaly_flag).flatMap((r) => r.details.map((d) => ({ ...d, client: r.client, round: r.round, score: r.anomaly_score })));
  return (<>
    <div><h1 className="text-xl font-semibold">Network Monitor</h1><p className="text-xs text-mute">Simulated network metadata only. No packet capture or payload inspection. Baseline = peer median with robust z-score (flag at ≥3).</p></div>
    {!rows.length ? <Panel title="Telemetry"><State empty /></Panel> : <>
      <Panel title="Metric per round" right={<select className="input" value={m} onChange={(e) => setM(e.target.value as typeof m)}>{METRICS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>}>
        <div className="h-72 p-3"><ResponsiveContainer><LineChart data={data}><CartesianGrid stroke="#202938" /><XAxis dataKey="round" stroke="#94A3B8" fontSize={12} /><YAxis stroke="#94A3B8" fontSize={12} domain={["auto", "auto"]} />
          <Tooltip contentStyle={tipStyle} formatter={(v: number) => v.toFixed(2)} /><Legend />{clients.map((c, i) => <Line key={c} dataKey={c} stroke={SERIES[i % 6]} dot={false} strokeWidth={2} />)}</LineChart></ResponsiveContainer></div>
      </Panel>
      <Panel title="Per-client averages">
        <div className="overflow-x-auto"><table className="w-full"><thead><tr><th>Client</th><th>Latency</th><th>Jitter</th><th>Packet loss</th><th>Bandwidth</th><th>Comm. freq</th><th>Samples</th><th>Anomalies</th></tr></thead>
          <tbody>{(mt.data ?? []).map((x) => <tr key={x.client}><td className="font-medium">{x.client}</td><td>{x.avg_latency.toFixed(1)}</td><td>{x.avg_jitter.toFixed(1)}</td><td>{x.avg_packet_loss.toFixed(2)}</td><td>{x.avg_bandwidth.toFixed(1)}</td><td>{x.avg_comm_frequency.toFixed(1)}</td><td>{x.samples}</td>
            <td className={x.anomalies ? "text-warn" : "text-mute"}>{x.anomalies}</td></tr>)}</tbody></table></div>
      </Panel>
      <Panel title={`Network anomalies (${anoms.length})`}>
        {!anoms.length ? <div className="p-6 text-sm text-mute">No network anomalies detected.</div> :
          <div className="overflow-x-auto"><table className="w-full"><thead><tr><th>Client</th><th>Round</th><th>Metric</th><th>Observed</th><th>Baseline</th><th>Deviation (z)</th><th>Severity</th><th>Detection reason</th></tr></thead>
            <tbody>{anoms.map((a, i) => <tr key={i}><td className="font-medium">{a.client}</td><td>{a.round}</td><td>{a.metric}</td><td>{a.observed}</td><td>{a.baseline}</td><td>{a.deviation}</td>
              <td><Badge level={a.score >= 80 ? "critical" : a.score >= 60 ? "high" : a.score >= 30 ? "medium" : "low"} /></td><td className="text-mute">{a.reason}</td></tr>)}</tbody></table></div>}
      </Panel></>}
  </>);
}
