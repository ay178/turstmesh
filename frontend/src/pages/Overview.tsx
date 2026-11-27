import { useQuery } from "@tanstack/react-query";
import { Bar, BarChart, CartesianGrid, Cell, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Alert, Client, Overview as Ov, RISK_COLOR, Round, api, errMsg } from "../api";
import { Badge, Kpi, Panel, State, tipStyle } from "../ui";

const get = <T,>(url: string) => async () => (await api.get<T>(url)).data;
export default function Overview() {
  const o = useQuery({ queryKey: ["overview"], queryFn: get<Ov>("/dashboard/overview"), refetchInterval: 5000 });
  const t = useQuery({ queryKey: ["trust"], queryFn: get<Client[]>("/trust/clients"), refetchInterval: 5000 });
  const r = useQuery({ queryKey: ["rounds"], queryFn: get<Round[]>("/rounds"), refetchInterval: 5000 });
  const a = useQuery({ queryKey: ["alerts"], queryFn: get<Alert[]>("/alerts"), refetchInterval: 5000 });
  if (o.isLoading) return <State loading />;
  if (o.error) return <State error={errMsg(o.error)} />;
  const d = o.data!;
  const sev = ["low", "medium", "high", "critical"].map((s) => ({ s, n: (t.data ?? []).filter((c) => c.risk_level === s).length }));
  return (<>
    <div className="flex items-center justify-between"><h1 className="text-xl font-semibold">Security Overview</h1><span className="text-xs text-mute">Auto-refresh every 5s (polling)</span></div>
    <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
      <Kpi label="Total Clients" value={d.total_clients} /><Kpi label="Active Clients" value={d.active_clients} tone="#22C55E" />
      <Kpi label="Suspicious Clients" value={d.suspicious_clients} tone="#F59E0B" /><Kpi label="Critical Alerts" value={d.critical_alerts} tone="#EF4444" />
      <Kpi label="Avg Trust Score" value={d.average_trust_score ?? "—"} tone="#06B6D4" /><Kpi label="Network Anomalies" value={d.network_anomalies} />
      <Kpi label="Mitigated Threats" value={d.mitigated_threats} /><Kpi label="Rounds Completed" value={d.rounds_completed} />
    </div>
    <div className="grid lg:grid-cols-2 gap-4">
      <Panel title="Trust Score by Client (relative indicator, not a probability)">
        {!t.data?.length ? <State empty /> : <div className="h-64 p-3"><ResponsiveContainer><BarChart data={t.data}>
          <CartesianGrid stroke="#202938" vertical={false} /><XAxis dataKey="client_code" stroke="#94A3B8" fontSize={12} /><YAxis domain={[0, 100]} stroke="#94A3B8" fontSize={12} />
          <Tooltip contentStyle={tipStyle} /><Bar dataKey="trust_score" radius={[4, 4, 0, 0]}>{t.data.map((c) => <Cell key={c.id} fill={RISK_COLOR[c.risk_level]} />)}</Bar></BarChart></ResponsiveContainer></div>}
      </Panel>
      <Panel title="Global Model Performance per Round">
        {!r.data?.length ? <State empty /> : <div className="h-64 p-3"><ResponsiveContainer><LineChart data={r.data}>
          <CartesianGrid stroke="#202938" /><XAxis dataKey="round_number" stroke="#94A3B8" fontSize={12} /><YAxis stroke="#94A3B8" fontSize={12} />
          <Tooltip contentStyle={tipStyle} /><Legend /><Line dataKey="global_accuracy" name="Accuracy" stroke="#3B82F6" dot={false} strokeWidth={2} />
          <Line dataKey="global_loss" name="Loss" stroke="#06B6D4" dot={false} strokeWidth={2} /></LineChart></ResponsiveContainer></div>}
      </Panel>
      <Panel title="Client Risk Distribution">
        {!t.data?.length ? <State empty /> : <div className="h-56 p-3"><ResponsiveContainer><BarChart data={sev}>
          <CartesianGrid stroke="#202938" vertical={false} /><XAxis dataKey="s" stroke="#94A3B8" fontSize={12} /><YAxis allowDecimals={false} stroke="#94A3B8" fontSize={12} />
          <Tooltip contentStyle={tipStyle} /><Bar dataKey="n" name="Clients">{sev.map((x) => <Cell key={x.s} fill={RISK_COLOR[x.s as keyof typeof RISK_COLOR]} />)}</Bar></BarChart></ResponsiveContainer></div>}
      </Panel>
      <Panel title="Recent Security Alerts">
        {!a.data?.length ? <State empty /> : <table className="w-full"><thead><tr><th>ID</th><th>Client</th><th>Type</th><th>Severity</th><th>Status</th></tr></thead>
          <tbody>{a.data.slice(0, 6).map((x) => <tr key={x.id}><td>#{x.id}</td><td>{x.client}</td><td>{x.alert_type}</td><td><Badge level={x.severity} /></td><td className="capitalize">{x.status}</td></tr>)}</tbody></table>}
      </Panel>
    </div></>);
}
