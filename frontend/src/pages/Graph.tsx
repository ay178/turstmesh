import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import ReactFlow, { Background, Controls, Edge as RFEdge, Node } from "reactflow";
import "reactflow/dist/style.css";
import { Cluster, Edge, Graph as G, RISK_COLOR, api, errMsg } from "../api";
import { Badge, Panel, State } from "../ui";

export default function GraphPage() {
  const [min, setMin] = useState(1); const [hl, setHl] = useState<string[]>([]); const [sel, setSel] = useState<{ kind: "node" | "edge"; id: string } | null>(null);
  const g = useQuery({ queryKey: ["graph"], queryFn: async () => (await api.get<G>("/coordination/graph")).data, refetchInterval: 5000 });
  const cl = useQuery({ queryKey: ["clusters", min], queryFn: async () => (await api.get<Cluster[]>("/coordination/clusters", { params: { min_shared_rounds: min } })).data, refetchInterval: 5000 });
  const edges = useMemo(() => (g.data?.edges ?? []).filter((e) => e.rounds.length >= min), [g.data, min]);
  const nodes: Node[] = useMemo(() => (g.data?.nodes ?? []).map((n, i, a) => {
    const ang = (2 * Math.PI * i) / a.length, col = RISK_COLOR[n.risk_level], on = !hl.length || hl.includes(n.id);
    return { id: n.id, position: { x: 260 + 200 * Math.cos(ang), y: 220 + 170 * Math.sin(ang) }, data: { label: `${n.id} · ${n.risk_score.toFixed(0)}` },
      style: { background: "#111827", color: "#F8FAFC", border: `2px solid ${col}`, borderRadius: 8, fontSize: 12, padding: 8, opacity: on ? 1 : 0.3 } };
  }), [g.data, hl]);
  const rfEdges: RFEdge[] = edges.map((e) => ({ id: `${e.source}|${e.target}`, source: e.source, target: e.target, label: `${e.label_strength} ×${e.rounds.length}`,
    style: { stroke: e.rounds.length >= 3 ? "#EF4444" : "#F59E0B", strokeWidth: 1 + Math.min(e.rounds.length, 5) }, labelStyle: { fill: "#F8FAFC", fontSize: 11 }, labelBgStyle: { fill: "#0D111B" },
    animated: !hl.length || (hl.includes(e.source) && hl.includes(e.target)) }));
  if (g.isLoading) return <State loading />;
  if (g.error) return <State error={errMsg(g.error)} />;
  const node = sel?.kind === "node" ? g.data!.nodes.find((n) => n.id === sel.id) : null;
  const edge: Edge | undefined = sel?.kind === "edge" ? edges.find((e) => `${e.source}|${e.target}` === sel.id) : undefined;
  return (<>
    <div><h1 className="text-xl font-semibold">Attack Graph</h1><p className="text-xs text-mute">Links show clients flagged in the same rounds. Correlation alone does not confirm collusion; labels stay at “potential”.</p></div>
    <div className="grid lg:grid-cols-3 gap-4">
      <div className="lg:col-span-2"><Panel title="Coordination graph" right={<label className="text-xs text-mute flex items-center gap-2">Min shared rounds
        <input type="range" min={1} max={8} value={min} onChange={(e) => setMin(+e.target.value)} /><span className="text-tx">{min}</span></label>}>
        <div className="h-[480px]"><ReactFlow nodes={nodes} edges={rfEdges} fitView nodesDraggable onNodeClick={(_, n) => setSel({ kind: "node", id: n.id })} onEdgeClick={(_, e) => setSel({ kind: "edge", id: e.id })} onPaneClick={() => setSel(null)} proOptions={{ hideAttribution: true }}>
          <Background color="#202938" /><Controls showInteractive={false} /></ReactFlow></div></Panel></div>
      <div className="space-y-4">
        <Panel title="Details">
          <div className="p-4 text-sm space-y-2">
            {node && <><div className="font-medium">{node.id}</div><div className="flex items-center gap-2">Risk <Badge level={node.risk_level} /> <span className="text-mute">{node.risk_score.toFixed(1)}</span></div>
              <div className="text-mute">Linked to: {edges.filter((e) => e.source === node.id || e.target === node.id).map((e) => (e.source === node.id ? e.target : e.source)).join(", ") || "no clients at this threshold"}</div></>}
            {edge && <><div className="font-medium">{edge.source} ↔ {edge.target}</div><div>{edge.label_strength}</div><div className="text-mute">{edge.reason}</div><div className="text-xs">Evidence: flagged together in rounds {edge.rounds.join(", ")}</div></>}
            {!node && !edge && <div className="text-mute">Click a node or a link for evidence.</div>}</div></Panel>
        <Panel title="Clusters">
          {!cl.data?.length ? <div className="p-4 text-sm text-mute">No clusters at this threshold. Typical when a single client is anomalous.</div> :
            <div className="p-3 space-y-2">{cl.data.map((c, i) => <button key={i} className={`w-full text-left card p-3 text-sm ${hl.join() === c.members.join() ? "border-primary" : ""}`} onClick={() => setHl(hl.join() === c.members.join() ? [] : c.members)}>
              <div className="font-medium">{c.members.join(", ")}</div><div className="text-xs text-mute">{c.label}</div></button>)}</div>}</Panel>
      </div></div></>);
}
