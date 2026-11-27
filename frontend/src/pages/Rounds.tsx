import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Pause, Play, RotateCcw, Square, StepForward } from "lucide-react";
import { Round, SimStatus, api, errMsg } from "../api";
import { Panel, State } from "../ui";

export default function Rounds() {
  const qc = useQueryClient();
  const [cfg, setCfg] = useState({ rounds: 10, attack: "scale", malicious_enabled: true, auto_quarantine: true, attack_start: 3, background: false, delay_seconds: 0.5 });
  const [err, setErr] = useState("");
  const q = useQuery({ queryKey: ["rounds"], queryFn: async () => (await api.get<Round[]>("/rounds")).data, refetchInterval: 3000 });
  const st = useQuery({ queryKey: ["simstatus"], queryFn: async () => (await api.get<SimStatus>("/simulation/status")).data, refetchInterval: 1000 });
  const run = st.data?.runner; const active = run?.state === "running" || run?.state === "paused";
  const done = () => { setErr(""); qc.invalidateQueries(); };
  const mut = (fn: () => Promise<unknown>) => useMutation({ mutationFn: fn, onSuccess: done, onError: (e) => setErr(errMsg(e)) });
  const start = mut(() => api.post("/simulation/start", cfg));
  const step = mut(() => api.post("/simulation/step", cfg));
  const reset = mut(() => api.post("/simulation/reset"));
  const pause = mut(() => api.post("/simulation/pause"));
  const resume = mut(() => api.post("/simulation/resume"));
  const stop = mut(() => api.post("/simulation/stop"));
  const busy = start.isPending || step.isPending || reset.isPending || active;
  return (<>
    <h1 className="text-xl font-semibold">Training Rounds</h1>
    <Panel title="Simulation control (isolated, synthetic data, 6 clients)">
      <div className="p-4 flex flex-wrap items-end gap-4 text-sm">
        <label className="space-y-1 block"><div className="text-xs text-mute">Rounds</div><input type="number" min={1} max={100} className="input w-24" value={cfg.rounds} onChange={(e) => setCfg({ ...cfg, rounds: +e.target.value })} /></label>
        <label className="space-y-1 block"><div className="text-xs text-mute">Attack type (CL-04)</div><select className="input" value={cfg.attack} onChange={(e) => setCfg({ ...cfg, attack: e.target.value })}>
          <option value="scale">Abnormal magnitude</option><option value="sign_flip">Sign-flipped</option><option value="noise">Noisy deviation</option></select></label>
        <label className="space-y-1 block"><div className="text-xs text-mute">Attack starts at round</div><input type="number" min={1} className="input w-24" value={cfg.attack_start} onChange={(e) => setCfg({ ...cfg, attack_start: +e.target.value })} /></label>
        <label className="flex items-center gap-2"><input type="checkbox" checked={cfg.malicious_enabled} onChange={(e) => setCfg({ ...cfg, malicious_enabled: e.target.checked })} />Malicious client enabled</label>
        <label className="flex items-center gap-2"><input type="checkbox" checked={cfg.auto_quarantine} onChange={(e) => setCfg({ ...cfg, auto_quarantine: e.target.checked })} />Auto-quarantine policy</label>
        <label className="flex items-center gap-2"><input type="checkbox" checked={cfg.background} onChange={(e) => setCfg({ ...cfg, background: e.target.checked })} />Run in background (pausable)</label>
        {cfg.background && <label className="space-y-1 block"><div className="text-xs text-mute">Delay per round (s)</div><input type="number" min={0} max={10} step={0.1} className="input w-24" value={cfg.delay_seconds} onChange={(e) => setCfg({ ...cfg, delay_seconds: +e.target.value })} /></label>}
        <div className="flex gap-2 ml-auto">
          <button className="btn btn-primary flex items-center gap-1" disabled={busy} onClick={() => start.mutate()}><Play size={14} />{start.isPending ? "Running…" : "Run"}</button>
          <button className="btn flex items-center gap-1" disabled={busy} onClick={() => step.mutate()}><StepForward size={14} />Step 1 round</button>
          <button className="btn btn-danger flex items-center gap-1" disabled={busy} onClick={() => confirm("Reset the simulation? All simulated data, alerts and audit entries are deleted.") && reset.mutate()}><RotateCcw size={14} />Reset</button>
        </div>
      </div>
      {run && run.state !== "idle" && <div className="px-4 pb-4 flex flex-wrap items-center gap-3 text-sm border-t border-line pt-3">
        <span>Background run: <b className="capitalize">{run.state}</b> · round {run.rounds_done} of {run.target_rounds}</span>
        <div className="flex-1 min-w-32 h-2 bg-line rounded"><div className="h-2 bg-primary rounded" style={{ width: `${run.target_rounds ? (100 * run.rounds_done) / run.target_rounds : 0}%` }} /></div>
        {run.state === "running" && <button className="btn flex items-center gap-1" onClick={() => pause.mutate()}><Pause size={14} />Pause</button>}
        {run.state === "paused" && <button className="btn flex items-center gap-1" onClick={() => resume.mutate()}><Play size={14} />Resume</button>}
        {active && <button className="btn btn-danger flex items-center gap-1" onClick={() => stop.mutate()}><Square size={14} />Stop</button>}
        {run.error && <span className="text-crit">{run.error}</span>}
        <span className="text-xs text-mute w-full">Pause and Stop take effect after the current round finishes.</span>
      </div>}
      {err && <div className="px-4 pb-3 text-sm text-crit">{err}</div>}
    </Panel>
    <Panel title="Rounds">
      {q.isLoading ? <State loading /> : q.error ? <State error={errMsg(q.error)} /> : !q.data?.length ? <State empty /> :
        <div className="overflow-x-auto"><table className="w-full"><thead><tr><th>Round</th><th>Status</th><th>Participants</th><th>Excluded</th><th>Accuracy</th><th>Loss</th><th>Alerts</th></tr></thead>
          <tbody>{[...q.data].reverse().map((r) => <tr key={r.round_number}><td>{r.round_number}</td><td className="capitalize">{r.status}</td><td>{r.participating_clients.length}</td>
            <td className={r.excluded_clients.length ? "text-warn" : "text-mute"}>{r.excluded_clients.join(", ") || "—"}</td><td>{(r.global_accuracy * 100).toFixed(1)}%</td><td>{r.global_loss.toFixed(3)}</td><td>{r.alerts}</td></tr>)}</tbody></table></div>}
    </Panel></>);
}
