import axios from "axios";
export const api = axios.create({ baseURL: import.meta.env.VITE_API_URL ?? "http://localhost:8000/api/v1" });
api.interceptors.request.use((c) => { const t = localStorage.getItem("tm_token"); if (t) c.headers.Authorization = `Bearer ${t}`; return c; });
api.interceptors.response.use((r) => r, (e) => {
  if (e.response?.status === 401 && !location.pathname.includes("login")) { localStorage.removeItem("tm_token"); location.href = "/login"; }
  return Promise.reject(e);
});
export const errMsg = (e: any): string => { const d = e?.response?.data?.detail; return typeof d === "string" ? d : d ? JSON.stringify(d) : e?.message ?? "Request failed"; };

export type Risk = "low" | "medium" | "high" | "critical";
export interface Client { id: number; client_code: string; name: string; status: string; trust_score: number; risk_score: number; risk_level: Risk; last_seen: string }
export interface ClientDetail extends Client { history: { round_id: number; trust_score: number; overall_risk: number; network_risk: number; update_risk: number; historical_risk: number; coordination_risk: number; explanation: string }[] }
export interface Alert { id: number; alert_type: string; severity: Risk; title: string; description: string; client: string; round_id: number; status: string; evidence: Record<string, unknown>; created_at: string }
export interface Round { round_number: number; status: string; global_accuracy: number; global_loss: number; participating_clients: string[]; excluded_clients: string[]; alerts: number }
export interface Overview { total_clients: number; active_clients: number; suspicious_clients: number; critical_alerts: number; average_trust_score: number | null; network_anomalies: number; mitigated_threats: number; rounds_completed: number }
export const RISK_COLOR: Record<Risk, string> = { low: "#22C55E", medium: "#F59E0B", high: "#F97316", critical: "#EF4444" };
export interface NetEvent { client: string; round: number; latency: number; jitter: number; packet_loss: number; bandwidth: number; communication_frequency: number; anomaly_score: number; anomaly_flag: boolean; details: { metric: string; observed: number; baseline: number; deviation: number; reason: string }[] }
export interface NetMetric { client: string; avg_latency: number; avg_jitter: number; avg_packet_loss: number; avg_bandwidth: number; avg_comm_frequency: number; samples: number; anomalies: number }
export interface Upd { client: string; round: number; update_norm: number; deviation: number; cosine: number; isolation_score: number; anomaly_score: number; anomaly_flag: boolean; explanation: string }
export interface ModelMetrics { rounds: { round: number; accuracy: number; loss: number; suspicious_updates: number; acceptance_rate: number }[]; total_suspicious_updates: number }
export interface Edge { source: string; target: string; label: string; label_strength: string; rounds: number[]; reason: string }
export interface Graph { nodes: { id: string; risk_level: Risk; risk_score: number }[]; edges: Edge[] }
export interface Cluster { members: string[]; label: string; evidence: Edge[] }
export interface TLEvent { timestamp: string | null; type: string; severity: Risk; client: string | null; round: number | null; title: string; detail: string; ref: { alert_id?: number | null; round?: number | null } }
export interface Inv { id: number; title: string; status: string; severity: Risk; client: string | null; alert_ids: number[]; assigned_user: string; created_at: string; updated_at: string }
export interface InvDetail extends Inv { notes: { user: string; content: string; created_at: string }[]; timeline: TLEvent[] }
export interface ReportMeta { id: number; title: string; report_type: string; format: string; size_bytes: number; created_by: string; created_at: string }
export interface Similarity { round: number; clients: string[]; matrix: number[][] }
export interface SimStatus { runner: { state: string; target_rounds: number; rounds_done: number; error: string | null }; current_round: number; global_accuracy: number | null; global_loss: number | null }
export interface AlertDetail extends Alert { notes: { user: string; content: string; created_at: string }[] }
