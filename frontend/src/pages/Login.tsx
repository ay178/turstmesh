import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { ShieldCheck } from "lucide-react";
import { api, errMsg } from "../api";

export default function Login() {
  const nav = useNavigate();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [f, setF] = useState({ username: "", email: "", password: "" });
  const [err, setErr] = useState(""); const [busy, setBusy] = useState(false);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault(); setErr(""); setBusy(true);
    try {
      if (mode === "register") await api.post("/auth/register", f);
      const r = await api.post("/auth/login", { username: f.username, password: f.password });
      localStorage.setItem("tm_token", r.data.access_token); nav("/");
    } catch (x) { setErr(errMsg(x)); } finally { setBusy(false); }
  };
  const set = (k: string) => (e: React.ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: e.target.value });
  return (
    <div className="min-h-screen flex items-center justify-center p-4">
      <form onSubmit={submit} className="card w-full max-w-sm p-6 space-y-4">
        <div className="flex items-center gap-2"><ShieldCheck className="text-primary" /><h1 className="font-semibold text-lg">TRUSTMESH AI</h1></div>
        <p className="text-xs text-mute">Network-aware trust and forensics for federated AI. The first registered user becomes admin.</p>
        <input className="input w-full" placeholder="Username" value={f.username} onChange={set("username")} required minLength={3} />
        {mode === "register" && <input className="input w-full" type="email" placeholder="Email" value={f.email} onChange={set("email")} required />}
        <input className="input w-full" type="password" placeholder="Password (min 8 chars)" value={f.password} onChange={set("password")} required minLength={8} />
        {err && <div className="text-sm text-crit">{err}</div>}
        <button className="btn btn-primary w-full" disabled={busy}>{busy ? "Please wait…" : mode === "login" ? "Sign in" : "Create account"}</button>
        <button type="button" className="text-xs text-mute hover:text-tx w-full" onClick={() => setMode(mode === "login" ? "register" : "login")}>
          {mode === "login" ? "No account? Register" : "Have an account? Sign in"}</button>
      </form>
    </div>);
}
