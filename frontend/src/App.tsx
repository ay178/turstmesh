import { useState } from "react";
import { NavLink, Navigate, Outlet, Route, Routes, useNavigate, useLocation } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { LayoutDashboard, Server, ShieldAlert, Repeat, Activity, Brain, Search, FileText, Settings as Cog, Network as NetIcon, LogOut, PanelLeftClose, PanelLeft, ShieldCheck } from "lucide-react";
import { api } from "./api";
import Login from "./pages/Login";
import Overview from "./pages/Overview";
import Clients from "./pages/Clients";
import Alerts from "./pages/Alerts";
import Rounds from "./pages/Rounds";
import Network from "./pages/Network";
import Model from "./pages/Model";
import GraphPage from "./pages/Graph";
import Forensics from "./pages/Forensics";
import Reports from "./pages/Reports";
import Settings from "./pages/Settings";

const NAV = [
  { to: "/", label: "Overview", icon: LayoutDashboard },
  { to: "/clients", label: "Federated Clients", icon: Server },
  { to: "/alerts", label: "Security Alerts", icon: ShieldAlert },
  { to: "/network", label: "Network Monitor", icon: Activity },
  { to: "/model", label: "Model Analysis", icon: Brain },
  { to: "/graph", label: "Attack Graph", icon: NetIcon },
  { to: "/forensics", label: "Forensics", icon: Search },
  { to: "/rounds", label: "Training Rounds", icon: Repeat },
  { to: "/reports", label: "Reports", icon: FileText },
  { to: "/settings", label: "Settings", icon: Cog },
];

function Layout() {
  const [open, setOpen] = useState(true);
  const nav = useNavigate(); const loc = useLocation();
  const me = useQuery({ queryKey: ["me"], queryFn: async () => (await api.get("/auth/me")).data });
  const crumb = NAV.find((n) => n.to === loc.pathname)?.label ?? "Overview";
  return (
    <div className="flex min-h-screen">
      <aside className={`${open ? "w-60" : "w-16"} shrink-0 bg-side border-r border-line transition-all flex flex-col`}>
        <div className="h-14 flex items-center gap-2 px-4 border-b border-line"><ShieldCheck className="text-primary shrink-0" size={22} />{open && <span className="font-semibold tracking-wide">TRUSTMESH AI</span>}</div>
        <nav className="flex-1 p-2 space-y-1">
          {NAV.map(({ to, label, icon: Icon }) => (
            <NavLink key={to} to={to} end={to === "/"} className={({ isActive }) => `flex items-center gap-3 px-3 py-2 rounded-md text-sm ${isActive ? "bg-primary/15 text-primary" : "text-mute hover:bg-line/50 hover:text-tx"}`}>
              <Icon size={18} className="shrink-0" />{open && label}</NavLink>))}
        </nav>
        <button className="m-2 btn flex items-center gap-2 justify-center" onClick={() => setOpen(!open)}>{open ? <PanelLeftClose size={16} /> : <PanelLeft size={16} />}{open && "Collapse"}</button>
      </aside>
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-14 bg-bg2 border-b border-line px-6 flex items-center justify-between">
          <div className="text-sm text-mute">TRUSTMESH <span className="mx-1">/</span> <span className="text-tx">{crumb}</span></div>
          <div className="flex items-center gap-4 text-sm"><span className="text-mute">{me.data?.username} <span className="text-xs">({me.data?.role})</span></span>
            <button className="btn flex items-center gap-1" onClick={() => { localStorage.removeItem("tm_token"); nav("/login"); }}><LogOut size={14} />Sign out</button></div>
        </header>
        <main className="p-6 space-y-6"><Outlet /></main>
      </div>
    </div>);
}
const Guard = () => (localStorage.getItem("tm_token") ? <Layout /> : <Navigate to="/login" replace />);

export default function App() {
  return (<Routes>
    <Route path="/login" element={<Login />} />
    <Route element={<Guard />}>
      <Route path="/" element={<Overview />} /><Route path="/clients" element={<Clients />} />
      <Route path="/alerts" element={<Alerts />} /><Route path="/network" element={<Network />} /><Route path="/model" element={<Model />} /><Route path="/graph" element={<GraphPage />} /><Route path="/rounds" element={<Rounds />} /><Route path="/forensics" element={<Forensics />} /><Route path="/reports" element={<Reports />} /><Route path="/settings" element={<Settings />} />
    </Route>
    <Route path="*" element={<Navigate to="/" replace />} />
  </Routes>);
}
