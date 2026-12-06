import { FlaskConical, History, LayoutDashboard, PlusCircle, ShieldCheck } from "lucide-react";
import { NavLink, Route, Routes } from "react-router-dom";
import StatusIndicator from "./components/StatusIndicator";
import Evaluation from "./pages/Evaluation";
import HistoryPage from "./pages/History";
import NewInvestigation from "./pages/NewInvestigation";
import Overview from "./pages/Overview";
import Results from "./pages/Results";
import TracePage from "./pages/Trace";

const nav = [
  { to: "/", label: "Overview", icon: LayoutDashboard }, { to: "/new", label: "New Investigation", icon: PlusCircle },
  { to: "/history", label: "History", icon: History }, { to: "/evaluation", label: "AI Evaluation", icon: FlaskConical },
];

export default function App() {
  return (
    <div className="flex min-h-screen">
      <aside className="hidden w-60 shrink-0 border-r border-ink-700 bg-ink-900 md:block">
        <div className="flex items-center gap-2 px-5 py-4"><ShieldCheck className="h-6 w-6 text-accent" /><span className="text-lg font-semibold tracking-tight">SentinelX</span></div>
        <nav className="space-y-1 px-3">
          {nav.map(({ to, label, icon: Icon }) => (
            <NavLink key={to} to={to} end={to === "/"} className={({ isActive }) => `flex items-center gap-2.5 rounded-md px-3 py-2 text-sm ${isActive ? "bg-ink-700 text-white" : "text-slate-400 hover:bg-ink-800 hover:text-slate-200"}`}>
              <Icon className="h-4 w-4" />{label}
            </NavLink>))}
        </nav>
        <div className="mt-6 space-y-2 px-5 text-xs text-slate-400">
          <div className="label">Status</div>
          <StatusIndicator />
          <p className="pt-3 leading-relaxed text-slate-500">Recommendation-only. SentinelX never opens URLs or attachments, sends mail, or takes containment actions.</p>
        </div>
      </aside>
      <main className="min-w-0 flex-1">
        <div className="md:hidden flex gap-3 overflow-x-auto border-b border-ink-700 bg-ink-900 px-3 py-2 text-sm">
          {nav.map((n) => <NavLink key={n.to} to={n.to} end className="whitespace-nowrap text-slate-300">{n.label}</NavLink>)}
        </div>
        <div className="mx-auto max-w-7xl p-5 md:p-8">
          <Routes>
            <Route path="/" element={<Overview />} /><Route path="/new" element={<NewInvestigation />} />
            <Route path="/investigations/:id" element={<Results />} /><Route path="/investigations/:id/trace" element={<TracePage />} />
            <Route path="/history" element={<HistoryPage />} /><Route path="/evaluation" element={<Evaluation />} />
            <Route path="*" element={<div className="text-slate-400">Not found</div>} />
          </Routes>
        </div>
      </main>
    </div>
  );
}
