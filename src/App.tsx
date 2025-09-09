// src/App.tsx — Airdrop Tracker (Blue/Purple, Local-first)
// Libraries yang dipakai:
// - react, framer-motion, lucide-react, recharts, tailwindcss
// Pastikan sudah install:  npm i framer-motion lucide-react recharts

import React, { useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
} from "recharts";
import {
  Star,
  Plus,
  Search,
  Filter,
  Calendar,
  Globe,
  Link as LinkIcon,
  Upload as UploadIcon,
  Download as DownloadIcon,
  Trash2,
  Edit,
  CheckCircle2,
  ArrowUpDown,
  Eye,
  EyeOff,
  Copy,
  Lock,
  Unlock,
  Wallet,
  X,
} from "lucide-react";

/* ================= THEME ================= */
const THEME = {
  gFrom: "#6D28D9",
  gTo: "#2563EB",
  font:
    "'Plus Jakarta Sans', ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto",
  input:
    "bg-indigo-900/50 text-indigo-100 placeholder:text-indigo-300/50 ring-1 ring-indigo-400/20 focus:ring-indigo-400/40 rounded-xl px-3 py-2 outline-none",
  cardOuter: "rounded-3xl p-[2px]",
  cardInner: "rounded-[22px] bg-slate-900/80 ring-1 ring-white/10",
};
const gradientBorder = (): React.CSSProperties => ({
  backgroundImage: `linear-gradient(135deg, ${THEME.gFrom}, ${THEME.gTo})`,
});
const cn = (...xs: (string | false | null | undefined)[]) =>
  xs.filter(Boolean).join(" ");

/* ================= DATA TYPES ================= */
const STATUS = ["Upcoming", "Active", "Ended", "Claimed"] as const;
const CHAINS = ["BNB", "Ethereum", "Base", "Solana", "Arbitrum", "Other"] as const;
const PRIORITY = ["Low", "Medium", "High", "Critical"] as const;

type Status = (typeof STATUS)[number];
type Chain = (typeof CHAINS)[number];
type Priority = (typeof PRIORITY)[number];

type TaskItem = { id: string; text: string; done: boolean };
type Project = {
  id: string;
  name: string;
  chain: Chain;
  url?: string;
  twitter?: string;
  logoDataUrl?: string;
  status: Status;
  deadline?: string;
  rewardType?: string;
  allocation?: string;
  points?: number;
  priority: Priority;
  tags: string[];
  wallets: string[];
  tasks: TaskItem[];
  notes?: string;
  createdAt: string;
  updatedAt: string;
};

// Vault
type VaultEntry = {
  id: string;
  label: string;
  address?: string;
  privateKey?: string;
  mnemonic?: string;
  createdAt: string;
};
type VaultBlob = { saltB64: string; ivB64: string; dataB64: string };

const STORAGE_KEY = "airdrop-tracker:v1";
const VAULT_KEY = "airdrop-tracker:vault";

/* ================= UTIL ================= */
const uid = () =>
  crypto.randomUUID ? crypto.randomUUID() : Math.random().toString(36).slice(2);
const saveProjects = (ps: Project[]) =>
  localStorage.setItem(STORAGE_KEY, JSON.stringify(ps));
const loadProjects = (): Project[] => {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return seedProjects();
    const arr = JSON.parse(raw);
    return Array.isArray(arr) ? (arr as Project[]) : seedProjects();
  } catch {
    return seedProjects();
  }
};
function seedProjects(): Project[] {
  const now = new Date();
  return [
    {
      id: uid(),
      name: "Pharos Testnet",
      chain: "Base",
      url: "https://example.com",
      twitter: "https://twitter.com/base",
      status: "Active",
      deadline: new Date(now.getTime() + 14 * 864e5).toISOString().slice(0, 10),
      rewardType: "Points",
      allocation: "Leaderboard",
      points: 4200,
      priority: "High",
      tags: ["testnet", "quests"],
      wallets: [],
      tasks: [
        { id: uid(), text: "Connect wallet & verify Discord", done: true },
        { id: uid(), text: "Bridge test tokens", done: false },
        { id: uid(), text: "Complete 10 swaps", done: false },
      ],
      notes: "Bridge weekend = gas murah.",
      createdAt: now.toISOString(),
      updatedAt: now.toISOString(),
    },
  ];
}
function statusBadge(s: Status) {
  return {
    Upcoming: "bg-blue-100 text-blue-700 border-blue-200",
    Active: "bg-purple-100 text-purple-700 border-purple-200",
    Ended: "bg-gray-100 text-gray-700 border-gray-200",
    Claimed: "bg-emerald-100 text-emerald-700 border-emerald-200",
  }[s];
}
const priorityDot = (p: Priority) => {
  const c = {
    Low: "bg-gray-300",
    Medium: "bg-yellow-400",
    High: "bg-orange-500",
    Critical: "bg-red-600",
  }[p];
  return <span className={cn("inline-block w-2 h-2 rounded-full", c)} />;
};

/* ===== Vault crypto (AES-GCM + PBKDF2) ===== */
const b64 = {
  enc: (u: Uint8Array) => btoa(String.fromCharCode(...u)),
  dec: (s: string) => new Uint8Array(atob(s).split("").map((c) => c.charCodeAt(0))),
};
async function deriveKey(password: string, salt: Uint8Array) {
  const mat = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 250_000, hash: "SHA-256" },
    mat,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}
async function encryptVault(entries: VaultEntry[], password: string): Promise<VaultBlob> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt);
  const data = new TextEncoder().encode(JSON.stringify(entries));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data));
  return { saltB64: b64.enc(salt), ivB64: b64.enc(iv), dataB64: b64.enc(ct) };
}
async function decryptVault(blob: VaultBlob, password: string): Promise<VaultEntry[]> {
  const key = await deriveKey(password, b64.dec(blob.saltB64));
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64.dec(blob.ivB64) },
    key,
    b64.dec(blob.dataB64)
  );
  return JSON.parse(new TextDecoder().decode(new Uint8Array(pt)));
}

/* ================= APP ================= */
export default function App() {
  // font
  useEffect(() => {
    const id = "pj-font";
    if (!document.getElementById(id)) {
      const link = document.createElement("link");
      link.id = id;
      link.rel = "stylesheet";
      link.href =
        "https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap";
      document.head.appendChild(link);
    }
  }, []);

  const [tab, setTab] = useState<"Tracker" | "Portfolio" | "Vault">("Tracker");

  const [projects, setProjects] = useState<Project[]>(() => loadProjects());
  useEffect(() => saveProjects(projects), [projects]);

  // filters
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState<Status | "All">("All");
  const [chainFilter, setChainFilter] = useState<Chain | "All">("All");
  const [sortBy, setSortBy] = useState<"priority" | "deadline" | "updatedAt">("priority");

  // modal
  const [showForm, setShowForm] = useState(false);
  const [editing, setEditing] = useState<Project | null>(null);

  // vault
  const [vaultBlob, setVaultBlob] = useState<VaultBlob | null>(() => {
    const raw = localStorage.getItem(VAULT_KEY);
    return raw ? (JSON.parse(raw) as VaultBlob) : null;
  });
  const [vaultEntries, setVaultEntries] = useState<VaultEntry[] | null>(null);
  const [vaultUnlocked, setVaultUnlocked] = useState(false);

  // derived
  const filtered = useMemo(() => {
    let arr = projects.slice();
    if (query) {
      const q = query.toLowerCase();
      arr = arr.filter((p) =>
        [p.name, p.chain, p.url, p.twitter, p.tags.join(" "), p.notes]
          .join(" ")
          .toLowerCase()
          .includes(q)
      );
    }
    if (statusFilter !== "All") arr = arr.filter((p) => p.status === statusFilter);
    if (chainFilter !== "All") arr = arr.filter((p) => p.chain === chainFilter);
    arr.sort((a, b) => {
      if (sortBy === "priority") {
        const order: Record<Priority, number> = {
          Low: 0,
          Medium: 1,
          High: 2,
          Critical: 3,
        };
        return order[b.priority] - order[a.priority];
      }
      if (sortBy === "deadline")
        return (a.deadline || "9999-12-31").localeCompare(b.deadline || "9999-12-31");
      return b.updatedAt.localeCompare(a.updatedAt);
    });
    return arr;
  }, [projects, query, statusFilter, chainFilter, sortBy]);

  const stats = useMemo(() => {
    const byStatus = Object.fromEntries(STATUS.map((s) => [s, 0])) as Record<Status, number>;
    const byChain = Object.fromEntries(CHAINS.map((c) => [c, 0])) as Record<Chain, number>;
    projects.forEach((p) => {
      byStatus[p.status] += 1;
      byChain[p.chain] += 1;
    });
    const upcoming = projects.filter((p) => p.deadline && p.status !== "Claimed").slice(0, 3);
    const totalTasks = projects.reduce((a, p) => a + p.tasks.length, 0);
    const doneTasks = projects.reduce((a, p) => a + p.tasks.filter((t) => t.done).length, 0);
    const completion = totalTasks ? Math.round((doneTasks / totalTasks) * 100) : 0;
    return { count: projects.length, byStatus, byChain, upcoming, completion };
  }, [projects]);

  // ops
  const upsert = (p: Project) => {
    setProjects((prev) => {
      const i = prev.findIndex((x) => x.id === p.id);
      if (i >= 0) {
        const next = [...prev];
        next[i] = p;
        return next;
      }
      return [p, ...prev];
    });
    setShowForm(false);
    setEditing(null);
  };
  const remove = (id: string) => setProjects((prev) => prev.filter((p) => p.id !== id));
  const markClaimed = (p: Project) =>
    upsert({ ...p, status: "Claimed", updatedAt: new Date().toISOString() });

  const exportJSON = () => {
    const blob = new Blob([JSON.stringify(projects, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `airdrop-projects-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };
  const importJSON = (file: File) => {
    const r = new FileReader();
    r.onload = () => {
      try {
        const parsed = JSON.parse(String(r.result));
        if (!Array.isArray(parsed)) throw 0;
        setProjects(parsed as Project[]);
      } catch {
        alert("File tidak valid. Gunakan file export dari aplikasi ini.");
      }
    };
    r.readAsText(file);
  };

  return (
    <div
      className="min-h-screen text-white overflow-x-hidden"
      style={{
        fontFamily: THEME.font,
        background: "linear-gradient(135deg,#0f172a,#1e1b4b 40%,#111827)",
      }}
    >
      {/* Header */}
      <header className="sticky top-0 z-40 bg-black/30 backdrop-blur border-b border-white/10">
        <div className="max-w-6xl mx-auto px-4 py-3 flex items-center gap-3">
          <div className="w-9 h-9 rounded-xl p-[2px]" style={gradientBorder()}>
            <div className="w-full h-full rounded-[10px] bg-slate-900 grid place-items-center">
              <Star className="w-5 h-5 text-indigo-300" />
            </div>
          </div>
          <div className="mr-auto">
            <h1 className="font-semibold text-lg leading-tight">Airdrop Tracker</h1>
            <p className="text-xs text-indigo-200/70">
              Local-first · Biru & Ungu · Animasi smooth ✨
            </p>
          </div>

          {/* Tabs */}
          <nav className="relative flex bg-white/5 ring-1 ring-white/10 rounded-2xl p-1 overflow-hidden">
            {(["Tracker", "Portfolio", "Vault"] as const).map((t) => (
              <motion.button
                key={t}
                onClick={() => setTab(t)}
                whileTap={{ scale: 0.97 }}
                whileHover={{ opacity: 0.95 }}
                className={cn(
                  "px-4 py-1.5 rounded-xl text-sm font-medium min-w-[92px] text-center transition",
                  tab === t
                    ? "bg-gradient-to-r from-violet-600 to-blue-600 text-white"
                    : "text-indigo-200/90 hover:text-white"
                )}
              >
                {t}
              </motion.button>
            ))}
          </nav>
        </div>
      </header>

      {/* Main */}
      <main className="max-w-6xl mx-auto px-4 py-6">
        <AnimatePresence mode="wait">
          <motion.div
            key={tab}
            initial={{ opacity: 0, x: 20 }}
            animate={{ opacity: 1, x: 0 }}
            exit={{ opacity: 0, x: -20 }}
            transition={{ duration: 0.25 }}
          >
            {tab === "Tracker" && (
              <TrackerPage
                filtered={filtered}
                stats={stats}
                queryState={{
                  query,
                  setQuery,
                  statusFilter,
                  setStatusFilter,
                  chainFilter,
                  setChainFilter,
                  sortBy,
                  setSortBy,
                }}
                onAdd={() => {
                  setEditing(null);
                  setShowForm(true);
                }}
                onEdit={(p: Project) => {
                  setEditing(p);
                  setShowForm(true);
                }}
                onDelete={(id: string) => remove(id)}
                onClaim={(p: Project) => markClaimed(p)}
                onExport={exportJSON}
                onImport={importJSON}
              />
            )}

            {tab === "Portfolio" && <PortfolioPage projects={projects} stats={stats} />}

            {tab === "Vault" && (
              <VaultPage
                vaultBlob={vaultBlob}
                setVaultBlob={setVaultBlob as any}
                vaultEntries={vaultEntries}
                setVaultEntries={setVaultEntries}
                vaultUnlocked={vaultUnlocked}
                setVaultUnlocked={setVaultUnlocked}
              />
            )}
          </motion.div>
        </AnimatePresence>
      </main>

      {/* Modal */}
      <AnimatePresence>
        {showForm && (
          <Modal onClose={() => setShowForm(false)}>
            <ProjectForm initial={editing} onCancel={() => setShowForm(false)} onSave={upsert} />
          </Modal>
        )}
      </AnimatePresence>

      <footer className="max-w-6xl mx-auto px-4 pb-8 pt-4 text-[11px] text-indigo-200/60">
        <div className="flex items-center justify-between gap-3 flex-wrap">
          <span>
            Local-first • Data proyek di browser (localStorage). Vault terenkripsi
            (AES-GCM + PBKDF2).
          </span>
          <span>Tema: Biru & Ungu • Framer Motion</span>
        </div>
      </footer>
    </div>
  );
}

/* ================= PAGES ================= */
function TrackerPage({
  filtered,
  stats,
  queryState,
  onAdd,
  onEdit,
  onDelete,
  onClaim,
  onExport,
  onImport,
}: any) {
  const {
    query,
    setQuery,
    statusFilter,
    setStatusFilter,
    chainFilter,
    setChainFilter,
    sortBy,
    setSortBy,
  } = queryState;

  return (
    <div>
      {/* Top controls */}
      <div className="grid md:flex items-center gap-3 mb-5">
        <div className="md:hidden bg-white/5 ring-1 ring-white/10 rounded-xl px-3 py-2 flex items-center gap-2">
          <Search className="w-4 h-4 text-indigo-200" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Cari project…"
            className="bg-transparent outline-none text-sm placeholder:text-indigo-200/50 w-full"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Filter className="w-4 h-4 text-indigo-300" />
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as any)}
            className={`text-sm ${THEME.input}`}
          >
            <option value="All">Semua Status</option>
            {STATUS.map((s: Status) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <select
            value={chainFilter}
            onChange={(e) => setChainFilter(e.target.value as any)}
            className={`text-sm ${THEME.input}`}
          >
            <option value="All">Semua Chain</option>
            {CHAINS.map((c: Chain) => (
              <option key={c} value={c}>
                {c}
              </option>
            ))}
          </select>
          <button
            onClick={() =>
              setSortBy((s: string) =>
                s === "priority" ? "deadline" : s === "deadline" ? "updatedAt" : "priority"
              )
            }
            className="inline-flex items-center gap-2 bg-indigo-900/50 text-indigo-100 ring-1 ring-indigo-400/20 hover:bg-indigo-900/60 rounded-xl px-3 py-2 text-sm"
          >
            <ArrowUpDown className="w-4 h-4" />
            {sortBy === "priority" ? "Prioritas" : sortBy === "deadline" ? "Deadline" : "Terbaru"}
          </button>
        </div>

        <div className="md:ml-auto flex items-center gap-2">
          <button
            onClick={onExport}
            className="inline-flex items-center gap-2 bg-white/10 hover:bg-white/20 rounded-xl px-3 py-2 text-sm ring-1 ring-white/10"
          >
            <DownloadIcon className="w-4 h-4" /> Export
          </button>
          <label className="inline-flex items-center gap-2 bg-white/10 hover:bg-white/20 rounded-xl px-3 py-2 text-sm ring-1 ring-white/10 cursor-pointer">
            <UploadIcon className="w-4 h-4" /> Import
            <input
              type="file"
              accept="application/json"
              onChange={(e) => e.target.files && onImport(e.target.files[0])}
              className="hidden"
            />
          </label>
          <button
            onClick={onAdd}
            className="inline-flex items-center gap-2 bg-gradient-to-r from-violet-600 to-blue-600 hover:opacity-95 rounded-xl px-3 py-2 text-sm"
          >
            <Plus className="w-4 h-4" /> Tambah Project
          </button>
        </div>
      </div>

      {/* Small stats */}
      <div className="grid grid-cols-4 gap-2 text-center text-xs mb-5">
        {STATUS.map((s: Status) => (
          <div key={s} className="bg-white/5 ring-1 ring-white/10 rounded-xl px-2 py-2">
            <div className="font-semibold">{stats.byStatus[s]}</div>
            <div className="text-indigo-200/70">{s}</div>
          </div>
        ))}
      </div>

      {/* Cards */}
      <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-4">
        {filtered.map((p: Project) => (
          <motion.div
            key={p.id}
            layout
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -10 }}
            transition={{ duration: 0.18 }}
          >
            <div className={THEME.cardOuter} style={gradientBorder()}>
              <div className={cn(THEME.cardInner, "p-4 h-full flex flex-col")}>
                <div className="flex items-start gap-3">
                  <ProjectAvatar project={p} />
                  <div className="mr-auto">
                    <div className="font-semibold leading-snug">{p.name}</div>
                    <div className="text-xs text-indigo-200/70 flex items-center gap-2 mt-0.5">
                      <span className="inline-flex items-center gap-1">
                        <Globe className="w-3 h-3" /> {p.chain}
                      </span>
                      {p.deadline && (
                        <span className="inline-flex items-center gap-1">
                          <Calendar className="w-3 h-3" /> {p.deadline}
                        </span>
                      )}
                    </div>
                  </div>
                  <span className={cn("text-xs border px-2 py-1 rounded-lg", statusBadge(p.status))}>
                    {p.status}
                  </span>
                </div>

                <div className="flex flex-wrap gap-1.5 mt-3">
                  <span className="inline-flex items-center gap-1 text-[10px] px-2 py-1 rounded-full bg-white/5 ring-1 ring-white/10">
                    {priorityDot(p.priority)} <span className="opacity-80">{p.priority}</span>
                  </span>
                  {p.tags.slice(0, 4).map((t) => (
                    <span
                      key={t}
                      className="text-[10px] px-2 py-1 rounded-full bg-white/5 ring-1 ring-white/10 opacity-90"
                    >
                      #{t}
                    </span>
                  ))}
                </div>

                <div className="mt-4 grid grid-cols-3 gap-2">
                  {p.url && (
                    <a
                      href={p.url}
                      target="_blank"
                      rel="noreferrer"
                      className="text-xs bg-white/5 hover:bg-white/10 transition rounded-xl px-3 py-2 text-center ring-1 ring-white/10 inline-flex items-center justify-center gap-1"
                    >
                      <LinkIcon className="w-3 h-3" /> Site
                    </a>
                  )}
                  {p.twitter && (
                    <a
                      href={p.twitter}
                      target="_blank"
                      rel="noreferrer"
                      className="text-xs bg-white/5 hover:bg-white/10 transition rounded-xl px-3 py-2 text-center ring-1 ring-white/10 inline-flex items-center justify-center gap-1"
                    >
                      <LinkIcon className="w-3 h-3" /> Twitter
                    </a>
                  )}
                  <button
                    onClick={() => onClaim(p)}
                    disabled={p.status === "Claimed"}
                    className={cn(
                      "text-xs transition rounded-xl px-3 py-2 text-center ring-1 ring-white/10 inline-flex items-center justify-center gap-1",
                      p.status === "Claimed"
                        ? "bg-emerald-500/10 text-emerald-200"
                        : "bg-white/5 hover:bg-white/10"
                    )}
                    title="Tandai sudah klaim"
                  >
                    <CheckCircle2 className="w-3 h-3" /> Claim
                  </button>
                </div>

                {p.notes && (
                  <div className="mt-3 text-xs text-indigo-100/80 line-clamp-2">{p.notes}</div>
                )}

                <div className="mt-4 flex items-center justify-end gap-2">
                  <button
                    onClick={() => onEdit(p)}
                    className="text-xs bg-white/5 hover:bg-white/10 transition rounded-xl px-3 py-2 ring-1 ring-white/10 inline-flex items-center gap-1"
                  >
                    <Edit className="w-3 h-3" /> Edit
                  </button>
                  <button
                    onClick={() => onDelete(p.id)}
                    className="text-xs bg-red-500/10 hover:bg-red-500/20 text-red-200 transition rounded-xl px-3 py-2 ring-1 ring-red-500/30 inline-flex items-center gap-1"
                  >
                    <Trash2 className="w-3 h-3" /> Hapus
                  </button>
                </div>
              </div>
            </div>
          </motion.div>
        ))}
      </div>

      {filtered.length === 0 && (
        <div className="text-center text-indigo-200/70 mt-16">
          Belum ada data yang cocok. Tambahkan project airdrop pertamamu ✨
        </div>
      )}
    </div>
  );
}

function PortfolioPage({ projects, stats }: { projects: Project[]; stats: any }) {
  const statusData = STATUS.map((s) => ({ name: s, value: stats.byStatus[s] }));
  const chainData = CHAINS.map((c) => ({
    chain: c,
    total: projects.filter((p) => p.chain === c).length,
  }));
  const COLORS = ["#A78BFA", "#60A5FA", "#34D399", "#F59E0B"];

  const deadlines = projects
    .filter((p) => p.deadline)
    .map((p) => ({ id: p.id, date: p.deadline as string, status: p.status }));

  return (
    <div className="grid gap-6">
      <div className="grid md:grid-cols-3 gap-3">
        <StatCard title="Total Projects" value={stats.count} />
        <StatCard title="Checklist Selesai" value={`${stats.completion}%`} />
        <StatCard title="Upcoming" value={stats.upcoming.length} />
      </div>

      <div className="grid md:grid-cols-2 gap-6">
        <div className={THEME.cardOuter} style={gradientBorder()}>
          <div className={cn(THEME.cardInner, "p-4")}>
            <h3 className="text-sm mb-2">Distribusi Status</h3>
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie data={statusData} dataKey="value" nameKey="name" innerRadius={50} outerRadius={80} paddingAngle={2}>
                    {statusData.map((_, i) => (
                      <Cell key={i} fill={COLORS[i % COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={{ background: "#0f172a", border: "1px solid rgba(255,255,255,0.1)", borderRadius: 12 }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>

        <div className={THEME.cardOuter} style={gradientBorder()}>
          <div className={cn(THEME.cardInner, "p-4")}>
            <h3 className="text-sm mb-2">Projects per Chain</h3>
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={chainData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.1)" />
                  <XAxis dataKey="chain" stroke="#c7d2fe" />
                  <YAxis allowDecimals={false} stroke="#c7d2fe" />
                  <Tooltip contentStyle={{ background: "#0f172a", border: "1px solid rgba(255,255,255,0.1)", borderRadius: 12 }} />
                  <Bar dataKey="total" radius={[8, 8, 0, 0]} fill="#60A5FA" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      </div>

      <div className={THEME.cardOuter} style={gradientBorder()}>
        <div className={cn(THEME.cardInner, "p-4")}>
          <h3 className="text-sm mb-3">Deadline Heatmap (16 minggu ke depan)</h3>
          <DeadlineHeatmap deadlines={deadlines} weeks={16} />
        </div>
      </div>
    </div>
  );
}
function StatCard({ title, value }: { title: string; value: React.ReactNode }) {
  return (
    <div className={THEME.cardOuter} style={gradientBorder()}>
      <div className={cn(THEME.cardInner, "p-4")}>
        <div className="text-xs text-indigo-200/80">{title}</div>
        <div className="text-2xl font-semibold mt-1">{value}</div>
      </div>
    </div>
  );
}

/* =============== HEATMAP =============== */
function startOfWeek(date: Date) {
  const d = new Date(date);
  const day = (d.getDay() + 6) % 7; // Mon=0
  d.setDate(d.getDate() - day);
  d.setHours(0, 0, 0, 0);
  return d;
}
const iso = (d: Date) => d.toISOString().slice(0, 10);
function DeadlineHeatmap({
  deadlines,
  weeks = 16,
}: {
  deadlines: { id: string; date: string; status: Status }[];
  weeks?: number;
}) {
  const start = startOfWeek(new Date());
  const days: { date: string; count: number }[] = [];
  for (let w = 0; w < weeks; w++) {
    for (let i = 0; i < 7; i++) {
      const d = new Date(start);
      d.setDate(d.getDate() + w * 7 + i);
      days.push({ date: iso(d), count: 0 });
    }
  }
  const map = new Map(days.map((x) => [x.date, x] as const));
  deadlines.forEach((dl) => {
    const cell = map.get(dl.date);
    if (cell) cell.count += 1;
  });
  const max = Math.max(1, ...days.map((d) => d.count));
  return (
    <div className="overflow-x-auto">
      <div className="grid grid-cols-16 gap-1" style={{ gridTemplateColumns: `repeat(${weeks}, minmax(14px, 1fr))` }}>
        {Array.from({ length: weeks }).map((_, w) => (
          <div key={w} className="grid grid-rows-7 gap-1">
            {Array.from({ length: 7 }).map((__, i) => {
              const cell = days[w * 7 + i];
              const intensity = cell.count / max;
              const bg = `rgba(99,102,241,${0.15 + intensity * 0.75})`;
              return (
                <div key={i} className="w-5 h-5 rounded-md ring-1 ring-white/10" title={`${cell.date} • ${cell.count} deadline`} style={{ background: bg }} />
              );
            })}
          </div>
        ))}
      </div>
      <div className="text-[10px] text-indigo-200/70 mt-2">
        Mon → Sun per kolom; semakin gelap = lebih banyak deadline.
      </div>
    </div>
  );
}

/* ================= VAULT ================= */
function VaultPage({
  vaultBlob,
  setVaultBlob,
  vaultEntries,
  setVaultEntries,
  vaultUnlocked,
  setVaultUnlocked,
}: {
  vaultBlob: VaultBlob | null;
  setVaultBlob: (b: VaultBlob) => void;
  vaultEntries: VaultEntry[] | null;
  setVaultEntries: (v: VaultEntry[] | null) => void;
  vaultUnlocked: boolean;
  setVaultUnlocked: (v: boolean) => void;
}) {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [show, setShow] = useState(false);
  const [ack, setAck] = useState(false);

  async function createVault() {
    if (password.length < 8) return alert("Password minimal 8 karakter");
    if (password !== confirm) return alert("Konfirmasi password tidak sama");
    const blob = await encryptVault([], password);
    localStorage.setItem(VAULT_KEY, JSON.stringify(blob));
    setVaultBlob(blob);
    setVaultEntries([]);
    setVaultUnlocked(true);
  }
  async function unlock() {
    if (!vaultBlob) return;
    try {
      const entries = await decryptVault(vaultBlob, password);
      setVaultEntries(entries);
      setVaultUnlocked(true);
    } catch {
      alert("Password salah atau vault rusak");
    }
  }
  async function persist(entries: VaultEntry[]) {
    if (!password) return alert("Vault belum terbuka");
    const blob = await encryptVault(entries, password);
    localStorage.setItem(VAULT_KEY, JSON.stringify(blob));
    setVaultBlob(blob);
    setVaultEntries(entries);
  }
  const lock = () => {
    setVaultUnlocked(false);
    setVaultEntries(null);
    setPassword("");
    setConfirm("");
  };

  function addEntry(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = e.currentTarget as any;
    const entry: VaultEntry = {
      id: uid(),
      label: String(f.label.value).trim(),
      address: String(f.address.value).trim() || undefined,
      privateKey: String(f.privateKey.value).trim() || undefined,
      mnemonic: String(f.mnemonic.value).trim() || undefined,
      createdAt: new Date().toISOString(),
    };
    if (!entry.label) return alert("Label wajib diisi");
    persist([entry, ...(vaultEntries || [])]);
    f.reset();
  }
  const remove = (id: string) => persist((vaultEntries || []).filter((v) => v.id !== id));

  return (
    <div className="grid gap-6">
      {/* notice */}
      <div className={THEME.cardOuter} style={gradientBorder()}>
        <div className={cn(THEME.cardInner, "p-4")}>
          <div className="flex items-start gap-3">
            <div className="mr-auto">
              <h3 className="font-semibold">Secure Wallet Vault</h3>
              <p className="text-xs text-indigo-200/80 mt-1 max-w-xl">
                <strong>Peringatan:</strong> Hindari menyimpan <em>seed phrase/private key</em> asli.
                Jika tetap ingin, gunakan password kuat & perangkat pribadi.
                Data dienkripsi lokal (AES-GCM + PBKDF2) dan tidak di-upload.
              </p>
            </div>
            {vaultUnlocked && (
              <button
                onClick={lock}
                className="text-xs inline-flex items-center gap-1 bg-white/5 ring-1 ring-white/10 rounded-xl px-3 py-2"
              >
                <Lock className="w-3 h-3" /> Lock
              </button>
            )}
          </div>
        </div>
      </div>

      {!vaultBlob ? (
        <div className={THEME.cardOuter} style={gradientBorder()}>
          <div className={cn(THEME.cardInner, "p-4 grid gap-3")}>
            <h4 className="font-medium">Buat Vault Baru</h4>
            <label className="text-xs flex items-center gap-2">
              <input
                type="checkbox"
                className="accent-violet-600"
                checked={ack}
                onChange={(e) => setAck(e.target.checked)}
              />
              Saya paham risiko menyimpan seed/private key.
            </label>
            <div className="grid md:grid-cols-2 gap-2">
              <input
                type={show ? "text" : "password"}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Password vault"
                className={THEME.input}
              />
              <input
                type={show ? "text" : "password"}
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                placeholder="Ulangi password"
                className={THEME.input}
              />
            </div>
            <button
              onClick={() => setShow((s) => !s)}
              className="text-xs inline-flex items-center gap-1 opacity-80 hover:opacity-100"
            >
              {show ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />} Lihat password
            </button>
            <button
              disabled={!ack || password.length < 8 || password !== confirm}
              onClick={createVault}
              className="justify-self-start text-sm bg-gradient-to-r from-violet-600 to-blue-600 disabled:opacity-40 rounded-xl px-3 py-2"
            >
              Buat Vault
            </button>
          </div>
        </div>
      ) : !vaultUnlocked ? (
        <div className={THEME.cardOuter} style={gradientBorder()}>
          <div className={cn(THEME.cardInner, "p-4 grid gap-3 max-w-md")}>
            <h4 className="font-medium">Unlock Vault</h4>
            <input
              type={show ? "text" : "password"}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Password vault"
              className={THEME.input}
            />
            <button
              onClick={() => setShow((s) => !s)}
              className="text-xs inline-flex items-center gap-1 opacity-80 hover:opacity-100"
            >
              {show ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />} Lihat password
            </button>
            <button
              onClick={unlock}
              className="justify-self-start text-sm bg-gradient-to-r from-violet-600 to-blue-600 rounded-xl px-3 py-2 inline-flex items-center gap-1"
            >
              <Unlock className="w-3 h-3" /> Unlock
            </button>
          </div>
        </div>
      ) : (
        <div className="grid gap-6">
          <form onSubmit={addEntry} className={THEME.cardOuter} style={gradientBorder()}>
            <div className={cn(THEME.cardInner, "p-4 grid gap-3")}>
              <h4 className="font-medium">Tambah Entry</h4>
              <div className="grid md:grid-cols-2 gap-3">
                <input name="label" placeholder="Label (contoh: Wallet Farming)" className={THEME.input} />
                <input name="address" placeholder="Address (opsional)" className={THEME.input} />
                <SecretInput name="privateKey" placeholder="Private Key (0x…)" />
                <SecretInput name="mnemonic" placeholder="Seed phrase (12/24 kata)" />
              </div>
              <button
                type="submit"
                className="justify-self-start text-sm bg-white/5 hover:bg-white/10 rounded-xl px-3 py-2 ring-1 ring-white/10"
              >
                Simpan ke Vault
              </button>
            </div>
          </form>

          <div className="grid md:grid-cols-2 gap-3">
            {(vaultEntries || []).map((v) => (
              <div key={v.id} className={THEME.cardOuter} style={gradientBorder()}>
                <div className={cn(THEME.cardInner, "p-4 grid gap-2")}>
                  <div className="flex items-start gap-2">
                    <div className="mr-auto">
                      <div className="font-medium">{v.label}</div>
                      <div className="text-[10px] text-indigo-200/70">
                        {new Date(v.createdAt).toLocaleString()}
                      </div>
                    </div>
                    <button
                      onClick={() => remove(v.id)}
                      className="text-xs bg-red-500/10 hover:bg-red-500/20 text-red-200 rounded-xl px-2 py-1 ring-1 ring-red-500/30"
                    >
                      <Trash2 className="w-3 h-3" />
                    </button>
                  </div>
                  {v.address && <SecretRow label="Address" value={v.address} />}
                  {v.privateKey && <SecretRow label="Private Key" value={v.privateKey} />}
                  {v.mnemonic && <SecretRow label="Seed Phrase" value={v.mnemonic} multiline />}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

/* ============== MODAL / FORM ============== */
function Modal({
  children,
  onClose,
}: {
  children: React.ReactNode;
  onClose: () => void;
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  return (
    <motion.div
      className="fixed inset-0 z-50"
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      exit={{ opacity: 0 }}
    >
      <div className="absolute inset-0 bg-black/50" onClick={onClose} />
      <motion.div
        initial={{ y: 20, opacity: 0 }}
        animate={{ y: 0, opacity: 1 }}
        exit={{ y: 20, opacity: 0 }}
        transition={{ type: "spring", stiffness: 260, damping: 22 }}
        className="relative max-w-4xl w-[min(100vw-1.5rem,960px)] mx-auto mt-8 bg-slate-900 rounded-3xl ring-1 ring-white/10 p-4 md:p-6 max-h-[85vh] overflow-y-auto overflow-x-hidden"
      >
        <button
          onClick={onClose}
          className="absolute right-3 top-3 bg-white/5 hover:bg-white/10 rounded-lg p-1 ring-1 ring-white/10"
        >
          <X className="w-4 h-4" />
        </button>
        {children}
      </motion.div>
    </motion.div>
  );
}

function ProjectForm({
  initial,
  onCancel,
  onSave,
}: {
  initial: Project | null;
  onCancel: () => void;
  onSave: (p: Project) => void;
}) {
  const [name, setName] = useState(initial?.name ?? "");
  const [chain, setChain] = useState<Chain>(initial?.chain ?? "BNB");
  const [url, setUrl] = useState(initial?.url ?? "");
  const [twitter, setTwitter] = useState(initial?.twitter ?? "");
  const [status, setStatus] = useState<Status>(initial?.status ?? "Upcoming");
  const [deadline, setDeadline] = useState(initial?.deadline ?? "");
  const [rewardType, setRewardType] = useState(initial?.rewardType ?? "");
  const [allocation, setAllocation] = useState(initial?.allocation ?? "");
  const [points, setPoints] = useState<number | "">(initial?.points ?? "");
  const [priority, setPriority] = useState<Priority>(initial?.priority ?? "Medium");
  const [tags, setTags] = useState(initial?.tags.join(", ") ?? "");
  const [wallets, setWallets] = useState<string[]>(initial?.wallets ?? []);
  const [tasks, setTasks] = useState<TaskItem[]>(initial?.tasks ?? []);
  const [notes, setNotes] = useState(initial?.notes ?? "");
  const [logoDataUrl, setLogoDataUrl] = useState<string | undefined>(initial?.logoDataUrl);

  const fileRef = useRef<HTMLInputElement>(null);
  const onPickLogo = (file?: File) => {
    if (!file) return;
    const r = new FileReader();
    r.onload = () => setLogoDataUrl(String(r.result));
    r.readAsDataURL(file);
  };

  const addWallet = (a: string) => {
    const addr = a.trim();
    if (!addr) return;
    setWallets((w) => Array.from(new Set([addr, ...w])));
  };
  const removeWallet = (addr: string) =>
    setWallets((w) => w.filter((x) => x !== addr));

  const addTask = (text: string) => {
    const t = text.trim();
    if (!t) return;
    setTasks((ts) => [{ id: uid(), text: t, done: false }, ...ts]);
  };
  const toggleTask = (id: string) =>
    setTasks((ts) => ts.map((t) => (t.id === id ? { ...t, done: !t.done } : t)));
  const removeTask = (id: string) =>
    setTasks((ts) => ts.filter((t) => t.id !== id));

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return alert("Nama project wajib diisi");
    const now = new Date().toISOString();
    const p: Project = {
      id: initial?.id ?? uid(),
      name: name.trim(),
      chain,
      url: url.trim() || undefined,
      twitter: twitter.trim() || undefined,
      status,
      deadline: deadline || undefined,
      rewardType: rewardType.trim() || undefined,
      allocation: allocation.trim() || undefined,
      points: typeof points === "number" ? points : undefined,
      priority,
      tags: tags
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean),
      wallets,
      tasks,
      notes: notes.trim() || undefined,
      logoDataUrl,
      createdAt: initial?.createdAt ?? now,
      updatedAt: now,
    };
    onSave(p);
  };

  return (
    <form onSubmit={submit} className="grid gap-4">
      <h3 className="text-lg font-semibold">{initial ? "Edit Project" : "Tambah Project"}</h3>

      <div className="grid md:grid-cols-3 gap-4">
        <div className="md:col-span-2 grid gap-4">
          <div className="grid md:grid-cols-2 gap-3">
            <Field label="Nama Project">
              <input
                value={name}
                onChange={(e) => setName(e.target.value)}
                className={THEME.input}
                placeholder="Contoh: Pharos / ZanozSwap"
              />
            </Field>
            <Field label="Chain">
              <select
                value={chain}
                onChange={(e) => setChain(e.target.value as Chain)}
                className={THEME.input}
              >
                {CHAINS.map((c) => (
                  <option key={c}>{c}</option>
                ))}
              </select>
            </Field>
          </div>

          <div className="grid md:grid-cols-2 gap-3">
            <Field label="Website URL (opsional)">
              <input
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                className={THEME.input}
                placeholder="https://…"
              />
            </Field>
            <Field label="Twitter (opsional)">
              <input
                value={twitter}
                onChange={(e) => setTwitter(e.target.value)}
                className={THEME.input}
                placeholder="https://twitter.com/…"
              />
            </Field>
          </div>

          <div className="grid md:grid-cols-2 gap-3">
            <Field label="Status">
              <select
                value={status}
                onChange={(e) => setStatus(e.target.value as Status)}
                className={THEME.input}
              >
                {STATUS.map((s) => (
                  <option key={s}>{s}</option>
                ))}
              </select>
            </Field>
            <Field label="Deadline (opsional)">
              <input
                type="date"
                value={deadline}
                onChange={(e) => setDeadline(e.target.value)}
                className={THEME.input}
              />
            </Field>
          </div>

          <div className="grid md:grid-cols-3 gap-3">
            <Field label="Reward Type">
              <input
                value={rewardType}
                onChange={(e) => setRewardType(e.target.value)}
                className={THEME.input}
                placeholder="Token / NFT / Points / WL"
              />
            </Field>
            <Field label="Allocation">
              <input
                value={allocation}
                onChange={(e) => setAllocation(e.target.value)}
                className={THEME.input}
                placeholder="Contoh: $100 / TBD"
              />
            </Field>
            <Field label="Points">
              <input
                value={points}
                onChange={(e) => setPoints(e.target.value === "" ? "" : Number(e.target.value))}
                type="number"
                min={0}
                className={THEME.input}
                placeholder="0"
              />
            </Field>
          </div>

          <Field label="Tags (pisahkan dengan koma)">
            <input
              value={tags}
              onChange={(e) => setTags(e.target.value)}
              className={THEME.input}
              placeholder="dex, points, testnet, quest"
            />
          </Field>

          <Field label="Catatan (opsional)">
            <textarea
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              rows={3}
              className={THEME.input}
              placeholder="Tips/strategi untuk project ini"
            />
          </Field>
        </div>

        <div className="grid gap-4">
          <Field label="Logo / Gambar (lokal)">
            <div className="flex items-center gap-3">
              <div className="w-16 h-16 rounded-2xl overflow-hidden bg-white/5 ring-1 ring-white/10 grid place-items-center">
                {logoDataUrl ? (
                  <img src={logoDataUrl} alt="logo" className="w-full h-full object-cover" />
                ) : (
                  <span className="text-xs text-indigo-200/70">No Logo</span>
                )}
              </div>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => fileRef.current?.click()}
                  className="text-xs bg-white/5 hover:bg-white/10 transition rounded-xl px-3 py-2 ring-1 ring-white/10"
                >
                  <UploadIcon className="w-3 h-3" /> Upload
                </button>
                {logoDataUrl && (
                  <button
                    type="button"
                    onClick={() => setLogoDataUrl(undefined)}
                    className="text-xs bg-red-500/10 hover:bg-red-500/20 text-red-200 transition rounded-xl px-3 py-2 ring-1 ring-red-500/30"
                  >
                    Hapus
                  </button>
                )}
              </div>
              <input
                ref={fileRef}
                type="file"
                accept="image/*"
                onChange={(e) => e.target.files && onPickLogo(e.target.files[0])}
                className="hidden"
              />
            </div>
          </Field>

          <Field label="Wallets (alamat terkait project ini)">
            <WalletEditor wallets={wallets} addWallet={addWallet} removeWallet={removeWallet} />
          </Field>

          <Field label="Checklist Tugas">
            <TaskEditor
              tasks={tasks}
              addTask={addTask}
              toggleTask={toggleTask}
              removeTask={removeTask}
            />
          </Field>
        </div>
      </div>

      <div className="flex items-center justify-end gap-2 pt-2">
        <button
          type="button"
          onClick={onCancel}
          className="bg-white/5 hover:bg-white/10 rounded-xl px-4 py-2 ring-1 ring-white/10"
        >
          Batal
        </button>
        <button
          type="submit"
          className="bg-gradient-to-r from-violet-600 to-blue-600 hover:opacity-95 rounded-xl px-4 py-2"
        >
          Simpan
        </button>
      </div>
    </form>
  );
}
const Field = ({ label, children }: { label: string; children: React.ReactNode }) => (
  <label className="grid gap-1 text-sm">
    <span className="text-indigo-200/80 text-xs">{label}</span>
    {children}
  </label>
);

function WalletEditor({
  wallets,
  addWallet,
  removeWallet,
}: {
  wallets: string[];
  addWallet: (a: string) => void;
  removeWallet: (a: string) => void;
}) {
  const [addr, setAddr] = useState("");
  return (
    <div>
      <div className="flex gap-2">
        <input
          value={addr}
          onChange={(e) => setAddr(e.target.value)}
          placeholder="0x… atau address lain"
          className={`${THEME.input} flex-1`}
        />
        <button
          type="button"
          onClick={() => {
            addWallet(addr);
            setAddr("");
          }}
          className="text-xs bg-white/5 hover:bg-white/10 transition rounded-xl px-3 py-2 ring-1 ring-white/10 shrink-0"
        >
          Tambah
        </button>
      </div>
      <div className="mt-2 flex flex-wrap gap-2">
        {wallets.map((w) => (
          <span
            key={w}
            className="inline-flex items-center gap-2 text-xs bg-white/5 ring-1 ring-white/10 rounded-xl px-3 py-1.5"
          >
            <Wallet className="w-3 h-3" /> {w}
            <button
              type="button"
              onClick={() => removeWallet(w)}
              className="opacity-70 hover:opacity-100"
            >
              <X className="w-3 h-3" />
            </button>
          </span>
        ))}
      </div>
    </div>
  );
}
function TaskEditor({
  tasks,
  addTask,
  toggleTask,
  removeTask,
}: {
  tasks: TaskItem[];
  addTask: (t: string) => void;
  toggleTask: (id: string) => void;
  removeTask: (id: string) => void;
}) {
  const [text, setText] = useState("");
  return (
    <div className="grid gap-2">
      <div className="flex gap-2">
        <input
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="Tambah tugas: contoh '10 swaps'"
          className={`${THEME.input} flex-1`}
        />
        <button
          type="button"
          onClick={() => {
            addTask(text);
            setText("");
          }}
          className="text-xs bg-white/5 hover:bg-white/10 transition rounded-xl px-3 py-2 ring-1 ring-white/10 shrink-0"
        >
          Tambah
        </button>
      </div>
      <div className="grid gap-2 max-h-40 overflow-auto pr-1">
        {tasks.map((t) => (
          <label key={t.id} className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={t.done}
              onChange={() => toggleTask(t.id)}
              className="accent-violet-600 w-4 h-4 rounded"
            />
            <span className={t.done ? "line-through opacity-70" : ""}>{t.text}</span>
            <button
              type="button"
              onClick={() => removeTask(t.id)}
              className="ml-auto text-red-200/80 hover:text-red-200"
            >
              <Trash2 className="w-3.5 h-3.5" />
            </button>
          </label>
        ))}
        {tasks.length === 0 && (
          <div className="text-xs text-indigo-200/70">Belum ada tugas.</div>
        )}
      </div>
    </div>
  );
}

/* ============== SECRET INPUT/ROW ============== */
function SecretInput({ name, placeholder }: { name: string; placeholder: string }) {
  const [show, setShow] = useState(false);
  return (
    <div className="relative">
      <input name={name} type={show ? "text" : "password"} placeholder={placeholder} className={`${THEME.input} pr-9`} />
      <button type="button" onClick={() => setShow((s) => !s)} className="absolute right-2 top-1/2 -translate-y-1/2 opacity-80 hover:opacity-100">
        {show ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
      </button>
    </div>
  );
}
function SecretRow({
  label,
  value,
  multiline = false,
}: {
  label: string;
  value: string;
  multiline?: boolean;
}) {
  const [show, setShow] = useState(false);
  const copy = (txt: string) => navigator.clipboard.writeText(txt);
  return (
    <div className="grid gap-1">
      <div className="text-xs text-indigo-200/80">{label}</div>
      <div className="relative">
        {multiline ? (
          <textarea
            readOnly
            value={show ? value : "•".repeat(Math.min(40, value.length))}
            className={`${THEME.input} text-xs min-h-[60px]`}
          />
        ) : (
          <input
            readOnly
            value={show ? value : "•".repeat(Math.min(40, value.length))}
            className={`${THEME.input} text-xs`}
          />
        )}
        <div className="absolute right-2 top-1/2 -translate-y-1/2 flex items-center gap-1">
          <button
            onClick={() => setShow((s) => !s)}
            className="text-xs bg-white/5 hover:bg-white/10 rounded-lg px-2 py-1 ring-1 ring-white/10"
          >
            {show ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
          </button>
          <button
            onClick={() => copy(value)}
            className="text-xs bg-white/5 hover:bg-white/10 rounded-lg px-2 py-1 ring-1 ring-white/10"
          >
            <Copy className="w-3 h-3" />
          </button>
        </div>
      </div>
    </div>
  );
}

/* ============== Small comps ============== */
function ProjectAvatar({ project, size = 44 }: { project: Project; size?: number }) {
  return (
    <div
      className="shrink-0 rounded-2xl p-[2px]"
      style={{ width: size, height: size, ...gradientBorder() }}
    >
      <div className="w-full h-full rounded-[14px] bg-slate-900 grid place-items-center overflow-hidden">
        {project.logoDataUrl ? (
          <img src={project.logoDataUrl} alt={project.name} className="w-full h-full object-cover" />
        ) : (
          <span className="text-sm text-indigo-200/80 font-semibold">
            {project.name.slice(0, 2).toUpperCase()}
          </span>
        )}
      </div>
    </div>
  );
}
