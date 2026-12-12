import { useState } from "react";
import {
  Clock,
  Download,
  FlaskConical,
  History,
  ScanSearch,
  Search,
  ShieldAlert,
  Sparkles,
  Trash2,
  UserCheck,
} from "lucide-react";
import { TrafficBadge } from "../components/TrafficBadge";
import type { HistoryEntry, HistoryEntryType } from "../types";

interface HistorialViewProps {
  entries: HistoryEntry[];
}

type FilterOption = "all" | "scan" | "realtime" | "cleanup" | "update";

const FILTER_LABELS: { id: FilterOption; label: string }[] = [
  { id: "all", label: "Todos" },
  { id: "scan", label: "Escaneos" },
  { id: "realtime", label: "Escudo Real" },
  { id: "cleanup", label: "Limpiezas" },
  { id: "update", label: "Actualizaciones" },
];

function EntryIcon({ type }: { type: HistoryEntryType }) {
  switch (type) {
    case "scan":
      return <ScanSearch className="h-4 w-4 text-emerald-500" />;
    case "realtime":
      return <ShieldAlert className="h-4 w-4 text-amber-500" />;
    case "cleanup":
      return <Trash2 className="h-4 w-4 text-amber-500" />;
    case "update":
      return <Download className="h-4 w-4 text-emerald-500" />;
    case "eicar":
      return <FlaskConical className="h-4 w-4 text-emerald-500" />;
    case "one-click":
      return <Sparkles className="h-4 w-4 text-emerald-500" />;
    case "account":
      return <UserCheck className="h-4 w-4 text-emerald-500" />;
  }
}

/** Vista de Historial con registro cronológico y filtros de escaneos, escudo y limpiezas. */
export function HistorialView({ entries }: HistorialViewProps) {
  const [filter, setFilter] = useState<FilterOption>("all");
  const [searchTerm, setSearchTerm] = useState("");

  const normalizedSearch = searchTerm.trim().toLowerCase();
  const filteredEntries = entries.filter((entry) => {
    const matchesCategory =
      filter === "all"
        ? true
        : filter === "scan"
          ? entry.type === "scan" || entry.type === "one-click" || entry.type === "eicar"
          : entry.type === filter;

    const matchesText =
      normalizedSearch.length === 0 ||
      entry.title.toLowerCase().includes(normalizedSearch) ||
      entry.summary.toLowerCase().includes(normalizedSearch) ||
      entry.date.toLowerCase().includes(normalizedSearch);

    return matchesCategory && matchesText;
  });

  return (
    <div className="space-y-5">
      {/* Barra de filtros y buscador */}
      <section className="flex flex-col gap-3 rounded-2xl border border-slate-200 bg-white p-4 shadow-xs sm:flex-row sm:items-center sm:justify-between dark:border-slate-800 dark:bg-slate-900/80">
        <div className="flex flex-wrap gap-1.5">
          {FILTER_LABELS.map((opt) => (
            <button
              key={opt.id}
              type="button"
              onClick={() => setFilter(opt.id)}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                filter === opt.id
                  ? "bg-emerald-600 text-white shadow-xs"
                  : "bg-slate-100 text-slate-600 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>

        <div className="relative w-full sm:w-64">
          <Search className="pointer-events-none absolute top-1/2 left-3 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Buscar en el historial..."
            className="w-full rounded-xl border border-slate-300 bg-slate-50 py-1.5 pr-3 pl-8 text-xs text-slate-800 outline-none focus:border-emerald-500 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          />
        </div>
      </section>

      {/* Lista de registros */}
      {entries.length === 0 ? (
        <section className="rounded-2xl border border-slate-200 bg-white px-6 py-12 text-center shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
          <History className="mx-auto h-7 w-7 text-slate-400" />
          <p className="mt-2 text-sm font-semibold text-slate-800 dark:text-slate-200">
            Todavía no hay registros en el historial
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Los análisis antivirus, detecciones del Escudo en Tiempo Real y limpiezas aparecerán aquí automáticamente.
          </p>
        </section>
      ) : filteredEntries.length === 0 ? (
        <section className="rounded-2xl border border-slate-200 bg-white px-6 py-10 text-center shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
          <History className="mx-auto h-7 w-7 text-slate-400" />
          <p className="mt-2 text-sm font-semibold text-slate-800 dark:text-slate-200">
            No hay registros que coincidan con tu filtro
          </p>
        </section>
      ) : (
        <section className="divide-y divide-slate-200 overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-xs dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-900/80">
          {filteredEntries.map((entry) => (
            <div
              key={entry.id}
              className="flex flex-col gap-3 px-5 py-4 sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="flex items-start gap-3">
                <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-slate-100 dark:bg-slate-800">
                  <EntryIcon type={entry.type} />
                </div>
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                      {entry.title}
                    </h3>
                    <TrafficBadge
                      level={entry.result}
                      label={
                        entry.result === "emerald"
                          ? "Completado"
                          : entry.result === "amber"
                            ? "Con avisos"
                            : "Alerta"
                      }
                    />
                  </div>
                  <p className="mt-1 text-xs text-slate-600 dark:text-slate-300">
                    {entry.summary}
                  </p>
                </div>
              </div>

              <div className="flex shrink-0 items-center gap-3 text-xs text-slate-500 dark:text-slate-400 sm:flex-col sm:items-end sm:gap-1">
                <span>{entry.date}</span>
                <span className="inline-flex items-center gap-1 font-mono text-[11px]">
                  <Clock className="h-3 w-3" />
                  {entry.durationLabel}
                </span>
              </div>
            </div>
          ))}
        </section>
      )}
    </div>
  );
}
