import { Archive, History } from "lucide-react";
import type { ActividadTab, HistoryEntry, QuarantineItem } from "../types";
import { CuarentenaView } from "./CuarentenaView";
import { HistorialView } from "./HistorialView";

interface ActividadViewProps {
  activeSubTab: ActividadTab;
  onChangeSubTab: (tab: ActividadTab) => void;
  entries: HistoryEntry[];
  quarantineItems: QuarantineItem[];
  onRestoreQuarantine: (id: string) => Promise<void> | void;
  onDeleteQuarantine: (id: string) => Promise<void> | void;
}

/** Pilar unificado de Actividad reciente y Cuarentena (.dtvq) con píldoras modernas. */
export function ActividadView({
  activeSubTab,
  onChangeSubTab,
  entries,
  quarantineItems,
  onRestoreQuarantine,
  onDeleteQuarantine,
}: ActividadViewProps) {
  return (
    <div className="space-y-5">
      <div className="inline-flex rounded-2xl border border-slate-200 bg-white p-1 shadow-xs dark:border-slate-800 dark:bg-slate-900">
        <button
          type="button"
          onClick={() => onChangeSubTab("historial")}
          className={`inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-bold transition ${
            activeSubTab === "historial"
              ? "bg-blue-600 text-white shadow-xs"
              : "text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
          }`}
        >
          <History className="h-3.5 w-3.5" />
          Actividad reciente
        </button>

        <button
          type="button"
          onClick={() => onChangeSubTab("cuarentena")}
          className={`inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-bold transition ${
            activeSubTab === "cuarentena"
              ? "bg-blue-600 text-white shadow-xs"
              : "text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"
          }`}
        >
          <Archive className="h-3.5 w-3.5" />
          Cuarentena (.dtvq)
          {quarantineItems.length > 0 && (
            <span
              className={`rounded-full px-1.5 py-0.5 text-[10px] font-bold ${
                activeSubTab === "cuarentena"
                  ? "bg-white/20 text-white"
                  : "bg-amber-500/15 text-amber-700 dark:bg-amber-500/25 dark:text-amber-300"
              }`}
            >
              {quarantineItems.length}
            </span>
          )}
        </button>
      </div>

      {activeSubTab === "historial" ? (
        <HistorialView entries={entries} />
      ) : (
        <CuarentenaView
          items={quarantineItems}
          onRestore={onRestoreQuarantine}
          onDelete={onDeleteQuarantine}
        />
      )}
    </div>
  );
}
