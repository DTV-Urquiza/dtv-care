import { useState } from "react";
import {
  Archive,
  Check,
  Copy,
  Info,
  RotateCcw,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import type { QuarantineItem } from "../types";

interface CuarentenaViewProps {
  items: QuarantineItem[];
  onRestore: (id: string) => Promise<void> | void;
  onDelete: (id: string) => Promise<void> | void;
}

/** Vista de Cuarentena con tabla de archivos .dtvq aislados y acciones seguras. */
export function CuarentenaView({
  items,
  onRestore,
  onDelete,
}: CuarentenaViewProps) {
  const [confirmRestoreId, setConfirmRestoreId] = useState<string | null>(null);
  const [copiedHashId, setCopiedHashId] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const handleRestoreAction = async (id: string) => {
    setBusyId(id);
    try {
      await onRestore(id);
    } finally {
      setBusyId(null);
      setConfirmRestoreId(null);
    }
  };

  const handleDeleteAction = async (id: string) => {
    setBusyId(id);
    try {
      await onDelete(id);
    } finally {
      setBusyId(null);
      setConfirmRestoreId(null);
    }
  };

  const handleCopyHash = async (id: string, sha256: string) => {
    try {
      await navigator.clipboard.writeText(sha256);
      setCopiedHashId(id);
      window.setTimeout(() => setCopiedHashId(null), 1600);
    } catch {
      // Sin acceso al portapapeles
    }
  };

  return (
    <div className="space-y-5">
      {/* Aviso explicativo cercano */}
      <section className="flex items-start gap-3 rounded-2xl border border-slate-200 bg-white p-4 shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
        <Info className="mt-0.5 h-5 w-5 shrink-0 text-emerald-500" />
        <div>
          <h2 className="text-sm font-bold text-slate-900 dark:text-white">
            Almacén seguro de archivos aislados (.dtvq)
          </h2>
          <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
            Los archivos sospechosos se guardan aquí bloqueados y renombrados con extensión{" "}
            <code className="rounded bg-slate-100 px-1 py-0.5 font-mono dark:bg-slate-800">
              .dtvq
            </code>{" "}
            para que no puedan ejecutarse ni hacer daño. Si sabes con seguridad que alguno es
            legítimo, puedes restaurarlo a su carpeta original; si no, elimínalo para siempre.
          </p>
        </div>
      </section>

      {items.length === 0 ? (
        <section className="rounded-2xl border border-slate-200 bg-white px-6 py-12 text-center shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
          <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <h3 className="mt-3 text-base font-bold text-slate-900 dark:text-white">
            La cuarentena está vacía
          </h3>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            No hay ningún archivo sospechoso retenido en este momento.
          </p>
        </section>
      ) : (
        <section className="overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
          <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5 dark:border-slate-800">
            <span className="inline-flex items-center gap-2 text-sm font-bold text-slate-900 dark:text-white">
              <Archive className="h-4 w-4 text-amber-500" />
              Elementos en cuarentena ({items.length})
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full min-w-[780px] text-left text-xs">
              <thead className="bg-slate-50 text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:bg-slate-950/60 dark:text-slate-400">
                <tr>
                  <th className="px-4 py-3">Nombre (.dtvq)</th>
                  <th className="px-4 py-3">Fecha</th>
                  <th className="px-4 py-3">Ruta original</th>
                  <th className="px-4 py-3">SHA-256</th>
                  <th className="px-4 py-3 text-right">Acciones</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {items.map((item) => (
                  <tr
                    key={item.id}
                    className="transition hover:bg-slate-50/80 dark:hover:bg-slate-800/40"
                  >
                    <td className="px-4 py-3.5 align-top">
                      <p className="font-semibold text-slate-900 dark:text-white">
                        {item.fileName}
                      </p>
                      <p className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                        {item.quarantineFile}
                      </p>
                      <span className="mt-1 inline-block rounded bg-amber-500/15 px-1.5 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-300">
                        {item.threatName} · {item.sizeKb} KB
                      </span>
                    </td>

                    <td className="whitespace-nowrap px-4 py-3.5 align-top text-slate-600 dark:text-slate-300">
                      {item.quarantinedAt}
                    </td>

                    <td className="max-w-xs px-4 py-3.5 align-top">
                      <p
                        title={item.originalPath}
                        className="break-all font-mono text-[11px] text-slate-600 dark:text-slate-300"
                      >
                        {item.originalPath}
                      </p>
                    </td>

                    <td className="px-4 py-3.5 align-top">
                      <button
                        type="button"
                        title={item.sha256}
                        onClick={() => handleCopyHash(item.id, item.sha256)}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2 py-1 font-mono text-[11px] text-slate-700 transition hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-300 dark:hover:bg-slate-800"
                      >
                        <span>
                          {item.sha256.slice(0, 10)}…{item.sha256.slice(-6)}
                        </span>
                        {copiedHashId === item.id ? (
                          <Check className="h-3 w-3 text-emerald-500" />
                        ) : (
                          <Copy className="h-3 w-3 text-slate-400" />
                        )}
                      </button>
                    </td>

                    <td className="whitespace-nowrap px-4 py-3.5 text-right align-top">
                      <div className="inline-flex items-center gap-2">
                        {confirmRestoreId === item.id ? (
                          <button
                            type="button"
                            disabled={busyId === item.id}
                            onClick={() => handleRestoreAction(item.id)}
                            className="inline-flex items-center gap-1 rounded-lg bg-amber-600 px-2.5 py-1.5 text-xs font-semibold text-white transition hover:bg-amber-500 disabled:opacity-50"
                          >
                            <RotateCcw className="h-3.5 w-3.5" />
                            {busyId === item.id ? "Restaurando..." : "¿Confirmar?"}
                          </button>
                        ) : (
                          <button
                            type="button"
                            disabled={busyId === item.id}
                            onClick={() => setConfirmRestoreId(item.id)}
                            className="inline-flex items-center gap-1 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                          >
                            <RotateCcw className="h-3.5 w-3.5" />
                            Restaurar
                          </button>
                        )}

                        <button
                          type="button"
                          disabled={busyId === item.id}
                          onClick={() => handleDeleteAction(item.id)}
                          className="inline-flex items-center gap-1 rounded-lg border border-rose-500/35 bg-rose-500/10 px-2.5 py-1.5 text-xs font-semibold text-rose-700 transition hover:bg-rose-500/20 disabled:opacity-50 dark:text-rose-300"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          {busyId === item.id ? "Eliminando..." : "Eliminar"}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
