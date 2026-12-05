import { useEffect, useRef, useState, type DragEvent } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  FolderOpen,
  FolderPlus,
  Play,
  RefreshCw,
  ScanSearch,
  ShieldCheck,
  Square,
  Upload,
  X,
} from "lucide-react";
import { TechLogAccordion } from "../components/TechLogAccordion";
import { TrafficBadge } from "../components/TrafficBadge";
import {
  isTauriRuntime,
  onNativeDragDrop,
  pickNativePaths,
} from "../services/dtvApi";
import type {
  FreshclamUiState,
  ScanMode,
  ScanState,
  SecurityOverview,
} from "../types";

interface AntivirusViewProps {
  security: SecurityOverview;
  scanState: ScanState;
  freshclamState: FreshclamUiState;
  onStartScan: (mode: ScanMode, customPaths?: string[]) => Promise<void> | void;
  onCancelScan: () => Promise<void> | void;
  onUpdateSignatures: () => Promise<void> | void;
  onAddCustomPaths: (paths: string[]) => void;
  onRemoveCustomPath: (path: string) => void;
}

const MODE_LABELS: Record<ScanMode, string> = {
  quick: "Análisis Rápido",
  full: "Análisis Completo",
  custom: "Análisis Personalizado",
};

/** Vista Antivirus con análisis rápido/completo/personalizado, drag & drop nativo y logs técnicos. */
export function AntivirusView({
  security,
  scanState,
  freshclamState,
  onStartScan,
  onCancelScan,
  onUpdateSignatures,
  onAddCustomPaths,
  onRemoveCustomPath,
}: AntivirusViewProps) {
  const [isDragging, setIsDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const addPathsRef = useRef(onAddCustomPaths);
  addPathsRef.current = onAddCustomPaths;

  const isRunning = scanState.status === "running";
  const updatingSigs = freshclamState.running;

  useEffect(() => {
    if (!isTauriRuntime()) return;
    let active = true;
    let unlisten: (() => void) | undefined;

    onNativeDragDrop((payload) => {
      if (!active) return;
      if (payload.type === "enter") {
        setIsDragging(true);
      } else if (payload.type === "leave") {
        setIsDragging(false);
      } else if (payload.type === "drop") {
        setIsDragging(false);
        if (payload.paths.length > 0) {
          addPathsRef.current(payload.paths);
        }
      }
    })
      .then((fn) => {
        if (active) {
          unlisten = fn;
        } else {
          fn();
        }
      })
      .catch(() => {
        // Sin soporte drag & drop nativo en entorno actual
      });

    return () => {
      active = false;
      unlisten?.();
    };
  }, []);

  const handleUpdateSignatures = async () => {
    await onUpdateSignatures();
  };

  const handlePickFiles = async () => {
    if (isTauriRuntime()) {
      const selected = await pickNativePaths(false);
      if (selected.length > 0) {
        onAddCustomPaths(selected);
      }
      return;
    }
    fileInputRef.current?.click();
  };

  const handlePickFolders = async () => {
    if (isTauriRuntime()) {
      const selected = await pickNativePaths(true);
      if (selected.length > 0) {
        onAddCustomPaths(selected);
      }
      return;
    }
    onAddCustomPaths(["/home/usuario/Descargas"]);
  };

  const handleFilesSelected = (files: FileList | null) => {
    if (!files || files.length === 0) return;
    const names = Array.from(files).map((f) => f.name);
    onAddCustomPaths(names);
  };

  const handleDragOver = (e: DragEvent<HTMLDivElement>) => {
    if (isTauriRuntime()) return;
    e.preventDefault();
    setIsDragging(true);
  };

  const handleDragLeave = () => {
    if (isTauriRuntime()) return;
    setIsDragging(false);
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    if (isTauriRuntime()) return;
    e.preventDefault();
    setIsDragging(false);
    handleFilesSelected(e.dataTransfer.files);
  };

  const signaturesBadge = /^\d/.test(security.signaturesVersion)
    ? `Firmas v${security.signaturesVersion}`
    : `Firmas: ${security.signaturesVersion}`;

  return (
    <div className="space-y-6">
      {/* Cabecera de estado de firmas y botón freshclam */}
      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-3">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
              <ShieldCheck className="h-6 w-6" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-base font-bold text-slate-900 dark:text-white">
                  Protección Antivirus (ClamAV)
                </h2>
                <TrafficBadge level={security.level} label={signaturesBadge} />
              </div>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                Última actualización de firmas: <strong>{security.signaturesUpdatedAt}</strong> ·
                Último análisis: <strong>{security.lastScanAt}</strong>
              </p>
            </div>
          </div>

          <button
            type="button"
            disabled={isRunning || updatingSigs}
            onClick={handleUpdateSignatures}
            className="inline-flex items-center justify-center gap-2 rounded-xl border border-slate-300 bg-slate-50 px-4 py-2.5 text-xs font-semibold text-slate-800 transition hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
          >
            <RefreshCw className={`h-4 w-4 ${updatingSigs ? "animate-spin" : ""}`} />
            {updatingSigs ? `Actualizando (${freshclamState.progress} %)...` : "Actualizar firmas"}
          </button>
        </div>

        {(freshclamState.running || freshclamState.error) && (
          <div
            className={`mt-4 rounded-xl border p-3.5 text-xs ${
              freshclamState.error
                ? "border-rose-500/35 bg-rose-500/10 text-rose-700 dark:text-rose-300"
                : "border-emerald-500/30 bg-slate-50 dark:bg-slate-950/70"
            }`}
          >
            {freshclamState.error ? (
              <p className="flex items-center gap-2 font-medium">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                <span>{freshclamState.error}</span>
              </p>
            ) : (
              <>
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="font-medium text-slate-700 dark:text-slate-200">
                    {freshclamState.message}
                  </span>
                  <span className="font-mono font-bold text-emerald-600 dark:text-emerald-400">
                    {freshclamState.progress} %
                  </span>
                </div>
                <div className="h-2 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                  <div
                    className="h-full rounded-full bg-emerald-500 transition-all duration-200"
                    style={{ width: `${freshclamState.progress}%` }}
                  />
                </div>
              </>
            )}
          </div>
        )}
      </section>

      {/* Modos de análisis */}
      <section className="grid gap-4 md:grid-cols-3">
        <div className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
          <div>
            <h3 className="text-base font-bold text-slate-900 dark:text-white">
              Análisis Rápido
            </h3>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              Revisa las carpetas donde suelen entrar amenazas (Descargas, Escritorio, Documentos y
              temporales).
            </p>
          </div>
          <button
            type="button"
            disabled={isRunning || updatingSigs}
            onClick={() => onStartScan("quick")}
            className="mt-4 inline-flex items-center justify-center gap-2 rounded-xl bg-emerald-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Play className="h-4 w-4" />
            Iniciar Rápido
          </button>
        </div>

        <div className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
          <div>
            <h3 className="text-base font-bold text-slate-900 dark:text-white">
              Análisis Completo
            </h3>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              Inspecciona la unidad principal del sistema a fondo, omitiendo rutas virtuales del
              núcleo.
            </p>
          </div>
          <button
            type="button"
            disabled={isRunning || updatingSigs}
            onClick={() => onStartScan("full")}
            className="mt-4 inline-flex items-center justify-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-sm font-semibold text-emerald-700 transition hover:bg-emerald-500/20 disabled:cursor-not-allowed disabled:opacity-50 dark:text-emerald-300"
          >
            <ScanSearch className="h-4 w-4" />
            Iniciar Completo
          </button>
        </div>

        <div className="flex flex-col justify-between rounded-2xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
          <div>
            <h3 className="text-base font-bold text-slate-900 dark:text-white">
              Análisis Personalizado
            </h3>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              Comprueba un pendrive USB, un archivo descargado o una carpeta concreta arrastrándola
              justo debajo.
            </p>
          </div>
          <button
            type="button"
            disabled={isRunning || updatingSigs || scanState.customPaths.length === 0}
            onClick={() => onStartScan("custom", scanState.customPaths)}
            className="mt-4 inline-flex items-center justify-center gap-2 rounded-xl border border-slate-300 bg-slate-100 px-4 py-2.5 text-sm font-semibold text-slate-800 transition hover:bg-slate-200 disabled:cursor-not-allowed disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
          >
            <FolderOpen className="h-4 w-4" />
            {scanState.customPaths.length > 0
              ? `Analizar selección (${scanState.customPaths.length})`
              : "Selecciona rutas abajo"}
          </button>
        </div>
      </section>

      {/* Selector + zona drag & drop para Análisis Personalizado */}
      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-bold text-slate-900 dark:text-white">
              Selector y zona de arrastre (Análisis Personalizado)
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Suelta aquí archivos o carpetas, o selecciónalos para revisarlos con ClamAV.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <input
              ref={fileInputRef}
              type="file"
              multiple
              className="hidden"
              onChange={(e) => {
                handleFilesSelected(e.target.files);
                e.target.value = "";
              }}
            />
            <button
              type="button"
              onClick={handlePickFiles}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 transition hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
            >
              <FolderOpen className="h-3.5 w-3.5" />
              Elegir archivos...
            </button>
            <button
              type="button"
              onClick={handlePickFolders}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-600 transition hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"
            >
              <FolderPlus className="h-3.5 w-3.5" />
              Elegir carpeta...
            </button>
          </div>
        </div>

        <div
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
          onDrop={handleDrop}
          className={`mt-4 flex flex-col items-center justify-center rounded-xl border-2 border-dashed px-4 py-7 text-center transition ${
            isDragging
              ? "border-emerald-500 bg-emerald-500/10"
              : "border-slate-300 bg-slate-50/70 dark:border-slate-700 dark:bg-slate-950/50"
          }`}
        >
          <Upload className="h-7 w-7 text-emerald-500" />
          <p className="mt-2 text-sm font-medium text-slate-700 dark:text-slate-200">
            Arrastra y suelta archivos o carpetas aquí
          </p>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Solo se analizarán los elementos que selecciones; las amenazas se aíslan en Cuarentena.
          </p>
        </div>

        {scanState.customPaths.length > 0 && (
          <div className="mt-3 flex flex-wrap gap-2">
            {scanState.customPaths.map((itemPath) => (
              <span
                key={itemPath}
                className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-medium text-emerald-700 dark:text-emerald-300"
              >
                <span className="max-w-xs truncate font-mono" title={itemPath}>
                  {itemPath}
                </span>
                <button
                  type="button"
                  onClick={() => onRemoveCustomPath(itemPath)}
                  aria-label={`Quitar ${itemPath}`}
                  className="rounded-full p-0.5 hover:bg-emerald-500/20"
                >
                  <X className="h-3 w-3" />
                </button>
              </span>
            ))}
          </div>
        )}
      </section>

      {/* Progreso en vivo con botón Cancelar */}
      {scanState.status !== "idle" && (
        <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-sm font-bold text-slate-900 dark:text-white">
                  {scanState.mode ? MODE_LABELS[scanState.mode] : "Análisis antivirus"}
                </h3>
                {scanState.status === "running" && (
                  <TrafficBadge level="amber" label="Analizando en vivo" />
                )}
                {scanState.status === "completed" && (
                  <TrafficBadge
                    level={scanState.threatsFound > 0 ? "amber" : "emerald"}
                    label={
                      scanState.threatsFound > 0
                        ? `${scanState.threatsFound} amenaza(s) aislada(s)`
                        : "Sin amenazas"
                    }
                  />
                )}
                {scanState.status === "cancelled" && (
                  <TrafficBadge level="rose" label="Cancelado por el usuario" />
                )}
                {scanState.status === "error" && (
                  <TrafficBadge level="rose" label="Error de análisis" />
                )}
              </div>
              <p className="mt-1 truncate font-mono text-xs text-slate-500 dark:text-slate-400">
                {scanState.status === "running"
                  ? `Revisando: ${scanState.currentFile}`
                  : scanState.status === "completed"
                    ? "Análisis finalizado correctamente."
                    : scanState.status === "error"
                      ? scanState.errorMessage || "No se pudo completar el análisis antivirus."
                      : "El análisis se detuvo manualmente antes de terminar."}
              </p>
            </div>

            {isRunning && (
              <button
                type="button"
                onClick={() => onCancelScan()}
                className="inline-flex shrink-0 items-center gap-1.5 rounded-xl bg-rose-600 px-4 py-2 text-xs font-bold text-white transition hover:bg-rose-500"
              >
                <Square className="h-3.5 w-3.5 fill-current" />
                Cancelar
              </button>
            )}
          </div>

          <div className="mt-4">
            <div className="mb-1.5 flex items-center justify-between text-xs">
              <span className="text-slate-600 dark:text-slate-300">
                {scanState.totalEstimatedFiles > 0
                  ? `${scanState.scannedFiles.toLocaleString("es-ES")} / ${scanState.totalEstimatedFiles.toLocaleString("es-ES")} archivos revisados`
                  : `${scanState.scannedFiles.toLocaleString("es-ES")} archivos revisados`}
              </span>
              <span className="font-mono font-bold text-emerald-600 dark:text-emerald-400">
                {scanState.progress} %
              </span>
            </div>
            <div className="h-2.5 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
              <div
                className={`h-full rounded-full transition-all duration-200 ${
                  scanState.status === "cancelled" || scanState.status === "error"
                    ? "bg-rose-500"
                    : "bg-emerald-500"
                }`}
                style={{ width: `${scanState.progress}%` }}
              />
            </div>
          </div>

          {scanState.status === "completed" && (
            <p className="mt-3 flex items-center gap-2 text-xs text-emerald-700 dark:text-emerald-300">
              <CheckCircle2 className="h-4 w-4 shrink-0" />
              El resultado se ha guardado automáticamente en la pestaña Historial.
            </p>
          )}
        </section>
      )}

      {/* Acordeón oculto de logs técnicos crudos */}
      <TechLogAccordion logs={scanState.rawLogs} title="Ver detalles técnicos" />
    </div>
  );
}
