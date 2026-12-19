import { useEffect, useRef, useState, type DragEvent } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  FolderOpen,
  FolderPlus,
  HardDrive,
  Play,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Square,
  Trash2,
  Upload,
  X,
  Zap,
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
  RealtimeShieldStatus,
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
  onClearCustomPaths: () => void;
  realtimeStatus: RealtimeShieldStatus | null;
  onToggleRealtimeShield: () => void;
  onOpenAdvancedSettings: () => void;
}

const MODE_LABELS: Record<ScanMode, string> = {
  quick: "Análisis Rápido",
  full: "Análisis Completo",
  custom: "Análisis Personalizado",
};

/** Pilar de Protección (Antivirus + Escudo Cero Configuración) con estética comercial limpia. */
export function AntivirusView({
  security,
  scanState,
  freshclamState,
  onStartScan,
  onCancelScan,
  onUpdateSignatures,
  onAddCustomPaths,
  onRemoveCustomPath,
  onClearCustomPaths,
  realtimeStatus,
  onToggleRealtimeShield,
  onOpenAdvancedSettings,
}: AntivirusViewProps) {
  const [isDragging, setIsDragging] = useState(false);
  const [selectedMode, setSelectedMode] = useState<ScanMode>("quick");
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const addPathsRef = useRef(onAddCustomPaths);
  addPathsRef.current = onAddCustomPaths;

  const isRunning = scanState.status === "running";
  const updatingSigs = freshclamState.running;
  const shieldOn = Boolean(realtimeStatus?.enabled);
  const protectedUnits = Math.max(
    realtimeStatus?.protectedUnitsCount ?? 0,
    (realtimeStatus?.watchedFolders.length ?? 0) +
      (realtimeStatus?.usbWatchedFolders.length ?? 0)
  );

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
          setSelectedMode("custom");
          addPathsRef.current(payload.paths);
        }
      }
    })
      .then((fn) => {
        if (active) unlisten = fn;
        else fn();
      })
      .catch(() => {});

    return () => {
      active = false;
      unlisten?.();
    };
  }, []);

  const handlePickFiles = async () => {
    setSelectedMode("custom");
    if (isTauriRuntime()) {
      const selected = await pickNativePaths(false);
      if (selected.length > 0) onAddCustomPaths(selected);
      return;
    }
    fileInputRef.current?.click();
  };

  const handlePickFolders = async () => {
    setSelectedMode("custom");
    if (isTauriRuntime()) {
      const selected = await pickNativePaths(true);
      if (selected.length > 0) onAddCustomPaths(selected);
      return;
    }
  };

  const handleFilesSelected = (files: FileList | null) => {
    if (!files || files.length === 0) return;
    setSelectedMode("custom");
    onAddCustomPaths(Array.from(files).map((f) => f.name));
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
    <div className="space-y-5">
      {/* Cabecera de Escudo Activo Cero Configuración */}
      <section className="dtv-card overflow-hidden bg-gradient-to-br from-emerald-50/75 via-white to-white p-6 dark:from-emerald-500/12 dark:via-slate-900 dark:to-slate-900">
        <div className="flex flex-col gap-5 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-4">
            <div
              className={`flex h-14 w-14 shrink-0 items-center justify-center rounded-2xl ${
                shieldOn
                  ? "bg-emerald-600 text-white shadow-md shadow-emerald-600/20"
                  : "bg-slate-200 text-slate-500 dark:bg-slate-800 dark:text-slate-400"
              }`}
            >
              <ShieldCheck className="h-7 w-7" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-lg font-extrabold text-slate-900 dark:text-white">
                  {shieldOn ? "Escudo en Tiempo Real activo" : "Escudo en Tiempo Real en pausa"}
                </h2>
                <TrafficBadge
                  level={shieldOn ? "emerald" : "amber"}
                  label={shieldOn ? "Automático" : "Pausado"}
                />
              </div>
              <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                Protegiendo automáticamente tus carpetas y discos ({protectedUnits} ubicación(es),
                unidades secundarias y memorias USB). Las amenazas se aíslan al instante sin
                molestarte.
              </p>
              <div className="mt-2 flex flex-wrap items-center gap-3 text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                <span>{signaturesBadge}</span>
                <span>·</span>
                <span>Actualizadas: {security.signaturesUpdatedAt}</span>
                <span>·</span>
                <button
                  type="button"
                  onClick={onOpenAdvancedSettings}
                  className="text-blue-600 hover:underline dark:text-blue-400"
                >
                  Opciones técnicas
                </button>
              </div>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-3">
            <button
              type="button"
              disabled={isRunning || updatingSigs}
              onClick={() => void onUpdateSignatures()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-2 text-xs font-semibold text-slate-700 transition hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${updatingSigs ? "animate-spin" : ""}`} />
              {updatingSigs ? `${freshclamState.progress} %` : "Actualizar firmas"}
            </button>

            <button
              type="button"
              role="switch"
              aria-checked={shieldOn}
              aria-label="Activar o pausar el Escudo en Tiempo Real"
              onClick={onToggleRealtimeShield}
              className={`relative h-8 w-14 shrink-0 rounded-full transition ${
                shieldOn ? "bg-emerald-600" : "bg-slate-300 dark:bg-slate-700"
              }`}
            >
              <span
                className={`absolute top-1 h-6 w-6 rounded-full bg-white shadow transition-all ${
                  shieldOn ? "left-7" : "left-1"
                }`}
              />
            </button>
          </div>
        </div>

        {realtimeStatus && (
          <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="rounded-xl border border-slate-200/80 bg-white/90 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
              <p className="text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                Ubicaciones protegidas
              </p>
              <p className="mt-0.5 text-xl font-black text-slate-900 dark:text-white">
                {protectedUnits}
              </p>
            </div>
            <div className="rounded-xl border border-slate-200/80 bg-white/90 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
              <p className="text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                Archivos revisados hoy
              </p>
              <p className="mt-0.5 text-xl font-black text-slate-900 dark:text-white">
                {realtimeStatus.filesProtectedToday.toLocaleString("es-ES")}
              </p>
            </div>
            <div className="rounded-xl border border-slate-200/80 bg-white/90 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
              <p className="text-[11px] font-semibold text-slate-500 dark:text-slate-400">
                Amenazas bloqueadas (hoy / total)
              </p>
              <p className="mt-0.5 text-xl font-black text-slate-900 dark:text-white">
                {realtimeStatus.threatsBlockedToday} / {realtimeStatus.threatsBlockedTotal}
              </p>
            </div>
          </div>
        )}

        {(freshclamState.running || freshclamState.error) && (
          <div
            className={`mt-4 rounded-xl border p-3.5 text-xs ${
              freshclamState.error
                ? "border-rose-300 bg-rose-50 text-rose-700 dark:border-rose-500/35 dark:bg-rose-500/10 dark:text-rose-300"
                : "border-blue-200 bg-blue-50/70 dark:border-blue-500/30 dark:bg-blue-500/10"
            }`}
          >
            {freshclamState.error ? (
              <p className="flex items-start gap-2 font-medium">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{freshclamState.error}</span>
              </p>
            ) : (
              <>
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="font-semibold text-slate-800 dark:text-slate-100">
                    {freshclamState.message}
                  </span>
                  <span className="font-mono font-bold text-blue-600 dark:text-blue-400">
                    {freshclamState.progress} %
                  </span>
                </div>
                <div className="h-2 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                  <div
                    className="h-full rounded-full bg-blue-600 transition-all duration-200"
                    style={{ width: `${freshclamState.progress}%` }}
                  />
                </div>
              </>
            )}
          </div>
        )}
      </section>

      {/* Tarjetas de escaneo */}
      <section className="grid gap-4 md:grid-cols-3">
        <div
          onClick={() => setSelectedMode("quick")}
          className={`dtv-card dtv-card-interactive flex cursor-pointer flex-col justify-between p-5 ${
            selectedMode === "quick" ? "border-blue-500/60 ring-1 ring-blue-500/25" : ""
          }`}
        >
          <div>
            <div className="flex items-center justify-between gap-2">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-blue-500/12 text-blue-600 dark:text-blue-400">
                <Zap className="h-5 w-5" />
              </div>
              <span className="rounded-full bg-emerald-500/12 px-2.5 py-0.5 text-[11px] font-bold text-emerald-700 dark:text-emerald-300">
                Recomendado
              </span>
            </div>
            <h3 className="mt-3 text-base font-extrabold text-slate-900 dark:text-white">
              Análisis Rápido
            </h3>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              Comprueba Descargas, Escritorio, Documentos y carpetas temporales en pocos segundos.
            </p>
          </div>
          <button
            type="button"
            disabled={isRunning}
            onClick={(e) => {
              e.stopPropagation();
              setSelectedMode("quick");
              void onStartScan("quick");
            }}
            className="mt-4 inline-flex items-center justify-center gap-2 rounded-xl bg-blue-600 px-4 py-2.5 text-xs font-bold text-white transition hover:bg-blue-500 disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            Iniciar Rápido
          </button>
        </div>

        <div
          onClick={() => setSelectedMode("full")}
          className={`dtv-card dtv-card-interactive flex cursor-pointer flex-col justify-between p-5 ${
            selectedMode === "full" ? "border-blue-500/60 ring-1 ring-blue-500/25" : ""
          }`}
        >
          <div>
            <div className="flex items-center justify-between gap-2">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-200">
                <HardDrive className="h-5 w-5" />
              </div>
              <span className="rounded-full bg-slate-100 px-2.5 py-0.5 text-[11px] font-semibold text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                Profundo
              </span>
            </div>
            <h3 className="mt-3 text-base font-extrabold text-slate-900 dark:text-white">
              Análisis Completo
            </h3>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              Inspecciona a fondo la unidad principal excluyendo directorios virtuales del sistema.
            </p>
          </div>
          <button
            type="button"
            disabled={isRunning}
            onClick={(e) => {
              e.stopPropagation();
              setSelectedMode("full");
              void onStartScan("full");
            }}
            className="mt-4 inline-flex items-center justify-center gap-2 rounded-xl border border-blue-200 bg-blue-50 px-4 py-2.5 text-xs font-bold text-blue-700 transition hover:bg-blue-100 disabled:opacity-50 dark:border-blue-500/35 dark:bg-blue-500/15 dark:text-blue-300"
          >
            <ScanSearch className="h-3.5 w-3.5" />
            Iniciar Completo
          </button>
        </div>

        <div
          onClick={() => setSelectedMode("custom")}
          className={`dtv-card dtv-card-interactive flex cursor-pointer flex-col justify-between p-5 ${
            selectedMode === "custom" ? "border-blue-500/60 ring-1 ring-blue-500/25" : ""
          }`}
        >
          <div>
            <div className="flex items-center justify-between gap-2">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-200">
                <FolderOpen className="h-5 w-5" />
              </div>
              <span className="rounded-full bg-slate-100 px-2.5 py-0.5 text-[11px] font-semibold text-slate-600 dark:bg-slate-800 dark:text-slate-300">
                A medida
              </span>
            </div>
            <h3 className="mt-3 text-base font-extrabold text-slate-900 dark:text-white">
              Análisis Personalizado
            </h3>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              Revisa un pendrive USB o un archivo sospechoso concreto arrastrándolo abajo.
            </p>
          </div>
          <button
            type="button"
            disabled={isRunning || scanState.customPaths.length === 0}
            onClick={(e) => {
              e.stopPropagation();
              setSelectedMode("custom");
              void onStartScan("custom", scanState.customPaths);
            }}
            className="mt-4 inline-flex items-center justify-center gap-2 rounded-xl border border-slate-300 bg-slate-50 px-4 py-2.5 text-xs font-bold text-slate-800 transition hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100"
          >
            <FolderOpen className="h-3.5 w-3.5" />
            {scanState.customPaths.length > 0
              ? `Analizar (${scanState.customPaths.length})`
              : "Elige archivos abajo"}
          </button>
        </div>
      </section>

      {/* Zona Drag & Drop pulida */}
      <section className="dtv-card p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-extrabold text-slate-900 dark:text-white">
              Analizar archivos o carpetas arrastrando
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Las amenazas encontradas se aíslan en cuarentena segura (.dtvq).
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
              onClick={() => void handlePickFiles()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200"
            >
              <FolderOpen className="h-3.5 w-3.5" />
              Archivos...
            </button>
            <button
              type="button"
              onClick={() => void handlePickFolders()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300"
            >
              <FolderPlus className="h-3.5 w-3.5" />
              Carpeta...
            </button>
            {scanState.customPaths.length > 0 && (
              <button
                type="button"
                onClick={onClearCustomPaths}
                className="inline-flex items-center gap-1 rounded-xl border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-xs font-semibold text-rose-700 hover:bg-rose-100 dark:border-rose-500/35 dark:bg-rose-500/10 dark:text-rose-300"
              >
                <Trash2 className="h-3.5 w-3.5" />
                Vaciar
              </button>
            )}
          </div>
        </div>

        <div
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
          onDrop={handleDrop}
          className={`mt-4 flex flex-col items-center justify-center rounded-2xl border-2 border-dashed px-4 py-9 text-center transition ${
            isDragging
              ? "border-blue-500 bg-blue-50/70 dark:bg-blue-500/10"
              : "border-slate-300 bg-slate-50/70 dark:border-slate-700 dark:bg-slate-950/50"
          }`}
        >
          <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-blue-600/10 text-blue-600 dark:bg-blue-500/20 dark:text-blue-400">
            <Upload className="h-6 w-6" />
          </div>
          <p className="mt-3 text-sm font-bold text-slate-800 dark:text-slate-100">
            Suelta aquí tus archivos, carpetas o memorias USB
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Todo el análisis ocurre localmente dentro de tu ordenador.
          </p>
        </div>

        {scanState.customPaths.length > 0 && (
          <div className="mt-3 flex flex-wrap gap-2">
            {scanState.customPaths.map((itemPath) => (
              <span
                key={itemPath}
                className="inline-flex items-center gap-1.5 rounded-full border border-blue-200 bg-blue-50 px-3 py-1 text-xs font-medium text-blue-800 dark:border-blue-500/35 dark:bg-blue-500/15 dark:text-blue-200"
              >
                <span className="max-w-xs truncate font-mono" title={itemPath}>
                  {itemPath}
                </span>
                <button
                  type="button"
                  onClick={() => onRemoveCustomPath(itemPath)}
                  aria-label={`Quitar ${itemPath}`}
                  className="rounded-full p-0.5 hover:bg-blue-200/70 dark:hover:bg-blue-500/30"
                >
                  <X className="h-3 w-3" />
                </button>
              </span>
            ))}
          </div>
        )}
      </section>

      {/* Progreso en vivo */}
      {scanState.status !== "idle" && (
        <section className="dtv-card p-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-sm font-extrabold text-slate-900 dark:text-white">
                  {scanState.mode ? MODE_LABELS[scanState.mode] : "Análisis antivirus"}
                </h3>
                {scanState.status === "running" && (
                  <TrafficBadge level="amber" label="Analizando" pulse />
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
                {(scanState.status === "cancelled" || scanState.status === "error") && (
                  <TrafficBadge
                    level="rose"
                    label={scanState.status === "cancelled" ? "Cancelado" : "Error"}
                  />
                )}
              </div>
              <p className="mt-1 truncate font-mono text-xs text-slate-500 dark:text-slate-400">
                {scanState.status === "running"
                  ? `Revisando: ${scanState.currentFile}`
                  : scanState.status === "completed"
                    ? "Análisis completado correctamente."
                    : scanState.errorMessage || "Análisis detenido antes de finalizar."}
              </p>
            </div>

            {isRunning && (
              <button
                type="button"
                onClick={() => void onCancelScan()}
                className="inline-flex shrink-0 items-center gap-1.5 rounded-xl bg-rose-600 px-4 py-2 text-xs font-bold text-white hover:bg-rose-500"
              >
                <Square className="h-3.5 w-3.5 fill-current" />
                Detener
              </button>
            )}
          </div>

          <div className="mt-4">
            <div className="mb-1.5 flex items-center justify-between text-xs">
              <span className="font-semibold text-slate-700 dark:text-slate-200">
                {scanState.totalEstimatedFiles > 0
                  ? `${scanState.scannedFiles.toLocaleString("es-ES")} / ${scanState.totalEstimatedFiles.toLocaleString("es-ES")} archivos`
                  : `${scanState.scannedFiles.toLocaleString("es-ES")} archivos`}
              </span>
              <span className="font-mono font-bold text-blue-600 dark:text-blue-400">
                {scanState.progress} %
              </span>
            </div>
            <div className="h-2.5 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
              <div
                className={`h-full rounded-full transition-all duration-200 ${
                  scanState.status === "cancelled" || scanState.status === "error"
                    ? "bg-rose-600"
                    : "bg-blue-600"
                }`}
                style={{ width: `${scanState.progress}%` }}
              />
            </div>
          </div>

          {scanState.status === "error" && (
            <div className="mt-3 flex items-start gap-2 rounded-xl border border-rose-200 bg-rose-50 p-3 text-xs text-rose-700 dark:border-rose-500/35 dark:bg-rose-500/10 dark:text-rose-300">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{scanState.errorMessage || "El motor devolvió un error."}</span>
            </div>
          )}

          {scanState.status === "completed" && (
            <p className="mt-3 flex items-center gap-2 text-xs text-emerald-700 dark:text-emerald-300">
              <CheckCircle2 className="h-4 w-4 shrink-0" />
              Guardado automáticamente en Actividad y Cuarentena.
            </p>
          )}
        </section>
      )}

      <TechLogAccordion logs={scanState.rawLogs} title="Ver registro técnico" />
    </div>
  );
}
