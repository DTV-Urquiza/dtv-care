import { useEffect, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  CloudUpload,
  ExternalLink,
  FileText,
  Globe,
  MapPin,
  MessageCircle,
  RefreshCw,
  X,
} from "lucide-react";
import logoUrl from "../assets/logo.png";
import { BRANDING } from "../config/branding";
import {
  buildWhatsAppUrl,
  downloadTechnicianReport,
  exportTechnicianReport,
  generateTechnicianReport,
  isTauriRuntime,
  openExternalUrl,
  sendReportToDtvAccount,
  type TechnicianReportInput,
} from "../services/dtvApi";
import type { AccountStatus } from "../types";

interface SupportModalProps {
  open: boolean;
  onClose: () => void;
  reportData: TechnicianReportInput;
  accountStatus: AccountStatus | null;
  onOpenAccountTab: () => void;
}

/** Panel modal de soporte técnico presencial/remoto con exportación `.txt` y envío directo a cuenta DTV. */
export function SupportModal({
  open,
  onClose,
  reportData,
  accountStatus,
  onOpenAccountTab,
}: SupportModalProps) {
  const [exportedFile, setExportedFile] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);

  const [sendingCloud, setSendingCloud] = useState(false);
  const [cloudResult, setCloudResult] = useState<string | null>(null);
  const [cloudError, setCloudError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) {
      setExportedFile(null);
      setExportError(null);
      setCloudResult(null);
      setCloudError(null);
      return;
    }
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", handleKey);
    return () => window.removeEventListener("keydown", handleKey);
  }, [open, onClose]);

  if (!open) return null;

  const whatsappText =
    `Hola equipo de ${BRANDING.company}, os escribo desde ${BRANDING.appName} (v${BRANDING.version}). ` +
    `Mi equipo muestra "${reportData.security.headline}" y estado de disco "${reportData.metrics.smartSummaryText}". ¿Podéis echarle un vistazo?`;

  const handleExportReport = async () => {
    setExportError(null);
    setExportedFile(null);
    if (isTauriRuntime()) {
      setExporting(true);
      try {
        const res = await exportTechnicianReport();
        if (res.saved && res.path) {
          setExportedFile(res.path);
        }
      } catch (err) {
        setExportError(err instanceof Error ? err.message : String(err));
      } finally {
        setExporting(false);
      }
      return;
    }

    const content = generateTechnicianReport(reportData);
    const fileName = downloadTechnicianReport(content);
    setExportedFile(fileName);
  };

  const handleSendToAccount = async () => {
    setCloudError(null);
    setCloudResult(null);
    if (!isTauriRuntime()) {
      setCloudError("Disponible solo dentro de la aplicación de escritorio DTV Care.");
      return;
    }
    setSendingCloud(true);
    try {
      const res = await sendReportToDtvAccount();
      setCloudResult(res.message);
    } catch (err) {
      setCloudError(err instanceof Error ? err.message : String(err));
    } finally {
      setSendingCloud(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/70 p-4 backdrop-blur-xs"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-labelledby="support-modal-title"
    >
      <div
        className="w-full max-w-lg rounded-2xl border border-slate-200 bg-white p-6 shadow-2xl dark:border-slate-800 dark:bg-slate-900"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-3.5">
            <img
              src={logoUrl}
              alt={BRANDING.company}
              className="h-12 w-12 shrink-0 rounded-xl border border-slate-200 bg-white object-contain p-0.5 shadow-xs dark:border-slate-700"
            />
            <div>
              <h2
                id="support-modal-title"
                className="text-lg font-bold text-slate-900 dark:text-white"
              >
                Soporte {BRANDING.company}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {BRANDING.specialty}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Cerrar panel de soporte"
            className="rounded-lg p-1.5 text-slate-400 transition hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <p className="mt-4 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
          ¿Notas el ordenador lento, ha aparecido un aviso en el disco o prefieres que un técnico
          de confianza lo revise por ti? Estamos en Sevilla para ayudarte sin rodeos.
        </p>

        {/* Tarjeta de datos del taller */}
        <div className="mt-4 space-y-2.5 rounded-xl border border-slate-200 bg-slate-50 p-4 text-sm dark:border-slate-800 dark:bg-slate-950/60">
          <div className="flex items-start gap-2.5">
            <MapPin className="mt-0.5 h-4 w-4 shrink-0 text-emerald-500" />
            <div>
              <p className="font-semibold text-slate-900 dark:text-slate-100">
                Taller en Sevilla
              </p>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                {BRANDING.address}
              </p>
            </div>
          </div>

          <div className="flex items-center justify-between gap-2 border-t border-slate-200 pt-2.5 text-xs dark:border-slate-800">
            <span className="flex items-center gap-2 text-slate-600 dark:text-slate-400">
              <Globe className="h-4 w-4 text-emerald-500" />
              {BRANDING.website}
            </span>
            <button
              type="button"
              onClick={() => openExternalUrl(BRANDING.website)}
              className="inline-flex items-center gap-1 font-semibold text-emerald-600 hover:underline dark:text-emerald-400"
            >
              Visitar web
              <ExternalLink className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {/* Acciones principales */}
        <div className="mt-5 grid gap-2.5 sm:grid-cols-2">
          <button
            type="button"
            onClick={() => openExternalUrl(buildWhatsAppUrl(whatsappText))}
            className="inline-flex items-center justify-center gap-2 rounded-xl bg-emerald-600 px-4 py-2.5 text-sm font-semibold text-white transition hover:bg-emerald-500"
          >
            <MessageCircle className="h-4 w-4" />
            Hablar por WhatsApp
          </button>

          <button
            type="button"
            onClick={() => openExternalUrl(BRANDING.website)}
            className="inline-flex items-center justify-center gap-2 rounded-xl border border-slate-300 bg-white px-4 py-2.5 text-sm font-semibold text-slate-800 transition hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
          >
            <Globe className="h-4 w-4" />
            Abrir web oficial
          </button>
        </div>

        {/* Enviar informe a cuenta DTV Urquiza (si vinculada) */}
        {accountStatus?.linked ? (
          <button
            type="button"
            disabled={sendingCloud}
            onClick={() => void handleSendToAccount()}
            className="mt-3 flex w-full items-center justify-center gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-sm font-semibold text-emerald-800 transition hover:bg-emerald-500/20 disabled:opacity-50 dark:text-emerald-300"
          >
            {sendingCloud ? (
              <RefreshCw className="h-4 w-4 animate-spin" />
            ) : (
              <CloudUpload className="h-4 w-4" />
            )}
            {sendingCloud
              ? "Enviando a tu cuenta..."
              : "Enviar informe técnico a mi cuenta DTV Urquiza"}
          </button>
        ) : (
          <button
            type="button"
            onClick={() => {
              onClose();
              onOpenAccountTab();
            }}
            className="mt-3 flex w-full items-center justify-center gap-2 rounded-xl border border-slate-200 bg-slate-50 px-4 py-2 text-xs font-semibold text-slate-600 transition hover:bg-slate-100 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300 dark:hover:bg-slate-800"
          >
            <CloudUpload className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
            Vincula tu cuenta en Ajustes para enviar informes directos a dtvurquiza.com
          </button>
        )}

        <button
          type="button"
          disabled={exporting}
          onClick={handleExportReport}
          className="mt-2.5 flex w-full items-center justify-center gap-2 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-sm font-semibold text-amber-800 transition hover:bg-amber-500/20 disabled:opacity-50 dark:text-amber-300"
        >
          {exporting ? (
            <RefreshCw className="h-4 w-4 animate-spin" />
          ) : (
            <FileText className="h-4 w-4" />
          )}
          {exporting ? "Generando informe..." : "Exportar Informe para el Técnico (.txt)"}
        </button>

        {cloudResult && (
          <div className="mt-3 flex items-start gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300">
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{cloudResult}</span>
          </div>
        )}

        {cloudError && (
          <div className="mt-3 flex items-start gap-2 rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-300">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{cloudError}</span>
          </div>
        )}

        {exportedFile && (
          <div className="mt-3 flex items-start gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300">
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
            <span className="break-all">
              Informe guardado en <strong className="font-mono">{exportedFile}</strong>. Ya puedes
              adjuntarlo por WhatsApp o traerlo al taller.
            </span>
          </div>
        )}

        {exportError && (
          <div className="mt-3 flex items-start gap-2 rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-300">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{exportError}</span>
          </div>
        )}

        <p className="mt-4 text-center text-[11px] text-slate-400 dark:text-slate-500">
          {BRANDING.author} · {BRANDING.appName} v{BRANDING.version} · {BRANDING.license}
        </p>
      </div>
    </div>
  );
}
