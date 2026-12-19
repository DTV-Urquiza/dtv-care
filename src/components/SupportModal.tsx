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
  Phone,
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

/** Panel modal de soporte técnico presencial/remoto con teléfono, WhatsApp, exportación `.txt` y envío a cuenta DTV. */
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

  const hwIssues = reportData.hardwareReport?.hasIssues
    ? ` y avisos de hardware: ${reportData.hardwareReport.issuesList.join(", ")}`
    : "";
  const whatsappText =
    `Hola equipo de ${BRANDING.company}, os escribo desde ${BRANDING.appName} (v${BRANDING.version}). ` +
    `Mi equipo muestra "${reportData.security.headline}", discos "${reportData.metrics.smartSummaryText}"${hwIssues}. ¿Podéis revisarlo?`;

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
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/65 p-4 backdrop-blur-xs"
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
              className="h-12 w-12 shrink-0 rounded-2xl border border-slate-200 bg-white object-contain p-0.5 shadow-xs dark:border-slate-700"
            />
            <div>
              <h2
                id="support-modal-title"
                className="text-lg font-extrabold text-slate-900 dark:text-white"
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
          ¿Notas el equipo lento, ha aparecido un aviso de hardware o prefieres que un técnico
          lo revise contigo? Te atendemos directamente en Sevilla sin compromiso.
        </p>

        {/* Tarjeta destacada de teléfono y taller */}
        <div className="mt-4 space-y-3 rounded-2xl border border-slate-200 bg-slate-50 p-4 text-sm dark:border-slate-800 dark:bg-slate-950/60">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-blue-600/10 text-blue-600 dark:bg-blue-500/20 dark:text-blue-400">
                <Phone className="h-4 w-4" />
              </div>
              <div>
                <p className="text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                  Teléfono directo
                </p>
                <p className="text-lg font-extrabold tracking-tight text-slate-900 dark:text-white">
                  {BRANDING.phoneDisplay}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => void openExternalUrl(BRANDING.phoneHref)}
              className="inline-flex items-center gap-1.5 rounded-xl bg-blue-600 px-3.5 py-2 text-xs font-bold text-white transition hover:bg-blue-500"
            >
              <Phone className="h-3.5 w-3.5" />
              Llamar ahora
            </button>
          </div>

          <div className="flex items-start gap-2.5 border-t border-slate-200 pt-2.5 dark:border-slate-800">
            <MapPin className="mt-0.5 h-4 w-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
            <div>
              <p className="text-xs font-bold text-slate-900 dark:text-slate-100">
                Taller en Sevilla
              </p>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                {BRANDING.address}
              </p>
            </div>
          </div>

          <div className="flex items-center justify-between gap-2 border-t border-slate-200 pt-2.5 text-xs dark:border-slate-800">
            <span className="flex items-center gap-2 text-slate-600 dark:text-slate-400">
              <Globe className="h-4 w-4 text-blue-600 dark:text-blue-400" />
              {BRANDING.website}
            </span>
            <button
              type="button"
              onClick={() => void openExternalUrl(BRANDING.website)}
              className="inline-flex items-center gap-1 font-semibold text-blue-600 hover:underline dark:text-blue-400"
            >
              Visitar web
              <ExternalLink className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {/* Acciones directas */}
        <div className="mt-5 grid gap-2.5 sm:grid-cols-2">
          <button
            type="button"
            onClick={() => void openExternalUrl(BRANDING.phoneHref)}
            className="inline-flex items-center justify-center gap-2 rounded-xl bg-blue-600 px-4 py-2.5 text-sm font-bold text-white transition hover:bg-blue-500"
          >
            <Phone className="h-4 w-4" />
            Llamar al {BRANDING.phoneDisplay}
          </button>

          <button
            type="button"
            onClick={() => void openExternalUrl(buildWhatsAppUrl(whatsappText))}
            className="inline-flex items-center justify-center gap-2 rounded-xl bg-emerald-600 px-4 py-2.5 text-sm font-bold text-white transition hover:bg-emerald-500"
          >
            <MessageCircle className="h-4 w-4" />
            WhatsApp directo
          </button>
        </div>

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
              : "Enviar informe a mi cuenta dtvurquiza.com"}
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
            <CloudUpload className="h-3.5 w-3.5 text-blue-600 dark:text-blue-400" />
            Vincula tu cuenta en Ajustes para enviar informes directos
          </button>
        )}

        <button
          type="button"
          disabled={exporting}
          onClick={() => void handleExportReport()}
          className="mt-2.5 flex w-full items-center justify-center gap-2 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-sm font-semibold text-amber-800 transition hover:bg-amber-500/20 disabled:opacity-50 dark:text-amber-300"
        >
          {exporting ? (
            <RefreshCw className="h-4 w-4 animate-spin" />
          ) : (
            <FileText className="h-4 w-4" />
          )}
          {exporting ? "Generando informe..." : "Guardar Informe (.txt)"}
        </button>

        {cloudResult && (
          <div className="mt-3 flex items-start gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300">
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{cloudResult}</span>
          </div>
        )}

        {cloudError && (
          <div className="mt-3 flex items-start gap-2 rounded-xl border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-300">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{cloudError}</span>
          </div>
        )}

        {exportedFile && (
          <div className="mt-3 flex items-start gap-2 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300">
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
            <span className="break-all">
              Informe guardado en <strong className="font-mono">{exportedFile}</strong>.
            </span>
          </div>
        )}

        {exportError && (
          <div className="mt-3 flex items-start gap-2 rounded-xl border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-700 dark:text-rose-300">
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
