import { useState, type ReactNode } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Download,
  ExternalLink,
  FlaskConical,
  FolderPlus,
  Lock,
  Monitor,
  Moon,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Sun,
  Trash2,
  X,
} from "lucide-react";
import { TrafficBadge } from "../components/TrafficBadge";
import { BRANDING } from "../config/branding";
import {
  addExclusion,
  addRealtimeWatchedDir,
  cancelGoogleLogin,
  linkAccountWithCode,
  logoutAccount,
  openExternalUrl,
  pickNativePaths,
  removeExclusion,
  removeRealtimeWatchedDir,
  resetDefaultSettings,
  sendReportToDtvAccount,
  setAutostartEnabled,
  startGoogleLogin,
  syncAccountPreferences,
  unlinkDevice,
} from "../services/dtvApi";
import type {
  AccountStatus,
  AppReleaseInfo,
  AppSettings,
  EicarTestResult,
  RealtimeShieldStatus,
  ThemeMode,
} from "../types";

interface AjustesViewProps {
  settings: AppSettings;
  appRelease: AppReleaseInfo | null;
  accountStatus: AccountStatus | null;
  realtimeStatus: RealtimeShieldStatus | null;
  initialExpandAdvanced?: boolean;
  onChangeTheme: (theme: ThemeMode) => void;
  onSettingsChanged: (settings: AppSettings) => void;
  onAccountChanged: (status: AccountStatus) => void;
  onUpdateSettingField: (patch: Partial<AppSettings>) => void;
  onToggleUsbShield: () => void;
  onToggleRealtimeShield: () => void;
  onCheckAppRelease: () => Promise<AppReleaseInfo | null>;
  onDownloadAndVerifyUpdate: () => Promise<AppReleaseInfo | null>;
  onApplyVerifiedUpdate: () => Promise<string | null>;
  onRunWeeklyMaintenance: () => Promise<void> | void;
  onRunEicarTest: () => Promise<EicarTestResult | null> | EicarTestResult | null | void;
  onUpdateSignatures: () => Promise<void> | void;
  onOpenEulaReview: () => void;
}

const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));

function Toggle({
  label,
  description,
  checked,
  onChange,
  disabled,
}: {
  label: string;
  description: string;
  checked: boolean;
  onChange: () => void;
  disabled?: boolean;
}) {
  return (
    <div className="flex items-center justify-between gap-4 rounded-xl border border-slate-200 bg-slate-50/80 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
      <div>
        <p className="text-sm font-bold text-slate-900 dark:text-white">{label}</p>
        <p className="text-xs text-slate-500 dark:text-slate-400">{description}</p>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        disabled={disabled}
        onClick={onChange}
        className={`relative h-6 w-11 shrink-0 rounded-full transition disabled:opacity-50 ${
          checked ? "bg-emerald-600" : "bg-slate-300 dark:bg-slate-700"
        }`}
      >
        <span
          className={`absolute top-0.5 h-5 w-5 rounded-full bg-white shadow transition-all ${
            checked ? "left-5" : "left-0.5"
          }`}
        />
      </button>
    </div>
  );
}

const btnPrimary =
  "rounded-xl bg-blue-600 px-3.5 py-2 text-xs font-bold text-white hover:bg-blue-500 disabled:opacity-50";
const btnGhost =
  "rounded-xl border border-slate-300 bg-white px-3.5 py-2 text-xs font-bold text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700";

/** Ajustes simplificados: 4 controles cotidianos arriba + bloque desplegable «Opciones avanzadas (para técnicos)». */
export function AjustesView(props: AjustesViewProps) {
  const {
    settings,
    appRelease,
    accountStatus,
    realtimeStatus,
    initialExpandAdvanced = false,
    onChangeTheme,
    onSettingsChanged,
    onAccountChanged,
    onUpdateSettingField,
    onToggleUsbShield,
    onToggleRealtimeShield,
    onCheckAppRelease,
    onDownloadAndVerifyUpdate,
    onApplyVerifiedUpdate,
    onRunWeeklyMaintenance,
    onRunEicarTest,
    onUpdateSignatures,
    onOpenEulaReview,
  } = props;

  const [advancedOpen, setAdvancedOpen] = useState(initialExpandAdvanced);
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const [linkCode, setLinkCode] = useState("");
  const [deviceName, setDeviceName] = useState(settings.deviceName);
  const [exclusionInput, setExclusionInput] = useState("");
  const [clientIdInput, setClientIdInput] = useState(settings.googleClientIdOverride ?? "");
  const [eicarResult, setEicarResult] = useState<EicarTestResult | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);

  const run = async (key: string, fn: () => Promise<void>, okText?: string) => {
    setBusy(key);
    setMessage(null);
    try {
      await fn();
      if (okText) setMessage({ ok: true, text: okText });
    } catch (e) {
      setMessage({ ok: false, text: errText(e) });
    } finally {
      setBusy(null);
    }
  };

  const themeOptions: { id: ThemeMode; label: string; icon: ReactNode }[] = [
    { id: "light", label: "Claro", icon: <Sun className="h-4 w-4" /> },
    { id: "dark", label: "Oscuro", icon: <Moon className="h-4 w-4" /> },
    { id: "system", label: "Sistema", icon: <Monitor className="h-4 w-4" /> },
  ];

  const account = accountStatus;

  return (
    <div className="space-y-5">
      {message && (
        <div
          className={`flex items-center gap-2 rounded-xl border px-4 py-2.5 text-xs font-semibold ${
            message.ok
              ? "border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-500/35 dark:bg-emerald-500/10 dark:text-emerald-200"
              : "border-rose-300 bg-rose-50 text-rose-800 dark:border-rose-500/35 dark:bg-rose-500/10 dark:text-rose-200"
          }`}
        >
          {message.ok ? <CheckCircle2 className="h-4 w-4" /> : <AlertTriangle className="h-4 w-4" />}
          <span>{message.text}</span>
        </div>
      )}

      {/* 1. Modo Piloto Automático */}
      <section className="dtv-card space-y-3 p-5">
        <div className="flex items-center gap-2">
          <Sparkles className="h-5 w-5 text-emerald-600 dark:text-emerald-400" />
          <h2 className="text-base font-extrabold text-slate-900 dark:text-white">
            1. Modo Piloto Automático
          </h2>
        </div>
        <Toggle
          label="Protección y mantenimiento 100 % automáticos"
          description="Actualiza firmas cada 6 h, comprueba versiones SHA-256 cada 12 h y ejecuta mantenimiento semanal seguro sin molestarte."
          checked={settings.autopilotEnabled}
          onChange={() =>
            onUpdateSettingField({ autopilotEnabled: !settings.autopilotEnabled })
          }
        />
      </section>

      {/* 2. Actualizaciones automáticas verificadas por SHA-256 */}
      <section className="dtv-card space-y-3.5 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-5 w-5 text-blue-600 dark:text-blue-400" />
            <h2 className="text-base font-extrabold text-slate-900 dark:text-white">
              2. Actualizaciones automáticas (SHA-256)
            </h2>
          </div>
          {appRelease && (
            <TrafficBadge
              level={
                appRelease.updateStatus === "failed"
                  ? "rose"
                  : appRelease.updateAvailable
                    ? "amber"
                    : "emerald"
              }
              label={
                appRelease.updateStatus === "ready"
                  ? `v${appRelease.latestVersion} verificada`
                  : appRelease.updateAvailable
                    ? `Nueva v${appRelease.latestVersion}`
                    : `Al día (v${BRANDING.version})`
              }
            />
          )}
        </div>

        <Toggle
          label="Actualizar DTV Care automáticamente"
          description="Descarga solo desde GitHub HTTPS oficial y verifica el hash SHA-256 byte a byte frente a SHA256SUMS.txt."
          checked={settings.autoUpdateApp}
          onChange={() => onUpdateSettingField({ autoUpdateApp: !settings.autoUpdateApp })}
        />

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            className={btnGhost}
            disabled={busy !== null}
            onClick={() => run("check-upd", async () => { await onCheckAppRelease(); })}
          >
            <RefreshCw className={`mr-1.5 inline h-3.5 w-3.5 ${busy === "check-upd" ? "animate-spin" : ""}`} />
            Comprobar versión
          </button>

          {appRelease?.updateAvailable && appRelease.updateStatus !== "ready" && (
            <button
              type="button"
              className={btnPrimary}
              disabled={busy !== null}
              onClick={() => run("dl-upd", async () => { await onDownloadAndVerifyUpdate(); })}
            >
              <Download className="mr-1.5 inline h-3.5 w-3.5" />
              {busy === "dl-upd" ? "Verificando SHA-256..." : "Descargar y verificar"}
            </button>
          )}

          {appRelease?.updateStatus === "ready" && (
            <button
              type="button"
              className="rounded-xl bg-emerald-600 px-3.5 py-2 text-xs font-bold text-white hover:bg-emerald-500 disabled:opacity-50"
              disabled={busy !== null}
              onClick={() =>
                run("apply-upd", async () => {
                  const res = await onApplyVerifiedUpdate();
                  if (res) setMessage({ ok: true, text: res });
                })
              }
            >
              Actualizar ahora
            </button>
          )}

          {appRelease?.updateAvailable && (
            <button
              type="button"
              className="inline-flex items-center gap-1 text-xs font-semibold text-blue-600 hover:underline dark:text-blue-400"
              onClick={() => void openExternalUrl(appRelease.releaseUrl)}
            >
              Ver notas <ExternalLink className="h-3 w-3" />
            </button>
          )}
        </div>

        {appRelease?.statusMessage && (
          <p className="text-xs text-slate-600 dark:text-slate-300">
            {appRelease.statusMessage}
          </p>
        )}
        {appRelease?.verifiedSha256 && (
          <p className="break-all rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-1.5 font-mono text-[11px] text-emerald-800 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-200">
            SHA-256 verificado: {appRelease.verifiedSha256}
          </p>
        )}
      </section>

      {/* 3. Tema */}
      <section className="dtv-card space-y-3 p-5">
        <h2 className="text-base font-extrabold text-slate-900 dark:text-white">
          3. Tema visual (Claro / Oscuro / Sistema)
        </h2>
        <div className="grid grid-cols-3 gap-2.5">
          {themeOptions.map((o) => (
            <button
              key={o.id}
              type="button"
              onClick={() => onChangeTheme(o.id)}
              className={`flex items-center justify-center gap-2 rounded-xl border px-3 py-3 text-xs font-bold transition ${
                settings.theme === o.id
                  ? "border-blue-500 bg-blue-50 text-blue-700 ring-1 ring-blue-500/30 dark:bg-blue-500/15 dark:text-blue-300"
                  : "border-slate-200 bg-slate-50 text-slate-600 hover:bg-slate-100 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300"
              }`}
            >
              {o.icon}
              {o.label}
            </button>
          ))}
        </div>
      </section>

      {/* 4. Cuenta Google / DTV Urquiza */}
      <section className="dtv-card space-y-3.5 p-5">
        <div>
          <h2 className="text-base font-extrabold text-slate-900 dark:text-white">
            4. Cuenta Google / dtvurquiza.com (opcional)
          </h2>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            DTV Care protege al 100 % sin cuenta. Vincúlala solo si quieres enviar informes directos al taller.
          </p>
        </div>

        {account?.linked ? (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-emerald-200 bg-emerald-50/70 p-3.5 dark:border-emerald-500/30 dark:bg-emerald-500/10">
            <div>
              <p className="text-sm font-bold text-slate-900 dark:text-white">
                {account.name ?? "Cliente DTV"}
              </p>
              <p className="text-xs text-slate-600 dark:text-slate-300">
                {account.email ?? "—"} ·{" "}
                {account.linkedWithWeb ? "Vinculado con dtvurquiza.com" : "Google local"}
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                className={btnGhost}
                disabled={busy !== null}
                onClick={() =>
                  run("sync", async () => onAccountChanged(await syncAccountPreferences()), "Preferencias sincronizadas.")
                }
              >
                Sincronizar
              </button>
              <button
                type="button"
                className={btnGhost}
                disabled={busy !== null}
                onClick={() =>
                  run("send-acc", async () => {
                    const r = await sendReportToDtvAccount();
                    setMessage({ ok: r.sent, text: r.message });
                  })
                }
              >
                Enviar informe
              </button>
              <button
                type="button"
                className={btnGhost}
                disabled={busy !== null}
                onClick={() =>
                  run("logout", async () => onAccountChanged(await logoutAccount()), "Sesión cerrada.")
                }
              >
                Salir
              </button>
              <button
                type="button"
                className="rounded-xl border border-rose-300 px-3 py-2 text-xs font-bold text-rose-700 hover:bg-rose-50 dark:border-rose-500/40 dark:text-rose-300"
                disabled={busy !== null}
                onClick={() =>
                  run("unlink", async () => onAccountChanged(await unlinkDevice()), "Equipo desvinculado.")
                }
              >
                Desvincular
              </button>
            </div>
          </div>
        ) : (
          <div className="space-y-3">
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                className={btnPrimary}
                disabled={busy !== null}
                onClick={() =>
                  run("google", async () => onAccountChanged(await startGoogleLogin()), "Sesión iniciada con Google.")
                }
              >
                {busy === "google" ? "Esperando navegador..." : "Continuar con Google"}
              </button>
              {busy === "google" && (
                <button type="button" className={btnGhost} onClick={() => void cancelGoogleLogin()}>
                  <X className="mr-1 inline h-3.5 w-3.5" />
                  Cancelar
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <input
                value={linkCode}
                inputMode="numeric"
                maxLength={6}
                onChange={(e) => setLinkCode(e.target.value.replace(/\D/g, ""))}
                placeholder="Código de 6 dígitos"
                className="w-44 rounded-xl border border-slate-300 bg-white px-3 py-2 text-center font-mono text-xs tracking-widest dark:border-slate-700 dark:bg-slate-900"
              />
              <button
                type="button"
                className={btnGhost}
                disabled={linkCode.length !== 6 || busy !== null}
                onClick={() =>
                  run("code", async () => {
                    onAccountChanged(await linkAccountWithCode(linkCode));
                    setLinkCode("");
                  }, "Equipo vinculado.")
                }
              >
                Vincular con código
              </button>
              <button
                type="button"
                className="text-xs font-semibold text-blue-600 hover:underline dark:text-blue-400"
                onClick={() =>
                  void openExternalUrl(account?.linkPortalUrl ?? BRANDING.dtvLinkPortalUrl)
                }
              >
                Obtener código
              </button>
            </div>
          </div>
        )}
      </section>

      {/* BLOQUE DESPLEGABLE CERRADO POR DEFECTO: Opciones avanzadas (para técnicos) */}
      <section className="dtv-card overflow-hidden">
        <button
          type="button"
          onClick={() => setAdvancedOpen((v) => !v)}
          aria-expanded={advancedOpen}
          className="flex w-full items-center justify-between px-5 py-4 text-left transition hover:bg-slate-50 dark:hover:bg-slate-800/40"
        >
          <div className="flex items-center gap-2.5">
            <Lock className="h-4 w-4 text-slate-500" />
            <div>
              <p className="text-sm font-extrabold text-slate-900 dark:text-white">
                Opciones avanzadas (para técnicos)
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Carpetas manuales, exclusiones, comportamiento en bandeja, EICAR y desbloqueo técnico de drivers críticos.
              </p>
            </div>
          </div>
          {advancedOpen ? (
            <ChevronUp className="h-5 w-5 text-slate-400" />
          ) : (
            <ChevronDown className="h-5 w-5 text-slate-400" />
          )}
        </button>

        {advancedOpen && (
          <div className="space-y-5 border-t border-slate-200 p-5 dark:border-slate-800">
            {/* Comportamiento y escudo */}
            <div className="space-y-2.5">
              <h3 className="text-xs font-extrabold uppercase tracking-wider text-slate-500">
                Sistema y segundo plano
              </h3>
              <Toggle
                label="Escudo en Tiempo Real"
                description={realtimeStatus?.enabled ? "Activo y vigilando automáticamente." : "Pausado."}
                checked={realtimeStatus?.enabled ?? settings.realtimeShieldEnabled}
                onChange={onToggleRealtimeShield}
              />
              <Toggle
                label="Firmas ClamAV automáticas"
                description="Sincroniza cada 6 horas en segundo plano."
                checked={settings.autoUpdateSignatures}
                onChange={() =>
                  onUpdateSettingField({ autoUpdateSignatures: !settings.autoUpdateSignatures })
                }
              />
              <Toggle
                label="Mantenimiento semanal automático"
                description="Limpia temporales y actualiza winget/Flatpak cada 7 días."
                checked={settings.autoWeeklyMaintenance}
                onChange={() =>
                  onUpdateSettingField({ autoWeeklyMaintenance: !settings.autoWeeklyMaintenance })
                }
              />
              <Toggle
                label="Inicio automático con el PC"
                description="Arranca minimizado en la bandeja del sistema."
                checked={settings.autoStartEnabled}
                onChange={() =>
                  run("autostart", async () =>
                    onSettingsChanged(await setAutostartEnabled(!settings.autoStartEnabled))
                  )
                }
              />
              <Toggle
                label="Iniciar minimizado"
                description="Permanece oculto junto al reloj al encender el equipo."
                checked={settings.startMinimized}
                onChange={() => onUpdateSettingField({ startMinimized: !settings.startMinimized })}
              />
              <Toggle
                label="Minimizar a la bandeja al cerrar"
                description="Mantiene el escudo encendido al cerrar la ventana."
                checked={settings.minimizeToTray}
                onChange={() => onUpdateSettingField({ minimizeToTray: !settings.minimizeToTray })}
              />
              <Toggle
                label="Escudo USB automático"
                description="Lanza escaneo rápido al conectar pendrives y discos externos."
                checked={settings.usbShield}
                onChange={onToggleUsbShield}
              />
              <Toggle
                label="Notificaciones nativas"
                description="Avisos tranquilos ante amenazas aisladas o actualizaciones."
                checked={settings.notificationsEnabled}
                onChange={() =>
                  onUpdateSettingField({ notificationsEnabled: !settings.notificationsEnabled })
                }
              />

              <div className="grid gap-2.5 pt-1 sm:grid-cols-2">
                {(
                  [
                    ["quarantine", "Cuarentena automática (.dtvq)", "Aísla amenazas al instante."],
                    ["alert", "Solo avisar", "Notifica sin mover el archivo."],
                  ] as const
                ).map(([id, label, desc]) => (
                  <button
                    key={id}
                    type="button"
                    onClick={() => onUpdateSettingField({ realtimeAction: id })}
                    className={`rounded-xl border p-3 text-left transition ${
                      settings.realtimeAction === id
                        ? "border-blue-500 bg-blue-50/70 dark:bg-blue-500/15"
                        : "border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-950/60"
                    }`}
                  >
                    <p className="text-xs font-bold text-slate-900 dark:text-white">{label}</p>
                    <p className="text-[11px] text-slate-500">{desc}</p>
                  </button>
                ))}
              </div>
            </div>

            {/* Desbloqueo técnico de drivers críticos */}
            <div className="space-y-2 rounded-2xl border border-amber-300 bg-amber-50/70 p-4 dark:border-amber-500/35 dark:bg-amber-500/10">
              <p className="flex items-center gap-2 text-xs font-extrabold text-amber-900 dark:text-amber-200">
                <AlertTriangle className="h-4 w-4" />
                Barrera anti-BSOD (uso exclusivo de técnicos)
              </p>
              <Toggle
                label="Permitir instalar drivers críticos (GPU, NVMe/SATA/RAID, BIOS/UEFI)"
                description="Solo activar por personal técnico con cargador conectado y copia de seguridad confirmada."
                checked={settings.technicianUnlockCriticalDrivers}
                onChange={() =>
                  onUpdateSettingField({
                    technicianUnlockCriticalDrivers: !settings.technicianUnlockCriticalDrivers,
                  })
                }
              />
            </div>

            {/* Nombre de equipo y Client ID OAuth opcional */}
            <div className="grid gap-4 md:grid-cols-2">
              <div className="space-y-2">
                <label className="text-xs font-bold text-slate-700 dark:text-slate-200">
                  Nombre de este equipo
                </label>
                <div className="flex gap-2">
                  <input
                    value={deviceName}
                    onChange={(e) => setDeviceName(e.target.value)}
                    maxLength={60}
                    className="min-w-0 flex-1 rounded-xl border border-slate-300 bg-white px-3 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-900"
                  />
                  <button
                    type="button"
                    className={btnGhost}
                    disabled={deviceName.trim() === settings.deviceName}
                    onClick={() => onUpdateSettingField({ deviceName: deviceName.trim() })}
                  >
                    Guardar
                  </button>
                </div>
              </div>

              <div className="space-y-2">
                <label className="text-xs font-bold text-slate-700 dark:text-slate-200">
                  Google OAuth Client ID (opcional)
                </label>
                <div className="flex gap-2">
                  <input
                    value={clientIdInput}
                    onChange={(e) => setClientIdInput(e.target.value)}
                    placeholder="xxxx.apps.googleusercontent.com"
                    className="min-w-0 flex-1 rounded-xl border border-slate-300 bg-white px-3 py-1.5 text-xs dark:border-slate-700 dark:bg-slate-900"
                  />
                  <button
                    type="button"
                    className={btnGhost}
                    onClick={() =>
                      onUpdateSettingField({
                        googleClientIdOverride: clientIdInput.trim() || null,
                      })
                    }
                  >
                    Guardar
                  </button>
                </div>
              </div>
            </div>

            {/* Carpetas manuales */}
            <div className="space-y-2">
              <h3 className="text-xs font-extrabold uppercase tracking-wider text-slate-500">
                Carpetas manuales adicionales
              </h3>
              <ul className="space-y-1.5">
                {settings.realtimeWatchedDirs.map((d) => (
                  <li
                    key={d}
                    className="flex items-center justify-between gap-2 rounded-xl border border-slate-200 px-3 py-2 text-xs dark:border-slate-800"
                  >
                    <span className="truncate font-mono" title={d}>
                      {d}
                    </span>
                    <button
                      type="button"
                      aria-label="Quitar carpeta"
                      className="text-rose-600"
                      onClick={() =>
                        run("rmdir", async () =>
                          onSettingsChanged(await removeRealtimeWatchedDir(d))
                        )
                      }
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </li>
                ))}
                {settings.realtimeWatchedDirs.length === 0 && (
                  <li className="text-xs text-slate-500">
                    No hace falta añadir nada: DTV Care ya vigila automáticamente todas tus carpetas personales, discos secundarios y USB.
                  </li>
                )}
              </ul>
              <button
                type="button"
                className={btnGhost}
                onClick={() =>
                  run("adddir", async () => {
                    const picked = await pickNativePaths(true, false, "Carpeta adicional a vigilar");
                    if (picked[0]) onSettingsChanged(await addRealtimeWatchedDir(picked[0]));
                  })
                }
              >
                <FolderPlus className="mr-1 inline h-3.5 w-3.5" />
                Añadir carpeta
              </button>
            </div>

            {/* Exclusiones */}
            <div className="space-y-2">
              <h3 className="text-xs font-extrabold uppercase tracking-wider text-slate-500">
                Exclusiones personalizadas
              </h3>
              <div className="flex gap-2">
                <input
                  value={exclusionInput}
                  onChange={(e) => setExclusionInput(e.target.value)}
                  placeholder=".iso o ruta completa"
                  className="min-w-0 flex-1 rounded-xl border border-slate-300 bg-white px-3 py-2 text-xs dark:border-slate-700 dark:bg-slate-900"
                />
                <button
                  type="button"
                  className={btnPrimary}
                  disabled={!exclusionInput.trim()}
                  onClick={() =>
                    run("addex", async () => {
                      onSettingsChanged(await addExclusion(exclusionInput.trim()));
                      setExclusionInput("");
                    })
                  }
                >
                  Añadir
                </button>
              </div>
              <ul className="space-y-1.5">
                {settings.exclusions.map((x) => (
                  <li
                    key={x}
                    className="flex items-center justify-between gap-2 rounded-xl border border-slate-200 px-3 py-2 text-xs dark:border-slate-800"
                  >
                    <span className="truncate font-mono">{x}</span>
                    <button
                      type="button"
                      aria-label="Quitar exclusión"
                      className="text-rose-600"
                      onClick={() =>
                        run("rmex", async () => onSettingsChanged(await removeExclusion(x)))
                      }
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </li>
                ))}
              </ul>
            </div>

            {/* Pruebas y herramientas */}
            <div className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-800">
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  className={btnGhost}
                  disabled={busy !== null}
                  onClick={() => run("sigs", async () => { await onUpdateSignatures(); })}
                >
                  Actualizar firmas ClamAV
                </button>
                <button
                  type="button"
                  className={btnGhost}
                  disabled={busy !== null}
                  onClick={() => run("maint", async () => { await onRunWeeklyMaintenance(); })}
                >
                  Forzar mantenimiento semanal
                </button>
                <button
                  type="button"
                  className={btnGhost}
                  disabled={busy !== null}
                  onClick={() =>
                    run("eicar", async () => {
                      const r = await onRunEicarTest();
                      if (r) setEicarResult(r);
                    })
                  }
                >
                  <FlaskConical className="mr-1 inline h-3.5 w-3.5" />
                  {busy === "eicar" ? "Probando..." : "Prueba EICAR"}
                </button>
                <button type="button" className={btnGhost} onClick={onOpenEulaReview}>
                  Licencia y Privacidad (v{BRANDING.version})
                </button>
                {confirmReset ? (
                  <>
                    <button
                      type="button"
                      className="rounded-xl bg-rose-600 px-3.5 py-2 text-xs font-bold text-white hover:bg-rose-500"
                      onClick={() =>
                        run("reset", async () => {
                          onSettingsChanged(await resetDefaultSettings());
                          setConfirmReset(false);
                        }, "Ajustes restablecidos.")
                      }
                    >
                      Confirmar restablecimiento
                    </button>
                    <button type="button" className={btnGhost} onClick={() => setConfirmReset(false)}>
                      Cancelar
                    </button>
                  </>
                ) : (
                  <button type="button" className={btnGhost} onClick={() => setConfirmReset(true)}>
                    Restablecer valores
                  </button>
                )}
              </div>

              {eicarResult && (
                <p
                  className={`flex items-center gap-2 text-xs font-semibold ${
                    eicarResult.detected
                      ? "text-emerald-700 dark:text-emerald-300"
                      : "text-amber-700 dark:text-amber-300"
                  }`}
                >
                  {eicarResult.detected ? (
                    <CheckCircle2 className="h-4 w-4" />
                  ) : (
                    <AlertTriangle className="h-4 w-4" />
                  )}
                  {eicarResult.message}
                </p>
              )}
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
