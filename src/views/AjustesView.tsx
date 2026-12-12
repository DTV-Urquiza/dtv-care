import { useState, type ReactNode } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  FlaskConical,
  FolderPlus,
  Monitor,
  Moon,
  RefreshCw,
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

export type SettingsTab = "account" | "realtime" | "general" | "engine";

const TABS: { id: SettingsTab; label: string }[] = [
  { id: "account", label: "Cuenta y Vinculación" },
  { id: "realtime", label: "Protección en Tiempo Real" },
  { id: "general", label: "General y Apariencia" },
  { id: "engine", label: "Motor y Mantenimiento" },
];

interface AjustesViewProps {
  settings: AppSettings;
  appRelease: AppReleaseInfo | null;
  accountStatus: AccountStatus | null;
  realtimeStatus: RealtimeShieldStatus | null;
  activeSubTab: SettingsTab;
  onChangeSubTab: (tab: SettingsTab) => void;
  onChangeTheme: (theme: ThemeMode) => void;
  onSettingsChanged: (settings: AppSettings) => void;
  onAccountChanged: (status: AccountStatus) => void;
  onUpdateSettingField: (patch: Partial<AppSettings>) => void;
  onToggleUsbShield: () => void;
  onToggleRealtimeShield: () => void;
  onCheckAppRelease: () => Promise<AppReleaseInfo | null>;
  onRunEicarTest: () => Promise<EicarTestResult | null> | EicarTestResult | null | void;
  onUpdateSignatures: () => Promise<void> | void;
  onOpenEulaReview: () => void;
}

const errText = (e: unknown) => (e instanceof Error ? e.message : String(e));

function Card({ title, subtitle, children }: { title: string; subtitle?: string; children: ReactNode }) {
  return (
    <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs dark:border-slate-800 dark:bg-slate-900/80">
      <h2 className="text-base font-bold text-slate-900 dark:text-white">{title}</h2>
      {subtitle && <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">{subtitle}</p>}
      <div className="mt-4 space-y-3">{children}</div>
    </section>
  );
}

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
    <div className="flex items-center justify-between gap-4 rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-slate-950/60">
      <div>
        <p className="text-sm font-semibold text-slate-900 dark:text-white">{label}</p>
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
  "rounded-lg bg-emerald-600 px-3.5 py-2 text-sm font-semibold text-white hover:bg-emerald-500 disabled:opacity-50";
const btnGhost =
  "rounded-lg border border-slate-300 px-3.5 py-2 text-sm font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800";

/** Ajustes en 4 pestañas: cuenta, protección en tiempo real, general y motor. */
export function AjustesView(props: AjustesViewProps) {
  const {
    settings,
    appRelease,
    accountStatus,
    realtimeStatus,
    activeSubTab,
    onChangeSubTab,
    onChangeTheme,
    onSettingsChanged,
    onAccountChanged,
    onUpdateSettingField,
    onToggleUsbShield,
    onToggleRealtimeShield,
    onCheckAppRelease,
    onRunEicarTest,
    onUpdateSignatures,
    onOpenEulaReview,
  } = props;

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

  const account = accountStatus;
  const themeOptions: { id: ThemeMode; label: string; desc: string; icon: ReactNode }[] = [
    { id: "light", label: "Claro (por defecto)", desc: "Fondos claros y alto contraste.", icon: <Sun className="h-5 w-5" /> },
    { id: "dark", label: "Oscuro", desc: "Descansa la vista con tonos oscuros.", icon: <Moon className="h-5 w-5" /> },
    { id: "system", label: "Seguir al sistema", desc: "Se adapta al tema de tu equipo.", icon: <Monitor className="h-5 w-5" /> },
  ];

  const renderAccount = () => (
    <>
      <Card
        title="Cuenta de Google y dtvurquiza.com"
        subtitle="Totalmente opcional. DTV Care funciona al 100 % sin iniciar sesión."
      >
        {account?.linked ? (
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              {account.avatarUrl ? (
                <img src={account.avatarUrl} alt="" className="h-12 w-12 rounded-full" referrerPolicy="no-referrer" />
              ) : (
                <div className="flex h-12 w-12 items-center justify-center rounded-full bg-emerald-500/15 font-bold text-emerald-700">
                  {(account.name ?? "D").slice(0, 1).toUpperCase()}
                </div>
              )}
              <div>
                <p className="font-semibold text-slate-900 dark:text-white">{account.name ?? "Cliente DTV"}</p>
                <p className="text-xs text-slate-500">{account.email ?? "—"}</p>
                <p className="text-xs text-emerald-600 dark:text-emerald-400">
                  {account.linkedWithWeb ? "Vinculado con dtvurquiza.com" : "Sesión iniciada (pendiente de vincular)"}
                </p>
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              <button type="button" className={btnGhost} disabled={busy !== null}
                onClick={() => run("sync", async () => onAccountChanged(await syncAccountPreferences()), "Preferencias sincronizadas.")}>
                Sincronizar
              </button>
              <button type="button" className={btnGhost} disabled={busy !== null}
                onClick={() => run("send", async () => { const r = await sendReportToDtvAccount(); setMessage({ ok: r.sent, text: r.message }); })}>
                Enviar informe técnico a mi cuenta DTV Urquiza
              </button>
              <button type="button" className={btnGhost} disabled={busy !== null}
                onClick={() => run("logout", async () => onAccountChanged(await logoutAccount()), "Sesión cerrada.")}>
                Cerrar sesión
              </button>
              <button type="button" className="rounded-lg border border-rose-300 px-3.5 py-2 text-sm font-medium text-rose-700 hover:bg-rose-50 dark:border-rose-900 dark:text-rose-300 dark:hover:bg-rose-950/40"
                disabled={busy !== null}
                onClick={() => run("unlink", async () => onAccountChanged(await unlinkDevice()), "Equipo desvinculado.")}>
                Desvincular equipo
              </button>
            </div>
          </div>
        ) : (
          <div className="space-y-4">
            {account && !account.googleOauthConfigured && (
              <div className="rounded-xl border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-200">
                <p className="flex items-center gap-2 font-semibold"><AlertTriangle className="h-4 w-4" /> Inicio con Google aún sin configurar</p>
                <p className="mt-1 text-xs">
                  Esta compilación no incluye el Client ID de Google. Puedes pegar uno propio (OAuth tipo «Aplicación de escritorio») o seguir con el código de vinculación.
                </p>
                <div className="mt-2 flex gap-2">
                  <input value={clientIdInput} onChange={(e) => setClientIdInput(e.target.value)} placeholder="xxxx.apps.googleusercontent.com"
                    className="min-w-0 flex-1 rounded-lg border border-amber-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 dark:border-amber-900 dark:bg-slate-900 dark:text-slate-100" />
                  <button type="button" className={btnGhost}
                    onClick={() => onUpdateSettingField({ googleClientIdOverride: clientIdInput.trim() || null })}>
                    Guardar
                  </button>
                </div>
              </div>
            )}
            <div className="flex flex-wrap gap-2">
              <button type="button" className={btnPrimary} disabled={busy !== null}
                onClick={() => run("google", async () => onAccountChanged(await startGoogleLogin()), "Sesión iniciada con Google.")}>
                {busy === "google" ? "Esperando al navegador…" : "Continuar con Google"}
              </button>
              {busy === "google" && (
                <button type="button" className={btnGhost} onClick={() => void cancelGoogleLogin()}>
                  <X className="mr-1 inline h-4 w-4" />Cancelar
                </button>
              )}
            </div>
            <div className="rounded-xl border border-slate-200 p-3 dark:border-slate-800">
              <p className="text-sm font-semibold text-slate-900 dark:text-white">Vincular con código de 6 dígitos</p>
              <p className="text-xs text-slate-500">
                Genera el código en{" "}
                <button type="button" className="text-emerald-600 underline" onClick={() => void openExternalUrl(account?.linkPortalUrl ?? BRANDING.dtvLinkPortalUrl)}>
                  tu cuenta de dtvurquiza.com
                </button>.
              </p>
              <div className="mt-2 flex gap-2">
                <input value={linkCode} inputMode="numeric" maxLength={6}
                  onChange={(e) => setLinkCode(e.target.value.replace(/\D/g, ""))} placeholder="000000"
                  className="w-32 rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-center font-mono tracking-widest text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100" />
                <button type="button" className={btnPrimary} disabled={linkCode.length !== 6 || busy !== null}
                  onClick={() => run("code", async () => { onAccountChanged(await linkAccountWithCode(linkCode)); setLinkCode(""); }, "Equipo vinculado.")}>
                  Vincular
                </button>
              </div>
            </div>
          </div>
        )}
        {account?.syncNotice && <p className="text-xs text-slate-500">{account.syncNotice}</p>}
      </Card>

      <Card title="Nombre del equipo" subtitle="Así aparecerá en tu cuenta de dtvurquiza.com.">
        <div className="flex gap-2">
          <input value={deviceName} onChange={(e) => setDeviceName(e.target.value)} maxLength={60}
            className="min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100" />
          <button type="button" className={btnGhost} disabled={deviceName.trim() === settings.deviceName}
            onClick={() => onUpdateSettingField({ deviceName: deviceName.trim() })}>
            Guardar
          </button>
        </div>
      </Card>
    </>
  );

  const renderRealtime = () => (
    <>
      <Card title="Escudo en Tiempo Real" subtitle="Analiza en local archivos nuevos en las carpetas vigiladas. Convive con Windows Defender sin modificarlo.">
        <Toggle label="Escudo en Tiempo Real" description={realtimeStatus?.enabled ? "Activo: vigilando tus carpetas." : "Pausado: no se analizan archivos nuevos."}
          checked={realtimeStatus?.enabled ?? settings.realtimeShieldEnabled} onChange={onToggleRealtimeShield} />
        <div>
          <p className="mb-2 text-sm font-semibold text-slate-900 dark:text-white">Acción ante una amenaza</p>
          <div className="grid gap-3 sm:grid-cols-2">
            {([
              ["quarantine", "Cuarentena automática (.dtvq)", "Aísla el archivo de forma reversible."],
              ["alert", "Solo avisar", "Notifica sin mover el archivo."],
            ] as const).map(([id, label, desc]) => (
              <button key={id} type="button" onClick={() => onUpdateSettingField({ realtimeAction: id })}
                className={`rounded-xl border p-3 text-left transition ${settings.realtimeAction === id ? "border-emerald-500 bg-emerald-500/10 ring-1 ring-emerald-500/40" : "border-slate-200 bg-slate-50 hover:bg-slate-100 dark:border-slate-800 dark:bg-slate-950/60 dark:hover:bg-slate-800"}`}>
                <p className="text-sm font-bold text-slate-900 dark:text-white">{label}</p>
                <p className="text-xs text-slate-500 dark:text-slate-400">{desc}</p>
              </button>
            ))}
          </div>
        </div>
      </Card>

      <Card title="Carpetas vigiladas" subtitle="Descargas y Escritorio siempre se vigilan; las unidades USB se añaden automáticamente.">
        <ul className="space-y-1.5">
          {settings.realtimeWatchedDirs.map((d) => (
            <li key={d} className="flex items-center justify-between gap-2 rounded-lg border border-slate-200 px-3 py-2 text-sm dark:border-slate-800">
              <span className="truncate" title={d}>{d}</span>
              <button type="button" aria-label="Quitar carpeta" className="text-rose-600"
                onClick={() => run("rmdir", async () => onSettingsChanged(await removeRealtimeWatchedDir(d)))}>
                <Trash2 className="h-4 w-4" />
              </button>
            </li>
          ))}
          {settings.realtimeWatchedDirs.length === 0 && <li className="text-xs text-slate-500">No hay carpetas adicionales.</li>}
        </ul>
        <button type="button" className={btnGhost}
          onClick={() => run("adddir", async () => {
            const picked = await pickNativePaths(true, false, "Carpeta a vigilar");
            if (picked[0]) onSettingsChanged(await addRealtimeWatchedDir(picked[0]));
          })}>
          <FolderPlus className="mr-1 inline h-4 w-4" />Añadir carpeta
        </button>
      </Card>

      <Card title="Exclusiones" subtitle="Rutas o extensiones que el escudo ignorará (por ejemplo .iso o /home/usuario/Proyectos).">
        <div className="flex gap-2">
          <input value={exclusionInput} onChange={(e) => setExclusionInput(e.target.value)} placeholder=".iso o ruta completa"
            className="min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100" />
          <button type="button" className={btnPrimary} disabled={!exclusionInput.trim()}
            onClick={() => run("addex", async () => { onSettingsChanged(await addExclusion(exclusionInput.trim())); setExclusionInput(""); })}>
            Añadir
          </button>
        </div>
        <div className="flex flex-wrap gap-2">
          {[".iso", ".vmdk", ".log"].map((ext) => (
            <button key={ext} type="button" className="rounded-full border border-slate-300 px-2.5 py-1 text-xs text-slate-600 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              onClick={() => setExclusionInput(ext)}>{ext}</button>
          ))}
        </div>
        <ul className="space-y-1.5">
          {settings.exclusions.map((x) => (
            <li key={x} className="flex items-center justify-between gap-2 rounded-lg border border-slate-200 px-3 py-2 text-sm dark:border-slate-800">
              <span className="truncate font-mono text-xs" title={x}>{x}</span>
              <button type="button" aria-label="Quitar exclusión" className="text-rose-600"
                onClick={() => run("rmex", async () => onSettingsChanged(await removeExclusion(x)))}>
                <Trash2 className="h-4 w-4" />
              </button>
            </li>
          ))}
          {settings.exclusions.length === 0 && <li className="text-xs text-slate-500">Sin exclusiones.</li>}
        </ul>
      </Card>
    </>
  );

  const renderGeneral = () => (
    <>
      <Card title="Apariencia" subtitle="Tu preferencia se recuerda automáticamente.">
        <div className="grid gap-3 sm:grid-cols-3">
          {themeOptions.map((o) => (
            <button key={o.id} type="button" onClick={() => onChangeTheme(o.id)}
              className={`flex flex-col gap-2 rounded-xl border p-4 text-left transition ${settings.theme === o.id ? "border-emerald-500 bg-emerald-500/10 ring-1 ring-emerald-500/40" : "border-slate-200 bg-slate-50 hover:bg-slate-100 dark:border-slate-800 dark:bg-slate-950/60 dark:hover:bg-slate-800"}`}>
              <span className="text-emerald-600 dark:text-emerald-400">{o.icon}</span>
              <span className="text-sm font-bold text-slate-900 dark:text-white">{o.label}</span>
              <span className="text-xs text-slate-500 dark:text-slate-400">{o.desc}</span>
            </button>
          ))}
        </div>
      </Card>
      <Card title="Comportamiento">
        <Toggle label="Inicio automático con el PC" description="DTV Care arranca contigo para mantener la protección activa."
          checked={settings.autoStartEnabled}
          onChange={() => run("autostart", async () => onSettingsChanged(await setAutostartEnabled(!settings.autoStartEnabled)))} />
        <Toggle label="Iniciar minimizado en la bandeja" description="Arranca en silencio junto al reloj del sistema."
          checked={settings.startMinimized} onChange={() => onUpdateSettingField({ startMinimized: !settings.startMinimized })} />
        <Toggle label="Minimizar a la bandeja al cerrar" description="La protección sigue activa al cerrar la ventana."
          checked={settings.minimizeToTray} onChange={() => onUpdateSettingField({ minimizeToTray: !settings.minimizeToTray })} />
        <Toggle label="Escudo USB" description="Analiza al instante los pendrives y discos que conectes."
          checked={settings.usbShield} onChange={onToggleUsbShield} />
        <Toggle label="Notificaciones" description="Avisos nativos de amenazas y tareas terminadas."
          checked={settings.notificationsEnabled} onChange={() => onUpdateSettingField({ notificationsEnabled: !settings.notificationsEnabled })} />
      </Card>
    </>
  );

  const renderEngine = () => (
    <>
      <Card title={`DTV Care v${BRANDING.version}`} subtitle="Comprueba si hay una versión nueva en GitHub.">
        <div className="flex flex-wrap items-center gap-3">
          <button type="button" className={btnGhost} disabled={busy !== null}
            onClick={() => run("version", async () => { await onCheckAppRelease(); })}>
            <RefreshCw className="mr-1 inline h-4 w-4" />Buscar actualizaciones
          </button>
          {appRelease && (
            <span className="flex items-center gap-2 text-sm text-slate-600 dark:text-slate-300">
              <TrafficBadge level={appRelease.updateAvailable ? "amber" : "emerald"} label={appRelease.updateAvailable ? `Nueva v${appRelease.latestVersion}` : "Al día"} />
              {appRelease.statusMessage}
              {appRelease.updateAvailable && (
                <button type="button" className="inline-flex items-center gap-1 text-emerald-600 underline" onClick={() => void openExternalUrl(appRelease.releaseUrl)}>
                  Descargar <ExternalLink className="h-3.5 w-3.5" />
                </button>
              )}
            </span>
          )}
        </div>
      </Card>
      <Card title="Firmas de ClamAV" subtitle="Base de datos de virus usada por el análisis y el Escudo en Tiempo Real.">
        <button type="button" className={btnPrimary} disabled={busy !== null}
          onClick={() => run("sigs", async () => { await onUpdateSignatures(); })}>
          Actualizar firmas
        </button>
      </Card>
      <Card title="Prueba EICAR" subtitle="Archivo de prueba inofensivo para verificar que el motor detecta amenazas.">
        <button type="button" className={btnGhost} disabled={busy !== null}
          onClick={() => run("eicar", async () => { const r = await onRunEicarTest(); if (r) setEicarResult(r); })}>
          <FlaskConical className="mr-1 inline h-4 w-4" />{busy === "eicar" ? "Probando…" : "Ejecutar prueba EICAR"}
        </button>
        {eicarResult && (
          <p className={`flex items-center gap-2 text-sm ${eicarResult.detected ? "text-emerald-700 dark:text-emerald-300" : "text-amber-700 dark:text-amber-300"}`}>
            {eicarResult.detected ? <CheckCircle2 className="h-4 w-4" /> : <AlertTriangle className="h-4 w-4" />}
            {eicarResult.message}
          </p>
        )}
      </Card>
      <Card title="Licencia, privacidad y restablecer">
        <div className="flex flex-wrap gap-2">
          <button type="button" className={btnGhost} onClick={onOpenEulaReview}>Ver Licencia y Privacidad (v{BRANDING.version})</button>
          {confirmReset ? (
            <>
              <button type="button" className="rounded-lg bg-rose-600 px-3.5 py-2 text-sm font-semibold text-white hover:bg-rose-500"
                onClick={() => run("reset", async () => { onSettingsChanged(await resetDefaultSettings()); setConfirmReset(false); }, "Ajustes restablecidos.")}>
                Confirmar restablecimiento
              </button>
              <button type="button" className={btnGhost} onClick={() => setConfirmReset(false)}>Cancelar</button>
            </>
          ) : (
            <button type="button" className={btnGhost} onClick={() => setConfirmReset(true)}>Restablecer ajustes</button>
          )}
        </div>
      </Card>
    </>
  );

  return (
    <div className="space-y-6">
      <nav className="flex flex-wrap gap-1 rounded-xl border border-slate-200 bg-white p-1 dark:border-slate-800 dark:bg-slate-900/80">
        {TABS.map((t) => (
          <button key={t.id} type="button" onClick={() => onChangeSubTab(t.id)}
            className={`rounded-lg px-3.5 py-2 text-sm font-medium transition ${activeSubTab === t.id ? "bg-emerald-600 text-white shadow-xs" : "text-slate-600 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800"}`}>
            {t.label}
          </button>
        ))}
      </nav>
      {message && (
        <p className={`rounded-xl border px-3 py-2 text-sm ${message.ok ? "border-emerald-300 bg-emerald-50 text-emerald-800 dark:border-emerald-900 dark:bg-emerald-950/30 dark:text-emerald-200" : "border-rose-300 bg-rose-50 text-rose-800 dark:border-rose-900 dark:bg-rose-950/30 dark:text-rose-200"}`}>
          {message.text}
        </p>
      )}
      {activeSubTab === "account" && renderAccount()}
      {activeSubTab === "realtime" && renderRealtime()}
      {activeSubTab === "general" && renderGeneral()}
      {activeSubTab === "engine" && renderEngine()}
    </div>
  );
}
