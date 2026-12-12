import { useState, type ComponentType } from "react";
import {
  Archive,
  CheckCircle2,
  Headphones,
  History,
  Home,
  Lock,
  ScanSearch,
  Settings,
  Stethoscope,
  UserCircle2,
} from "lucide-react";
import logoUrl from "../assets/logo.png";
import { BRANDING } from "../config/branding";
import type { AccountStatus, HealthLevel, NavTab } from "../types";

interface SidebarProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  quarantineCount: number;
  smartAlertLevel: HealthLevel;
  realtimeActive: boolean;
  accountStatus: AccountStatus | null;
  onOpenAccountSettings: () => void;
  onOpenSupport: () => void;
  onOpenPrivacy: () => void;
}

interface NavItem {
  id: NavTab;
  label: string;
  icon: ComponentType<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { id: "inicio", label: "Inicio", icon: Home },
  { id: "antivirus", label: "Antivirus", icon: ScanSearch },
  { id: "doctor-pc", label: "Doctor PC", icon: Stethoscope },
  { id: "cuarentena", label: "Cuarentena", icon: Archive },
  { id: "historial", label: "Historial", icon: History },
  { id: "ajustes", label: "Ajustes", icon: Settings },
];

function getInitials(name?: string | null, email?: string | null): string {
  const source = (name || email || "DTV").trim();
  const parts = source.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  return source.slice(0, 2).toUpperCase();
}

/** Sidebar lateral fijo con logo corporativo, cuenta DTV opcional, indicadores en vivo y Soporte SAT. */
export function Sidebar({
  activeTab,
  onSelectTab,
  quarantineCount,
  smartAlertLevel,
  realtimeActive,
  accountStatus,
  onOpenAccountSettings,
  onOpenSupport,
  onOpenPrivacy,
}: SidebarProps) {
  const [avatarFailed, setAvatarFailed] = useState(false);

  return (
    <aside className="flex w-64 shrink-0 flex-col border-r border-slate-200 bg-white shadow-xs dark:border-slate-800/80 dark:bg-slate-900/95">
      {/* Cabecera de marca desde branding.ts */}
      <div className="flex items-center gap-3 border-b border-slate-200 px-4 py-4 dark:border-slate-800/80">
        <img
          src={logoUrl}
          alt={BRANDING.company}
          className="h-11 w-11 shrink-0 rounded-xl border border-slate-200 bg-white object-contain p-0.5 shadow-xs dark:border-slate-700/70"
        />
        <div className="min-w-0">
          <div className="flex items-center gap-1.5">
            <h1 className="truncate text-base font-bold tracking-tight text-slate-900 dark:text-white">
              {BRANDING.appName}
            </h1>
            <span className="rounded-md bg-emerald-500/12 px-1.5 py-0.5 text-[10px] font-bold text-emerald-700 dark:text-emerald-300">
              v{BRANDING.version}
            </span>
          </div>
          <p className="line-clamp-2 text-[11px] leading-tight text-slate-500 dark:text-slate-400">
            {BRANDING.subtitle}
          </p>
        </div>
      </div>

      {/* Navegación principal */}
      <nav className="flex-1 space-y-1 p-3" aria-label="Menú principal">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectTab(item.id)}
              className={`flex w-full items-center justify-between rounded-xl px-3.5 py-2.5 text-sm font-medium transition ${
                isActive
                  ? "bg-emerald-50 text-emerald-800 shadow-xs ring-1 ring-emerald-500/35 dark:bg-emerald-500/18 dark:text-emerald-300"
                  : "text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800/75 dark:hover:text-white"
              }`}
            >
              <span className="flex items-center gap-3">
                <Icon
                  className={`h-4 w-4 ${
                    isActive
                      ? "text-emerald-600 dark:text-emerald-400"
                      : "text-slate-400 dark:text-slate-400"
                  }`}
                />
                <span>{item.label}</span>
              </span>

              {item.id === "antivirus" && (
                <span
                  title={
                    realtimeActive
                      ? "Escudo en Tiempo Real: Activo"
                      : "Escudo en Tiempo Real: Pausado"
                  }
                  className={`h-2 w-2 rounded-full ${
                    realtimeActive
                      ? "bg-emerald-500 ring-2 ring-emerald-500/25"
                      : "bg-slate-300 dark:bg-slate-600"
                  }`}
                />
              )}

              {item.id === "cuarentena" && quarantineCount > 0 && (
                <span className="rounded-full bg-amber-500/18 px-2 py-0.5 text-xs font-semibold text-amber-700 dark:text-amber-300">
                  {quarantineCount}
                </span>
              )}

              {item.id === "doctor-pc" && smartAlertLevel !== "emerald" && (
                <span
                  title="Aviso preventivo de salud en disco"
                  className={`h-2.5 w-2.5 rounded-full ${
                    smartAlertLevel === "rose" ? "bg-rose-500" : "bg-amber-500"
                  }`}
                />
              )}
            </button>
          );
        })}
      </nav>

      {/* Pie del sidebar: Cuenta DTV (opcional), privacidad local y Soporte SAT */}
      <div className="space-y-2.5 border-t border-slate-200 p-3 dark:border-slate-800/80">
        {accountStatus?.linked ? (
          <button
            type="button"
            onClick={onOpenAccountSettings}
            title="Gestionar cuenta vinculada con dtvurquiza.com"
            className="flex w-full items-center gap-2.5 rounded-xl border border-emerald-200 bg-emerald-50/70 px-2.5 py-2 text-left transition hover:border-emerald-300 hover:bg-emerald-50 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:hover:bg-emerald-500/15"
          >
            {accountStatus.avatarUrl && !avatarFailed ? (
              <img
                src={accountStatus.avatarUrl}
                alt={accountStatus.name || "Avatar"}
                onError={() => setAvatarFailed(true)}
                className="h-8 w-8 shrink-0 rounded-full border border-emerald-300 object-cover dark:border-emerald-500/40"
              />
            ) : (
              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-emerald-600 text-[11px] font-bold text-white">
                {getInitials(accountStatus.name, accountStatus.email)}
              </div>
            )}
            <div className="min-w-0 flex-1">
              <p className="truncate text-xs font-bold text-slate-900 dark:text-white">
                {accountStatus.name || accountStatus.email || accountStatus.deviceName}
              </p>
              <p className="flex items-center gap-1 truncate text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
                <CheckCircle2 className="h-3 w-3 shrink-0" />
                {accountStatus.linkedWithWeb
                  ? "Vinculado con dtvurquiza.com"
                  : "Sesión Google local"}
              </p>
            </div>
          </button>
        ) : (
          <button
            type="button"
            onClick={onOpenAccountSettings}
            title="Opcional: vincula tu cuenta Google o dtvurquiza.com"
            className="flex w-full items-center gap-2.5 rounded-xl border border-slate-200 bg-slate-50 px-2.5 py-2 text-left text-xs transition hover:border-slate-300 hover:bg-slate-100 dark:border-slate-800 dark:bg-slate-950/60 dark:hover:bg-slate-800/80"
          >
            <UserCircle2 className="h-7 w-7 shrink-0 text-slate-400" />
            <div className="min-w-0 flex-1">
              <p className="truncate font-semibold text-slate-700 dark:text-slate-200">
                Cuenta DTV (opcional)
              </p>
              <p className="truncate text-[10px] text-slate-500 dark:text-slate-400">
                Vincula Google o dtvurquiza.com
              </p>
            </div>
          </button>
        )}

        <button
          type="button"
          onClick={onOpenPrivacy}
          title="Ver compromiso de privacidad local y licencia GNU GPLv3"
          className="flex w-full items-center justify-center gap-1.5 rounded-xl border border-emerald-500/25 bg-emerald-500/8 px-2.5 py-2 text-[11px] font-semibold text-emerald-700 transition hover:border-emerald-500/45 hover:bg-emerald-500/14 dark:bg-emerald-500/10 dark:text-emerald-300 dark:hover:bg-emerald-500/20"
        >
          <Lock className="h-3.5 w-3.5 shrink-0" />
          <span className="truncate">100 % Privado · Procesado en local</span>
        </button>

        <button
          type="button"
          onClick={onOpenSupport}
          className="flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-emerald-600 to-emerald-500 px-3.5 py-2.5 text-sm font-semibold text-white shadow-md shadow-emerald-900/15 transition hover:from-emerald-500 hover:to-emerald-400 active:scale-[0.99]"
        >
          <Headphones className="h-4 w-4 shrink-0" />
          <span>Soporte DTV Urquiza</span>
        </button>

        <div className="flex items-center justify-between px-1 text-[11px] text-slate-400 dark:text-slate-500">
          <span className="truncate">{BRANDING.company}</span>
          <span>v{BRANDING.version}</span>
        </div>
      </div>
    </aside>
  );
}
