import { useState, type ComponentType } from "react";
import {
  Activity,
  CheckCircle2,
  Cpu,
  Headphones,
  Home,
  Lock,
  Settings,
  ShieldCheck,
  UserCircle2,
} from "lucide-react";
import logoUrl from "../assets/logo.png";
import { BRANDING } from "../config/branding";
import type { AccountStatus, HealthLevel, NavTab } from "../types";

interface SidebarProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  quarantineCount: number;
  hardwareAlertLevel: HealthLevel;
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
  { id: "proteccion", label: "Protección", icon: ShieldCheck },
  { id: "mantenimiento", label: "Mantenimiento y Hardware", icon: Cpu },
  { id: "actividad", label: "Actividad y Cuarentena", icon: Activity },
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

/** Sidebar lateral limpio con 5 pilares claros, cuenta dtvurquiza.com y sello de privacidad local. */
export function Sidebar({
  activeTab,
  onSelectTab,
  quarantineCount,
  hardwareAlertLevel,
  realtimeActive,
  accountStatus,
  onOpenAccountSettings,
  onOpenSupport,
  onOpenPrivacy,
}: SidebarProps) {
  const [avatarFailed, setAvatarFailed] = useState(false);

  return (
    <aside className="flex w-[268px] shrink-0 flex-col border-r border-slate-200 bg-white dark:border-slate-800/90 dark:bg-slate-900">
      {/* Marca corporativa oficial */}
      <div className="flex items-center gap-3 border-b border-slate-200/80 px-4 py-4 dark:border-slate-800/80">
        <img
          src={logoUrl}
          alt={BRANDING.company}
          className="h-11 w-11 shrink-0 rounded-2xl border border-slate-200 bg-white object-contain p-0.5 shadow-xs dark:border-slate-700"
        />
        <div className="min-w-0">
          <div className="flex items-center gap-1.5">
            <h1 className="truncate text-[15px] font-extrabold tracking-tight text-slate-900 dark:text-white">
              {BRANDING.appName}
            </h1>
            <span className="rounded-md bg-blue-600/10 px-1.5 py-0.5 text-[10px] font-bold text-blue-700 dark:bg-blue-500/20 dark:text-blue-300">
              v{BRANDING.version}
            </span>
          </div>
          <p className="truncate text-[11px] text-slate-500 dark:text-slate-400">
            {BRANDING.company}
          </p>
        </div>
      </div>

      {/* 5 pilares de navegación */}
      <nav className="flex-1 space-y-1 p-3" aria-label="Menú principal">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive = activeTab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelectTab(item.id)}
              className={`group flex w-full items-center justify-between gap-2 rounded-xl px-3.5 py-2.5 text-left text-[13px] font-semibold transition ${
                isActive
                  ? "bg-blue-50 text-blue-700 ring-1 ring-blue-600/20 dark:bg-blue-500/15 dark:text-blue-300 dark:ring-blue-500/30"
                  : "text-slate-600 hover:bg-slate-100/80 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800/70 dark:hover:text-white"
              }`}
            >
              <span className="flex min-w-0 items-center gap-2.5">
                <Icon
                  className={`h-[18px] w-[18px] shrink-0 transition ${
                    isActive
                      ? "text-blue-600 dark:text-blue-400"
                      : "text-slate-400 group-hover:text-slate-600 dark:text-slate-400 dark:group-hover:text-slate-200"
                  }`}
                />
                <span className="truncate">{item.label}</span>
              </span>

              {item.id === "proteccion" && (
                <span
                  title={
                    realtimeActive
                      ? "Escudo en Tiempo Real activo"
                      : "Escudo en Tiempo Real en pausa"
                  }
                  className={`h-2.5 w-2.5 shrink-0 rounded-full ${
                    realtimeActive
                      ? "bg-emerald-500 ring-2 ring-emerald-500/25"
                      : "bg-slate-300 dark:bg-slate-600"
                  }`}
                />
              )}

              {item.id === "mantenimiento" && hardwareAlertLevel !== "emerald" && (
                <span
                  title="Hay avisos de hardware o disco por revisar"
                  className={`h-2.5 w-2.5 shrink-0 rounded-full ${
                    hardwareAlertLevel === "rose" ? "bg-rose-600" : "bg-amber-500"
                  }`}
                />
              )}

              {item.id === "actividad" && quarantineCount > 0 && (
                <span className="shrink-0 rounded-full bg-amber-500/15 px-2 py-0.5 text-[11px] font-bold text-amber-700 dark:bg-amber-500/20 dark:text-amber-300">
                  {quarantineCount}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      {/* Pie del sidebar: cuenta compacta, privacidad local y soporte */}
      <div className="space-y-2.5 border-t border-slate-200/80 p-3 dark:border-slate-800/80">
        {accountStatus?.linked ? (
          <button
            type="button"
            onClick={onOpenAccountSettings}
            title="Gestionar cuenta vinculada con dtvurquiza.com"
            className="flex w-full items-center gap-2.5 rounded-2xl border border-emerald-200 bg-emerald-50/70 px-3 py-2 text-left transition hover:bg-emerald-50 dark:border-emerald-500/30 dark:bg-emerald-500/10"
          >
            {accountStatus.avatarUrl && !avatarFailed ? (
              <img
                src={accountStatus.avatarUrl}
                alt={accountStatus.name || "Avatar"}
                onError={() => setAvatarFailed(true)}
                className="h-8 w-8 shrink-0 rounded-full border border-emerald-300 object-cover"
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
                {accountStatus.linkedWithWeb ? "dtvurquiza.com" : "Google local"}
              </p>
            </div>
          </button>
        ) : (
          <button
            type="button"
            onClick={onOpenAccountSettings}
            title="Vincula opcionalmente tu cuenta de dtvurquiza.com"
            className="flex w-full items-center gap-2.5 rounded-2xl border border-slate-200 bg-slate-50 px-3 py-2 text-left text-xs transition hover:border-slate-300 hover:bg-slate-100 dark:border-slate-800 dark:bg-slate-950/60 dark:hover:bg-slate-800"
          >
            <UserCircle2 className="h-7 w-7 shrink-0 text-slate-400" />
            <div className="min-w-0 flex-1">
              <p className="truncate font-semibold text-slate-800 dark:text-slate-200">
                Cuenta dtvurquiza.com
              </p>
              <p className="truncate text-[10px] text-slate-500 dark:text-slate-400">
                Opcional · Vincular equipo
              </p>
            </div>
          </button>
        )}

        <button
          type="button"
          onClick={onOpenPrivacy}
          title="Ver compromiso de privacidad local y licencia GNU GPLv3"
          className="flex w-full items-center justify-center gap-1.5 rounded-xl border border-slate-200 bg-slate-50/90 px-2.5 py-1.5 text-[11px] font-semibold text-slate-600 transition hover:border-emerald-300 hover:text-emerald-700 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300 dark:hover:border-emerald-500/40 dark:hover:text-emerald-300"
        >
          <Lock className="h-3 w-3 shrink-0 text-emerald-600 dark:text-emerald-400" />
          <span>100 % Privado · Local</span>
        </button>

        <button
          type="button"
          onClick={onOpenSupport}
          className="flex w-full items-center justify-center gap-2 rounded-xl bg-blue-600 px-3.5 py-2.5 text-xs font-bold text-white shadow-sm transition hover:bg-blue-500 active:scale-[0.99]"
        >
          <Headphones className="h-4 w-4 shrink-0" />
          <span>Soporte Taller DTV</span>
        </button>
      </div>
    </aside>
  );
}
