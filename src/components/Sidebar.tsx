import type { ComponentType } from "react";
import {
  Archive,
  Headphones,
  History,
  Home,
  Lock,
  ScanSearch,
  Settings,
  Stethoscope,
} from "lucide-react";
import logoUrl from "../assets/logo.png";
import { BRANDING } from "../config/branding";
import type { HealthLevel, NavTab } from "../types";

interface SidebarProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  quarantineCount: number;
  smartAlertLevel: HealthLevel;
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

/** Sidebar fijo lateral con logo corporativo, pestañas, insignia local y botón de soporte técnico. */
export function Sidebar({
  activeTab,
  onSelectTab,
  quarantineCount,
  smartAlertLevel,
  onOpenSupport,
  onOpenPrivacy,
}: SidebarProps) {
  return (
    <aside className="flex w-64 shrink-0 flex-col border-r border-slate-200/90 bg-white dark:border-slate-800/80 dark:bg-slate-900/95">
      {/* Cabecera de marca desde branding.ts */}
      <div className="flex items-center gap-3 border-b border-slate-200/90 px-4 py-4 dark:border-slate-800/80">
        <img
          src={logoUrl}
          alt={BRANDING.company}
          className="h-11 w-11 shrink-0 rounded-xl border border-slate-200/80 bg-white object-contain p-0.5 shadow-sm dark:border-slate-700/70"
        />
        <div className="min-w-0">
          <h1 className="truncate text-base font-bold tracking-tight text-slate-900 dark:text-white">
            {BRANDING.appName}
          </h1>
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
                  ? "bg-emerald-500/15 text-emerald-700 shadow-xs ring-1 ring-emerald-500/35 dark:bg-emerald-500/18 dark:text-emerald-300"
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

              {item.id === "cuarentena" && quarantineCount > 0 && (
                <span className="rounded-full bg-amber-500/20 px-2 py-0.5 text-xs font-semibold text-amber-700 dark:text-amber-300">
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

      {/* Pie del sidebar con insignia de privacidad local y botón destacado de Soporte DTV Urquiza */}
      <div className="space-y-2.5 border-t border-slate-200/90 p-3 dark:border-slate-800/80">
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
          className="flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-emerald-600 to-emerald-500 px-3.5 py-3 text-sm font-semibold text-white shadow-md shadow-emerald-900/20 transition hover:from-emerald-500 hover:to-emerald-400 active:scale-[0.99]"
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
