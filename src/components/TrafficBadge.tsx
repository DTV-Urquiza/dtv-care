import type { HealthLevel } from "../types";

interface TrafficBadgeProps {
  level: HealthLevel;
  label?: string;
  pulse?: boolean;
}

const STYLES: Record<
  HealthLevel,
  { badge: string; dot: string; ring: string; defaultLabel: string }
> = {
  emerald: {
    badge:
      "border-emerald-500/30 bg-emerald-500/12 text-emerald-700 dark:border-emerald-400/25 dark:bg-emerald-500/15 dark:text-emerald-300",
    dot: "bg-emerald-500",
    ring: "ring-2 ring-emerald-500/25",
    defaultLabel: "Correcto",
  },
  amber: {
    badge:
      "border-amber-500/35 bg-amber-500/12 text-amber-800 dark:border-amber-400/25 dark:bg-amber-500/15 dark:text-amber-300",
    dot: "bg-amber-500",
    ring: "ring-2 ring-amber-500/25",
    defaultLabel: "Atención",
  },
  rose: {
    badge:
      "border-rose-500/35 bg-rose-500/12 text-rose-700 dark:border-rose-400/25 dark:bg-rose-500/15 dark:text-rose-300",
    dot: "bg-rose-500",
    ring: "ring-2 ring-rose-500/25",
    defaultLabel: "Crítico",
  },
};

/** Insignia de semáforo (Verde / Ámbar / Rojo) compartida por las vistas. */
export function TrafficBadge({ level, label, pulse = false }: TrafficBadgeProps) {
  const cfg = STYLES[level];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold tracking-tight ${cfg.badge}`}
    >
      <span
        className={`h-2 w-2 rounded-full ${cfg.dot} ${cfg.ring} ${
          pulse ? "animate-pulse" : ""
        }`}
      />
      {label ?? cfg.defaultLabel}
    </span>
  );
}
