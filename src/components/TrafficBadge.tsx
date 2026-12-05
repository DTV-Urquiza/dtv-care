import type { HealthLevel } from "../types";

interface TrafficBadgeProps {
  level: HealthLevel;
  label?: string;
}

const STYLES: Record<
  HealthLevel,
  { badge: string; dot: string; defaultLabel: string }
> = {
  emerald: {
    badge:
      "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
    dot: "bg-emerald-500",
    defaultLabel: "Correcto",
  },
  amber: {
    badge:
      "border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-300",
    dot: "bg-amber-500",
    defaultLabel: "Atención",
  },
  rose: {
    badge:
      "border-rose-500/35 bg-rose-500/10 text-rose-700 dark:text-rose-300",
    dot: "bg-rose-500",
    defaultLabel: "Crítico",
  },
};

/** Insignia de semáforo (Verde / Ámbar / Rojo) compartida por las vistas. */
export function TrafficBadge({ level, label }: TrafficBadgeProps) {
  const cfg = STYLES[level];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${cfg.badge}`}
    >
      <span className={`h-2 w-2 rounded-full ${cfg.dot}`} />
      {label ?? cfg.defaultLabel}
    </span>
  );
}
