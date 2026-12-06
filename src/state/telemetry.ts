import { useSyncExternalStore } from "react";
import type { SystemMetrics } from "../types";

/**
 * Telemetría de CPU/RAM fuera del estado raíz de React: una lectura nueva solo re-renderiza
 * a los componentes suscritos (`useMetrics`), no a toda la aplicación.
 */
const EMPTY_METRICS: SystemMetrics = {
  cpuPercent: 0,
  ramUsedGb: 0,
  ramTotalGb: 0,
  diskUsedGb: 0,
  diskTotalGb: 0,
  diskFreeGb: 0,
  volumes: [],
  smartSummaryLevel: "emerald",
  smartSummaryText: "Pendiente de lectura S.M.A.R.T.",
  uptimeLabel: "Calculando...",
  osName: "Cargando...",
};

let snapshot: SystemMetrics = EMPTY_METRICS;
const listeners = new Set<() => void>();

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/** Lectura puntual (no reactiva) de la última telemetría conocida. */
export function getMetricsSnapshot(): SystemMetrics {
  return snapshot;
}

/** Actualiza la telemetría y notifica solo a los suscriptores. */
export function setMetrics(next: SystemMetrics | ((prev: SystemMetrics) => SystemMetrics)): void {
  snapshot = typeof next === "function" ? next(snapshot) : next;
  listeners.forEach((l) => l());
}

/** Hook reactivo para vistas que muestran CPU/RAM en vivo. */
export function useMetrics(): SystemMetrics {
  return useSyncExternalStore(subscribe, getMetricsSnapshot);
}
