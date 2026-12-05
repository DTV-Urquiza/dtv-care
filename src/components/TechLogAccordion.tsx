import { useState } from "react";
import { Check, ChevronDown, ChevronRight, Copy, Terminal } from "lucide-react";

interface TechLogAccordionProps {
  logs: string[];
  title?: string;
}

/** Acordeón oculto por defecto para mostrar la salida técnica cruda bajo demanda. */
export function TechLogAccordion({
  logs,
  title = "Ver detalles técnicos",
}: TechLogAccordionProps) {
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(logs.join("\n"));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Sin acceso al portapapeles en contextos restringidos
    }
  };

  return (
    <div className="rounded-xl border border-slate-200 bg-white/80 dark:border-slate-800 dark:bg-slate-900/60">
      <button
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        className="flex w-full items-center justify-between px-4 py-3 text-left text-xs font-medium text-slate-600 transition hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200"
      >
        <span className="inline-flex items-center gap-2">
          <Terminal className="h-4 w-4 text-slate-400" />
          <span>{title}</span>
          <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] text-slate-500 dark:bg-slate-800 dark:text-slate-400">
            {logs.length} líneas
          </span>
        </span>
        {open ? (
          <ChevronDown className="h-4 w-4 text-slate-400" />
        ) : (
          <ChevronRight className="h-4 w-4 text-slate-400" />
        )}
      </button>

      {open && (
        <div className="border-t border-slate-200 p-3 dark:border-slate-800">
          <div className="mb-2 flex items-center justify-between">
            <span className="text-[11px] text-slate-500 dark:text-slate-400">
              Registro de salida del motor nativo
            </span>
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1 rounded-md border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] font-medium text-slate-700 transition hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"
            >
              {copied ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-500" />
                  Copiado
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" />
                  Copiar log
                </>
              )}
            </button>
          </div>
          <pre className="max-h-52 overflow-auto rounded-lg bg-slate-950 p-3 font-mono text-xs leading-relaxed text-emerald-300/90">
            {logs.length > 0 ? logs.join("\n") : "(Sin registros disponibles todavía)"}
          </pre>
        </div>
      )}
    </div>
  );
}
