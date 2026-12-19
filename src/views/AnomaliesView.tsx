import { useCallback, useEffect, useState } from "react";
import {
  Check,
  ChevronDown,
  LoaderCircle,
  Radar,
  RefreshCw,
  ShieldAlert,
} from "lucide-react";

import { ViewHeader } from "../components/layout/ViewHeader";
import { Badge, type BadgeTone } from "../components/ui/Badge";
import { EmptyState } from "../components/ui/EmptyState";
import { Toast, useToast } from "../components/ui/Toast";
import { useAnomalies } from "../hooks/useAnomalies";
import {
  episodeDurationLabel,
  fmtNum,
  kindLabel,
  severityLabel,
  smartTime,
} from "../lib/format";
import { api, errorMessage, onAnomaly } from "../lib/ipc";
import type { AlertSuppression, Anomaly, AnomalyContext, Settings } from "../lib/types";

const KIND_FILTERS = [
  { value: "all", label: "Todas" },
  { value: "ssd_latency", label: "SSD" },
  { value: "cpu_sustained", label: "CPU" },
  { value: "ram_pressure", label: "RAM" },
  { value: "thermal", label: "Térmica" },
  { value: "fan_load", label: "Ventilador" },
  { value: "cpu_throttle", label: "CPU limitada" },
];

const SEVERITY_FILTERS = [
  { value: "all", label: "Todas" },
  { value: "warning", label: "Advertencia" },
  { value: "critical", label: "Crítico" },
];

function Segmented({
  options,
  value,
  onChange,
  ariaLabel,
}: {
  options: { value: string; label: string }[];
  value: string;
  onChange: (value: string) => void;
  ariaLabel: string;
}) {
  return (
    <div
      className="flex items-center rounded-md border border-line p-0.5"
      role="group"
      aria-label={ariaLabel}
    >
      {options.map((option) => (
        <button
          key={option.value}
          type="button"
          onClick={() => onChange(option.value)}
          aria-pressed={value === option.value}
          className={`h-6 rounded px-2.5 text-[11px] transition-colors ${
            value === option.value
              ? "bg-white/[0.07] font-medium text-ink"
              : "text-muted hover:text-ink"
          }`}
        >
          {option.label}
        </button>
      ))}
    </div>
  );
}

function AnomalyDetails({
  anomaly,
  suppression,
  onFeedback,
  feedbackBusy,
}: {
  anomaly: Anomaly;
  suppression: AlertSuppression | undefined;
  onFeedback: (anomaly: Anomaly, verdict: "benign" | "suspicious") => void;
  feedbackBusy: boolean;
}) {
  const context: AnomalyContext = anomaly.context ?? {};
  const chips: { label: string; value: string }[] = [
    { label: "CPU", value: context.cpuPct != null ? `${context.cpuPct.toFixed(1)} %` : "—" },
    { label: "RAM", value: context.ramPct != null ? `${context.ramPct.toFixed(1)} %` : "—" },
    {
      label: "Latencia disco",
      value:
        context.diskLatencyMs != null ? `${context.diskLatencyMs.toFixed(1)} ms` : "—",
    },
    { label: "Cola de disco", value: fmtNum(context.diskQueueLength, 2) },
    {
      label: "Lectura / Escritura",
      value: `${fmtNum(context.diskReadMbS, 2)} / ${fmtNum(context.diskWriteMbS, 2)} MB/s`,
    },
    {
      label: "Disco activo",
      value: context.diskBusyPct != null ? `${context.diskBusyPct.toFixed(0)} %` : "—",
    },
    {
      label: "Temp CPU / SSD",
      value:
        context.cpuTempC != null || context.ssdTempC != null
          ? `${fmtNum(context.cpuTempC, 1)} / ${fmtNum(context.ssdTempC, 1)} °C`
          : "—",
    },
    { label: "Pico", value: smartTime(anomaly.peakAt) },
  ];
  if (context.fanRpm != null) {
    chips.push({ label: "Ventilador", value: `${Math.round(context.fanRpm)} rpm` });
  }

  const processes = context.topProcesses ?? (context.topProcess ? [context.topProcess] : []);

  return (
    <div className="border-t border-line-soft bg-bg/40 px-4 py-3.5 pl-[35px]">
      <div className="grid grid-cols-4 gap-x-4 gap-y-2.5">
        {chips.map((chip) => (
          <div key={chip.label} className="min-w-0">
            <div className="label">{chip.label}</div>
            <div className="num mt-0.5 truncate text-[11.5px] text-zinc-200">{chip.value}</div>
          </div>
        ))}
      </div>
      {processes.length > 0 ? (
        <div className="mt-3">
          <div className="label mb-1.5">Procesos involucrados</div>
          <div className="flex flex-col gap-1">
            {processes.map((process) => (
              <div
                key={`${process.pid}-${process.name}`}
                className="num flex flex-wrap items-center gap-x-3 text-[11px] text-zinc-300"
              >
                <span className="font-sans font-medium text-zinc-100">{process.name}</span>
                <span className="text-faint">PID {process.pid}</span>
                <span>CPU {process.cpuPct.toFixed(1)} %</span>
                <span>RAM {process.ramMb.toFixed(1)} MB</span>
                <span>
                  L/E {process.diskReadMbS.toFixed(2)}/{process.diskWriteMbS.toFixed(2)} MB/s
                </span>
              </div>
            ))}
          </div>
        </div>
      ) : null}
      {suppression ? (
        <div className="mt-3 flex items-start gap-2 rounded-md border border-line-soft bg-white/[0.015] px-3 py-2 text-[11.5px] leading-relaxed text-muted">
          <span className="mt-[6px] h-1.5 w-1.5 shrink-0 rounded-full bg-healthy" />
          <span>
            Supresión por aprendizaje: no se envió alerta a Hermes. {suppression.reason} ·{" "}
            {smartTime(suppression.createdAt)}
          </span>
        </div>
      ) : null}
      <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-line-soft pt-3">
        <span className="label">¿Es una falsa alarma?</span>
        <button
          type="button"
          disabled={feedbackBusy}
          onClick={() => onFeedback(anomaly, "benign")}
          className="inline-flex h-7 items-center gap-1.5 rounded-md border border-healthy/30 bg-healthy/10 px-2.5 text-[11.5px] font-medium text-healthy transition-colors hover:bg-healthy/20 disabled:opacity-40"
        >
          {feedbackBusy ? (
            <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
          ) : (
            <Check className="h-3.5 w-3.5" />
          )}
          Es normal
        </button>
        <button
          type="button"
          disabled={feedbackBusy}
          onClick={() => onFeedback(anomaly, "suspicious")}
          className="inline-flex h-7 items-center gap-1.5 rounded-md border border-warning/30 bg-warning/10 px-2.5 text-[11.5px] font-medium text-warning transition-colors hover:bg-warning/20 disabled:opacity-40"
        >
          <ShieldAlert className="h-3.5 w-3.5" />
          Sospechosa
        </button>
        <span className="text-[10.5px] text-faint">
          Normal aprende a suprimir las próximas iguales; sospechosa anula una regla benigna previa.
        </span>
      </div>
    </div>
  );
}

function AnomalyRow({
  anomaly,
  suppression,
  expanded,
  onToggle,
  onFeedback,
  feedbackBusy,
}: {
  anomaly: Anomaly;
  suppression: AlertSuppression | undefined;
  expanded: boolean;
  onToggle: () => void;
  onFeedback: (anomaly: Anomaly, verdict: "benign" | "suspicious") => void;
  feedbackBusy: boolean;
}) {
  const critical = anomaly.severity === "critical";
  const ongoing = anomaly.endedAt == null;
  const tone: BadgeTone = critical ? "critical" : "warning";
  const digits = anomaly.unit === "ms" ? 0 : 1;

  return (
    <div className="border-t border-line-soft first:border-t-0">
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={expanded}
        className="flex w-full items-start gap-3 px-4 py-3 text-left transition-colors hover:bg-white/[0.02]"
      >
        <span
          className={`mt-[5px] h-1.5 w-1.5 shrink-0 rounded-full ${
            critical ? "bg-critical" : "bg-warning"
          }`}
        />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span className="num text-[11.5px] text-muted">{smartTime(anomaly.startedAt)}</span>
            <Badge tone={tone} dot>
              {kindLabel(anomaly.kind)}
            </Badge>
            <Badge tone={tone}>{severityLabel(anomaly.severity)}</Badge>
            {ongoing ? <Badge tone="warning">en curso</Badge> : null}
            {suppression ? <Badge tone="neutral">suprimida</Badge> : null}
            {anomaly.topProcessName ? (
              <span className="num text-[10.5px] text-faint">top: {anomaly.topProcessName}</span>
            ) : null}
          </div>
          <div className="mt-1 text-[12.5px] leading-snug text-zinc-100">{anomaly.message}</div>
          <div className="num mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[10.5px] text-faint">
            <span>
              valor {fmtNum(anomaly.value, digits)} {anomaly.unit}
            </span>
            <span>
              umbral {fmtNum(anomaly.threshold, digits)} {anomaly.unit}
            </span>
            <span>{fmtNum(anomaly.score, 2)}× umbral</span>
            <span>
              duración {episodeDurationLabel(anomaly.startedAt, anomaly.endedAt, anomaly.peakAt)}
            </span>
          </div>
        </div>
        <ChevronDown
          className={`mt-0.5 h-3.5 w-3.5 shrink-0 text-faint transition-transform ${
            expanded ? "rotate-180" : ""
          }`}
        />
      </button>
      {expanded ? (
        <AnomalyDetails
          anomaly={anomaly}
          suppression={suppression}
          onFeedback={onFeedback}
          feedbackBusy={feedbackBusy}
        />
      ) : null}
    </div>
  );
}

export function AnomaliesView({ settings }: { settings: Settings }) {
  const [kind, setKind] = useState("all");
  const [severity, setSeverity] = useState("all");
  const [expandedId, setExpandedId] = useState<number | null>(null);
  const [suppressions, setSuppressions] = useState<Map<number, AlertSuppression>>(new Map());
  const [feedbackBusyId, setFeedbackBusyId] = useState<number | null>(null);
  const { items, loading, error, reload } = useAnomalies(kind, severity);
  const { toast, showToast, dismiss } = useToast();

  const refreshSuppressions = useCallback(() => {
    api
      .listSuppressions(1000)
      .then((list) => {
        setSuppressions(new Map(list.map((item) => [item.anomalyId, item])));
      })
      .catch(() => {
        /* the badge simply stays hidden if the lookup fails */
      });
  }, []);

  useEffect(() => {
    refreshSuppressions();
    const timer = window.setInterval(refreshSuppressions, 15_000);
    window.addEventListener("focus", refreshSuppressions);
    let disposed = false;
    let unlisten: (() => void) | undefined;
    // The suppression row is written right after the anomaly event in the
    // collector writer, so refresh shortly after a new episode appears.
    void onAnomaly((change) => {
      if (change.action === "created") {
        window.setTimeout(refreshSuppressions, 1200);
      }
    }).then((fn) => {
      if (disposed) fn();
      else unlisten = fn;
    });
    return () => {
      disposed = true;
      unlisten?.();
      window.clearInterval(timer);
      window.removeEventListener("focus", refreshSuppressions);
    };
  }, [refreshSuppressions]);

  const handleFeedback = async (anomaly: Anomaly, verdict: "benign" | "suspicious") => {
    setFeedbackBusyId(anomaly.id);
    try {
      const reason =
        verdict === "benign"
          ? "Marcada como normal por el usuario"
          : "Marcada como sospechosa por el usuario";
      const rule = await api.recordFeedback(anomaly.id, verdict, reason);
      if (verdict === "benign") {
        showToast(
          `Aprendido: ${kindLabel(rule.kind)} en ${rule.processName}. ` +
            (rule.autoSuppress
              ? "Las próximas alertas iguales se suprimirán."
              : "Hace falta otra confirmación para suprimir automáticamente."),
          "success",
        );
      } else {
        showToast(
          `Marcada como sospechosa: ${rule.processName}. Las próximas alertas iguales te seguirán avisando.`,
          "info",
        );
      }
      refreshSuppressions();
      reload();
    } catch (err) {
      showToast(`No se pudo registrar el feedback: ${errorMessage(err)}`, "error");
    } finally {
      setFeedbackBusyId(null);
    }
  };

  return (
    <div>
      <ViewHeader
        title="Anomalías"
        subtitle="Feed cronológico de micro-anomalías detectadas en tiempo real"
        actions={
          <div className="flex items-center gap-2">
            <span className="num text-[11px] text-faint">
              {items.length} evento{items.length === 1 ? "" : "s"}
            </span>
            <button
              type="button"
              onClick={() => {
                reload();
                refreshSuppressions();
              }}
              title="Actualizar"
              aria-label="Actualizar feed de anomalías"
              className="inline-flex h-7 w-7 items-center justify-center rounded-md border border-line bg-white/[0.02] text-muted transition-colors hover:bg-white/[0.05] hover:text-ink"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            </button>
          </div>
        }
      />

      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <span className="label">Tipo</span>
          <Segmented
            options={KIND_FILTERS}
            value={kind}
            onChange={setKind}
            ariaLabel="Filtrar por tipo de anomalía"
          />
        </div>
        <div className="flex items-center gap-2.5">
          <span className="label">Severidad</span>
          <Segmented
            options={SEVERITY_FILTERS}
            value={severity}
            onChange={setSeverity}
            ariaLabel="Filtrar por severidad"
          />
        </div>
      </div>

      <div className="panel mb-4 flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5 text-[11.5px]">
        <span className="label">Reglas activas</span>
        <span className="num text-muted">
          SSD &gt; {settings.ssdLatencyMs} ms con &lt; {settings.ssdThroughputCeilingMbS} MB/s
        </span>
        <span className="text-faint">·</span>
        <span className="num text-muted">
          CPU &gt; {settings.cpuSustainedPct} % por más de {settings.cpuSustainedSeconds} s
        </span>
        <span className="text-faint">·</span>
        <span className="num text-muted">RAM &gt; {settings.ramPressurePct} %</span>
        <span className="text-faint">·</span>
        <span className="num text-muted">Térmica &gt; {settings.thermalLimitC} °C</span>
        <span className="text-faint">·</span>
        <span className="num text-muted">
          Ventilador: CPU &gt; {settings.fanLoadCpuPct} % en {settings.fanLoadWindowSeconds} s
        </span>
        <span className="text-faint">·</span>
        <span className="num text-muted">
          CPU limitada &lt; {settings.cpuThrottleMaxMhz} MHz con carga &gt; {settings.cpuThrottleLoadPct} % en{" "}
          {settings.cpuThrottleSeconds} s
        </span>
      </div>

      {error ? (
        <div className="panel border-critical/30 px-4 py-5 text-[12.5px] text-critical">
          No se pudieron cargar las anomalías: {error}
        </div>
      ) : loading && items.length === 0 ? (
        <div className="panel flex items-center justify-center gap-2.5 py-16 text-[12.5px] text-muted">
          <LoaderCircle className="h-4 w-4 animate-spin text-faint" />
          Cargando anomalías…
        </div>
      ) : items.length === 0 ? (
        <EmptyState
          icon={Radar}
          title="Sin anomalías para estos filtros"
          description="Cuando una regla se cumple, el episodio aparece acá con su pico, la duración y los procesos involucrados. Las anomalías en curso se actualizan en vivo."
        />
      ) : (
        <div className="panel overflow-hidden">
          {items.map((anomaly) => (
            <AnomalyRow
              key={anomaly.id}
              anomaly={anomaly}
              suppression={suppressions.get(anomaly.id)}
              expanded={expandedId === anomaly.id}
              onToggle={() => setExpandedId((current) => (current === anomaly.id ? null : anomaly.id))}
              onFeedback={(target, verdict) => void handleFeedback(target, verdict)}
              feedbackBusy={feedbackBusyId === anomaly.id}
            />
          ))}
        </div>
      )}

      <Toast toast={toast} onDismiss={dismiss} />
    </div>
  );
}
