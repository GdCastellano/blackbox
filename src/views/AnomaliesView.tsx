import { useCallback, useEffect, useState } from "react";
import {
  Check,
  ChevronDown,
  History,
  LoaderCircle,
  Radar,
  RefreshCw,
  Search,
  ShieldAlert,
  SlidersHorizontal,
} from "lucide-react";

import { ViewHeader } from "../components/layout/ViewHeader";
import { Badge, type BadgeTone } from "../components/ui/Badge";
import { HermesIcon } from "../components/ui/BrandLogos";
import { EmptyState } from "../components/ui/EmptyState";
import { Toast, useToast } from "../components/ui/Toast";
import { useAnomalies } from "../hooks/useAnomalies";
import {
  episodeDurationLabel,
  fmtNum,
  kindLabel,
  smartTime,
} from "../lib/format";
import { api, errorMessage, onAnomaly } from "../lib/ipc";
import type {
  AlertSuppression,
  Anomaly,
  AnomalyAnalysis,
  AnomalyContext,
  ProcessInspectionTarget,
  Settings,
} from "../lib/types";

function analysisVerdictMeta(verdict: string): { label: string; tone: BadgeTone } {
  switch (verdict) {
    case "benign":
      return { label: "Normal", tone: "healthy" };
    case "expected":
      return { label: "Esperada", tone: "healthy" };
    case "suspicious":
      return { label: "Sospechosa", tone: "warning" };
    case "malicious":
      return { label: "Maliciosa", tone: "critical" };
    default:
      return { label: "Info", tone: "neutral" };
  }
}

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
      className="flex flex-wrap items-center rounded-md border border-line p-0.5"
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
  analysis,
  onFeedback,
  feedbackBusy,
  onRequestAnalysis,
  analysisBusy,
  onInspectProcess,
  onJumpToTimeline,
}: {
  anomaly: Anomaly;
  suppression: AlertSuppression | undefined;
  analysis: AnomalyAnalysis | undefined;
  onFeedback: (anomaly: Anomaly, verdict: "benign" | "suspicious") => void;
  feedbackBusy: boolean;
  onRequestAnalysis: (anomaly: Anomaly) => void;
  analysisBusy: boolean;
  onInspectProcess: (target: ProcessInspectionTarget) => void;
  onJumpToTimeline: (ts: number) => void;
}) {
  const context: AnomalyContext = anomaly.context ?? {};
  const chips: { label: string; value: string }[] = [
    { label: "CPU", value: context.cpuPct != null ? `${context.cpuPct.toFixed(1)} %` : "—" },
    { label: "RAM", value: context.ramPct != null ? `${context.ramPct.toFixed(1)} %` : "—" },
    {
      label: "Latencia disco",
      value: context.diskLatencyMs != null ? `${context.diskLatencyMs.toFixed(1)} ms` : "—",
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
      {analysis ? (
        <div className="mb-3 rounded-lg border border-healthy/25 bg-healthy/[0.04] px-3.5 py-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <HermesIcon size={18} />
              <span className="label text-zinc-200">Opinión de Hermes</span>
              <Badge tone={analysisVerdictMeta(analysis.verdict).tone}>
                {analysisVerdictMeta(analysis.verdict).label}
              </Badge>
              {analysis.confidence != null ? (
                <span className="num text-[10.5px] text-faint">
                  {Math.round(analysis.confidence * 100)}% conf.
                </span>
              ) : null}
            </div>
            <span className="num text-[10.5px] text-faint">{smartTime(analysis.updatedAt)}</span>
          </div>
          <p className="mt-2 text-[12px] leading-relaxed text-zinc-100">{analysis.summary}</p>
          {analysis.rootCause || analysis.recommendation ? (
            <dl className="mt-2 grid grid-cols-1 gap-2 border-t border-line-soft/70 pt-2 text-[11.5px] sm:grid-cols-2">
              {analysis.rootCause ? (
                <div>
                  <dt className="label">Causa probable</dt>
                  <dd className="mt-0.5 text-muted">{analysis.rootCause}</dd>
                </div>
              ) : null}
              {analysis.recommendation ? (
                <div>
                  <dt className="label">Recomendación</dt>
                  <dd className="mt-0.5 text-zinc-200">{analysis.recommendation}</dd>
                </div>
              ) : null}
            </dl>
          ) : null}
        </div>
      ) : null}

      {anomaly.message ? (
        <p className="mb-3 text-[12px] leading-snug text-zinc-200">{anomaly.message}</p>
      ) : null}

      <div className="grid grid-cols-2 gap-x-4 gap-y-2.5 sm:grid-cols-4">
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
              <button
                key={`${process.pid}-${process.name}`}
                type="button"
                onClick={() => onInspectProcess({ pid: process.pid, name: process.name })}
                className="group num flex flex-wrap items-center gap-x-3 rounded px-1.5 py-0.5 text-left text-[11px] text-zinc-300 transition-colors hover:bg-white/[0.04]"
              >
                <span className="font-sans font-medium text-zinc-100 group-hover:text-healthy">
                  {process.name}
                </span>
                <span className="text-faint">PID {process.pid}</span>
                <span>CPU {process.cpuPct.toFixed(1)}%</span>
                <span>RAM {process.ramMb.toFixed(1)} MB</span>
                <span>
                  L/E {process.diskReadMbS.toFixed(2)}/{process.diskWriteMbS.toFixed(2)} MB/s
                </span>
                <Search className="h-3 w-3 text-faint opacity-0 transition-opacity group-hover:opacity-100" />
              </button>
            ))}
          </div>
        </div>
      ) : null}

      {suppression ? (
        <div className="mt-3 flex items-start gap-2 rounded-md border border-line-soft bg-white/[0.015] px-3 py-2 text-[11.5px] leading-relaxed text-muted">
          <span className="mt-[6px] h-1.5 w-1.5 shrink-0 rounded-full bg-healthy" />
          <span>
            Suprimida por aprendizaje ({smartTime(suppression.createdAt)}): {suppression.reason}
          </span>
        </div>
      ) : null}

      <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-line-soft pt-3">
        <span className="label">Feedback</span>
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
        <button
          type="button"
          disabled={analysisBusy}
          onClick={() => onRequestAnalysis(anomaly)}
          className="ml-auto inline-flex h-7 items-center gap-1.5 rounded-md border border-healthy/30 bg-healthy/10 px-2.5 text-[11.5px] font-medium text-healthy transition-colors hover:bg-healthy/20 disabled:opacity-40"
        >
          {analysisBusy ? (
            <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
          ) : (
            <HermesIcon size={14} />
          )}
          {analysis ? "Re-analizar con Hermes" : "Analizar con Hermes"}
        </button>
        <button
          type="button"
          onClick={() => onJumpToTimeline(anomaly.peakAt)}
          className="inline-flex h-7 items-center gap-1.5 rounded-md border border-line bg-white/[0.02] px-2.5 text-[11.5px] text-zinc-200 transition-colors hover:bg-white/[0.06]"
        >
          <History className="h-3.5 w-3.5 text-faint" />
          Ver en línea de tiempo
        </button>
      </div>
    </div>
  );
}

function AnomalyRow({
  anomaly,
  suppression,
  analysis,
  expanded,
  onToggle,
  onFeedback,
  feedbackBusy,
  onRequestAnalysis,
  analysisBusy,
  onInspectProcess,
  onJumpToTimeline,
}: {
  anomaly: Anomaly;
  suppression: AlertSuppression | undefined;
  analysis: AnomalyAnalysis | undefined;
  expanded: boolean;
  onToggle: () => void;
  onFeedback: (anomaly: Anomaly, verdict: "benign" | "suspicious") => void;
  feedbackBusy: boolean;
  onRequestAnalysis: (anomaly: Anomaly) => void;
  analysisBusy: boolean;
  onInspectProcess: (target: ProcessInspectionTarget) => void;
  onJumpToTimeline: (ts: number) => void;
}) {
  const critical = anomaly.severity === "critical";
  const ongoing = anomaly.endedAt == null;
  const tone: BadgeTone = critical ? "critical" : "warning";
  const digits = anomaly.unit === "ms" || anomaly.unit === "MHz" ? 0 : 1;

  return (
    <div className="border-t border-line-soft first:border-t-0">
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={expanded}
        className="flex w-full items-center gap-3 px-4 py-2.5 text-left transition-colors hover:bg-white/[0.02]"
      >
        <span
          className={`h-1.5 w-1.5 shrink-0 rounded-full ${
            critical ? "bg-critical" : "bg-warning"
          }`}
        />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <Badge tone={tone}>{kindLabel(anomaly.kind)}</Badge>
            {anomaly.topProcessName ? (
              <span className="truncate text-[12.5px] font-medium text-ink">
                {anomaly.topProcessName}
              </span>
            ) : (
              <span className="truncate text-[12.5px] text-zinc-200">{anomaly.message}</span>
            )}
            {ongoing ? <Badge tone="warning">en curso</Badge> : null}
            {suppression ? <Badge tone="neutral">suprimida</Badge> : null}
            {analysis ? (
              <Badge tone={analysisVerdictMeta(analysis.verdict).tone}>
                <HermesIcon size={12} />
                Hermes · {analysisVerdictMeta(analysis.verdict).label}
              </Badge>
            ) : null}
          </div>
          <div className="num mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-muted">
            <span className="text-zinc-200">
              {fmtNum(anomaly.value, digits)} {anomaly.unit}
            </span>
            <span className="text-faint">
              umbral {fmtNum(anomaly.threshold, digits)} {anomaly.unit} ({fmtNum(anomaly.score, 2)}×)
            </span>
            <span className="text-faint">
              {episodeDurationLabel(anomaly.startedAt, anomaly.endedAt, anomaly.peakAt)}
            </span>
          </div>
        </div>
        <span className="num shrink-0 text-[11px] text-faint">{smartTime(anomaly.startedAt)}</span>
        <ChevronDown
          className={`h-3.5 w-3.5 shrink-0 text-faint transition-transform ${
            expanded ? "rotate-180" : ""
          }`}
        />
      </button>
      {expanded ? (
        <AnomalyDetails
          anomaly={anomaly}
          suppression={suppression}
          analysis={analysis}
          onFeedback={onFeedback}
          feedbackBusy={feedbackBusy}
          onRequestAnalysis={onRequestAnalysis}
          analysisBusy={analysisBusy}
          onInspectProcess={onInspectProcess}
          onJumpToTimeline={onJumpToTimeline}
        />
      ) : null}
    </div>
  );
}

export function AnomaliesView({
  settings,
  onInspectProcess,
  onJumpToTimeline,
}: {
  settings: Settings;
  onInspectProcess: (target: ProcessInspectionTarget) => void;
  onJumpToTimeline: (ts: number) => void;
}) {
  const [kind, setKind] = useState("all");
  const [severity, setSeverity] = useState("all");
  const [showRules, setShowRules] = useState(false);
  const [expandedId, setExpandedId] = useState<number | null>(null);
  const [suppressions, setSuppressions] = useState<Map<number, AlertSuppression>>(new Map());
  const [analyses, setAnalyses] = useState<Map<number, AnomalyAnalysis>>(new Map());
  const [feedbackBusyId, setFeedbackBusyId] = useState<number | null>(null);
  const [analysisBusyId, setAnalysisBusyId] = useState<number | null>(null);
  const { items, loading, error, reload } = useAnomalies(kind, severity);
  const { toast, showToast, dismiss } = useToast();

  const refreshMeta = useCallback(() => {
    api
      .listSuppressions(1000)
      .then((list) => {
        setSuppressions(new Map(list.map((item) => [item.anomalyId, item])));
      })
      .catch(() => {
        /* keep badge hidden on lookup failure */
      });
    api
      .listAnomalyAnalyses(500)
      .then((list) => {
        setAnalyses(new Map(list.map((item) => [item.anomalyId, item])));
      })
      .catch(() => {
        /* analyses are optional */
      });
  }, []);

  useEffect(() => {
    refreshMeta();
    const timer = window.setInterval(refreshMeta, 10_000);
    window.addEventListener("focus", refreshMeta);
    let disposed = false;
    let unlisten: (() => void) | undefined;
    void onAnomaly((change) => {
      if (change.action === "created") {
        window.setTimeout(refreshMeta, 1200);
      }
    }).then((fn) => {
      if (disposed) fn();
      else unlisten = fn;
    });
    return () => {
      disposed = true;
      unlisten?.();
      window.clearInterval(timer);
      window.removeEventListener("focus", refreshMeta);
    };
  }, [refreshMeta]);

  const handleRequestAnalysis = async (anomaly: Anomaly) => {
    setAnalysisBusyId(anomaly.id);
    try {
      const result = await api.requestHermesAnalysis(anomaly.id);
      if (result.ok) {
        showToast(
          "Enviada a Hermes. Su diagnóstico aparecerá acá apenas termine la investigación.",
          "success",
        );
        window.setTimeout(refreshMeta, 4000);
        window.setTimeout(refreshMeta, 10000);
      } else {
        showToast(`Hermes no aceptó la solicitud: ${result.error ?? "error"}`, "error");
      }
    } catch (err) {
      showToast(`No se pudo contactar a Hermes: ${errorMessage(err)}`, "error");
    } finally {
      setAnalysisBusyId(null);
    }
  };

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
      refreshMeta();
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
        actions={
          <div className="flex items-center gap-2">
            <span className="num text-[11px] text-faint">
              {items.length} evento{items.length === 1 ? "" : "s"}
            </span>
            <button
              type="button"
              onClick={() => setShowRules((current) => !current)}
              aria-expanded={showRules}
              className={`inline-flex h-7 items-center gap-1.5 rounded-md border px-2.5 text-[11px] transition-colors ${
                showRules
                  ? "border-healthy/35 bg-healthy/10 text-healthy"
                  : "border-line bg-white/[0.02] text-muted hover:bg-white/[0.05] hover:text-ink"
              }`}
            >
              <SlidersHorizontal className="h-3 w-3" />
              Umbrales
            </button>
            <button
              type="button"
              onClick={() => {
                reload();
                refreshMeta();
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

      <div className="mb-3 flex flex-wrap items-center justify-between gap-2.5">
        <Segmented
          options={KIND_FILTERS}
          value={kind}
          onChange={setKind}
          ariaLabel="Filtrar por tipo de anomalía"
        />
        <Segmented
          options={SEVERITY_FILTERS}
          value={severity}
          onChange={setSeverity}
          ariaLabel="Filtrar por severidad"
        />
      </div>

      {showRules ? (
        <div className="panel mb-3 grid grid-cols-2 gap-x-4 gap-y-2 px-4 py-3 text-[11px] sm:grid-cols-3">
          <div>
            <span className="label">SSD</span>
            <div className="num mt-0.5 text-muted">
              &gt; {settings.ssdLatencyMs} ms (&lt; {settings.ssdThroughputCeilingMbS} MB/s)
            </div>
          </div>
          <div>
            <span className="label">CPU sostenida</span>
            <div className="num mt-0.5 text-muted">
              &gt; {settings.cpuSustainedPct}% por {settings.cpuSustainedSeconds} s
            </div>
          </div>
          <div>
            <span className="label">RAM / Térmica</span>
            <div className="num mt-0.5 text-muted">
              &gt; {settings.ramPressurePct}% · &gt; {settings.thermalLimitC} °C
            </div>
          </div>
          <div>
            <span className="label">Ventilador</span>
            <div className="num mt-0.5 text-muted">
              CPU &gt; {settings.fanLoadCpuPct}% en {settings.fanLoadWindowSeconds} s
            </div>
          </div>
          <div className="col-span-2">
            <span className="label">CPU limitada</span>
            <div className="num mt-0.5 text-muted">
              ≤ {settings.cpuThrottleMaxMhz} MHz con carga ≥ {settings.cpuThrottleLoadPct}% por{" "}
              {settings.cpuThrottleSeconds} s
            </div>
          </div>
        </div>
      ) : null}

      {error ? (
        <div className="panel border-critical/30 px-4 py-5 text-[12.5px] text-critical">
          No se pudieron cargar las anomalías: {error}
        </div>
      ) : loading && items.length === 0 ? (
        <div className="panel flex items-center justify-center gap-2.5 py-16 text-[12.5px] text-muted">
          <LoaderCircle className="h-4 w-4 animate-spin text-faint" />
          Cargando anomalías...
        </div>
      ) : items.length === 0 ? (
        <EmptyState
          icon={Radar}
          title="Sin anomalías para estos filtros"
          description="Cuando se supere un umbral, el episodio aparecerá acá con su pico, duración y proceso principal."
        />
      ) : (
        <div className="panel overflow-hidden">
          {items.map((anomaly) => (
            <AnomalyRow
              key={anomaly.id}
              anomaly={anomaly}
              suppression={suppressions.get(anomaly.id)}
              analysis={analyses.get(anomaly.id)}
              expanded={expandedId === anomaly.id}
              onToggle={() => setExpandedId((current) => (current === anomaly.id ? null : anomaly.id))}
              onFeedback={(target, verdict) => void handleFeedback(target, verdict)}
              feedbackBusy={feedbackBusyId === anomaly.id}
              onRequestAnalysis={(target) => void handleRequestAnalysis(target)}
              analysisBusy={analysisBusyId === anomaly.id}
              onInspectProcess={onInspectProcess}
              onJumpToTimeline={onJumpToTimeline}
            />
          ))}
        </div>
      )}

      <Toast toast={toast} onDismiss={dismiss} />
    </div>
  );
}
