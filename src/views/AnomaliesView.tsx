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
  anomalyMessage,
  episodeDurationLabel,
  fmtNum,
  kindLabel,
  smartTime,
} from "../lib/format";
import { translate, useI18n, type Lang } from "../lib/i18n";
import { api, errorMessage, onAnomaly } from "../lib/ipc";
import type {
  AlertSuppression,
  Anomaly,
  AnomalyAnalysis,
  AnomalyContext,
  ProcessInspectionTarget,
  Settings,
} from "../lib/types";

function analysisVerdictMeta(
  verdict: string,
  lang: Lang,
): { label: string; tone: BadgeTone } {
  switch (verdict) {
    case "benign":
      return { label: translate(lang, "Normal"), tone: "healthy" };
    case "expected":
      return { label: translate(lang, "Esperada"), tone: "healthy" };
    case "suspicious":
      return { label: translate(lang, "Sospechosa"), tone: "warning" };
    case "malicious":
      return { label: translate(lang, "Maliciosa"), tone: "critical" };
    default:
      return { label: translate(lang, "Info"), tone: "neutral" };
  }
}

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
  const { t, lang } = useI18n();
  const context: AnomalyContext = anomaly.context ?? {};
  const chips: { label: string; value: string }[] = [
    { label: t("CPU"), value: context.cpuPct != null ? `${context.cpuPct.toFixed(1)} %` : "--" },
    { label: t("RAM"), value: context.ramPct != null ? `${context.ramPct.toFixed(1)} %` : "--" },
    {
      label: t("Latencia disco"),
      value: context.diskLatencyMs != null ? `${context.diskLatencyMs.toFixed(1)} ms` : "--",
    },
    { label: t("Cola de disco"), value: fmtNum(context.diskQueueLength, 2) },
    {
      label: t("Lectura / Escritura"),
      value: `${fmtNum(context.diskReadMbS, 2)} / ${fmtNum(context.diskWriteMbS, 2)} MB/s`,
    },
    {
      label: t("Disco activo"),
      value: context.diskBusyPct != null ? `${context.diskBusyPct.toFixed(0)} %` : "--",
    },
    {
      label: t("Temp CPU / SSD"),
      value:
        context.cpuTempC != null || context.ssdTempC != null
          ? `${fmtNum(context.cpuTempC, 1)} / ${fmtNum(context.ssdTempC, 1)} °C`
          : "--",
    },
    { label: t("Pico"), value: smartTime(anomaly.peakAt) },
  ];
  if (context.fanRpm != null) {
    chips.push({ label: t("Ventilador"), value: `${Math.round(context.fanRpm)} rpm` });
  }
  if (context.acOnline != null) {
    chips.push({ label: t("Energía"), value: context.acOnline ? t("AC") : t("Batería") });
  }

  const processes = context.topProcesses ?? (context.topProcess ? [context.topProcess] : []);

  return (
    <div className="border-t border-line-soft bg-bg/40 px-4 py-3.5 pl-[35px]">
      {analysis ? (
        <div className="mb-3 rounded-lg border border-healthy/25 bg-healthy/[0.04] px-3.5 py-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <HermesIcon size={18} />
              <span className="label text-zinc-200">{t("Opinión de Hermes")}</span>
              <Badge tone={analysisVerdictMeta(analysis.verdict, lang).tone}>
                {analysisVerdictMeta(analysis.verdict, lang).label}
              </Badge>
              {analysis.confidence != null ? (
                <span className="num text-[10.5px] text-faint">
                  {t("{pct}% conf.", { pct: Math.round(analysis.confidence * 100) })}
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
                  <dt className="label">{t("Causa probable")}</dt>
                  <dd className="mt-0.5 text-muted">{analysis.rootCause}</dd>
                </div>
              ) : null}
              {analysis.recommendation ? (
                <div>
                  <dt className="label">{t("Recomendación")}</dt>
                  <dd className="mt-0.5 text-zinc-200">{analysis.recommendation}</dd>
                </div>
              ) : null}
            </dl>
          ) : null}
        </div>
      ) : null}

      {anomaly.message ? (
        <p className="mb-3 text-[12px] leading-snug text-zinc-200">
          {anomalyMessage(anomaly.kind, anomaly.message, lang)}
        </p>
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
          <div className="label mb-1.5">{t("Procesos involucrados")}</div>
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
                  {t("L/E")} {process.diskReadMbS.toFixed(2)}/{process.diskWriteMbS.toFixed(2)} MB/s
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
            {t("Suprimida por aprendizaje ({time}): {reason}", {
              time: smartTime(suppression.createdAt),
              reason: suppression.reason,
            })}
          </span>
        </div>
      ) : null}

      <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-line-soft pt-3">
        <span className="label">{t("Feedback")}</span>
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
          {t("Es normal")}
        </button>
        <button
          type="button"
          disabled={feedbackBusy}
          onClick={() => onFeedback(anomaly, "suspicious")}
          className="inline-flex h-7 items-center gap-1.5 rounded-md border border-warning/30 bg-warning/10 px-2.5 text-[11.5px] font-medium text-warning transition-colors hover:bg-warning/20 disabled:opacity-40"
        >
          <ShieldAlert className="h-3.5 w-3.5" />
          {t("Sospechosa")}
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
          {analysis ? t("Re-analizar con Hermes") : t("Analizar con Hermes")}
        </button>
        <button
          type="button"
          onClick={() => onJumpToTimeline(anomaly.peakAt)}
          className="inline-flex h-7 items-center gap-1.5 rounded-md border border-line bg-white/[0.02] px-2.5 text-[11.5px] text-zinc-200 transition-colors hover:bg-white/[0.06]"
        >
          <History className="h-3.5 w-3.5 text-faint" />
          {t("Ver en línea de tiempo")}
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
  const { t, lang } = useI18n();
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
            <Badge tone={tone}>{kindLabel(anomaly.kind, lang)}</Badge>
            {anomaly.topProcessName ? (
              <span className="truncate text-[12.5px] font-medium text-ink">
                {anomaly.topProcessName}
              </span>
            ) : (
              <span className="truncate text-[12.5px] text-zinc-200">
                {anomalyMessage(anomaly.kind, anomaly.message, lang)}
              </span>
            )}
            {ongoing ? <Badge tone="warning">{t("en curso")}</Badge> : null}
            {suppression ? <Badge tone="neutral">{t("suprimida")}</Badge> : null}
            {analysis ? (
              <Badge tone={analysisVerdictMeta(analysis.verdict, lang).tone}>
                <HermesIcon size={12} />
                Hermes · {analysisVerdictMeta(analysis.verdict, lang).label}
              </Badge>
            ) : null}
          </div>
          <div className="num mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-muted">
            <span className="text-zinc-200">
              {fmtNum(anomaly.value, digits)} {anomaly.unit}
            </span>
            <span className="text-faint">
              {t("umbral {value} {unit} ({score}×)", {
                value: fmtNum(anomaly.threshold, digits),
                unit: anomaly.unit,
                score: fmtNum(anomaly.score, 2),
              })}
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
  const { t, lang } = useI18n();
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
  const kindFilters = [
    { value: "all", label: t("Todas") },
    { value: "ssd_latency", label: t("SSD") },
    { value: "cpu_sustained", label: t("CPU") },
    { value: "ram_pressure", label: t("RAM") },
    { value: "thermal", label: t("Térmica") },
    { value: "fan_load", label: t("Ventilador") },
    { value: "cpu_throttle", label: t("CPU limitada") },
    { value: "crypto_mining", label: t("Minería") },
  ];
  const severityFilters = [
    { value: "all", label: t("Todas") },
    { value: "warning", label: t("Advertencia") },
    { value: "critical", label: t("Crítico") },
  ];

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
          t("Enviada a Hermes. Su diagnóstico aparecerá acá apenas termine la investigación."),
          "success",
        );
        window.setTimeout(refreshMeta, 4000);
        window.setTimeout(refreshMeta, 10000);
      } else {
        showToast(
          t("Hermes no aceptó la solicitud: {error}", {
            error: result.error ?? t("error"),
          }),
          "error",
        );
      }
    } catch (err) {
      showToast(t("No se pudo contactar a Hermes: {error}", { error: errorMessage(err) }), "error");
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
          t("Aprendido: {kind} en {process}. {next}", {
            kind: kindLabel(rule.kind, lang),
            process: rule.processName,
            next: rule.autoSuppress
              ? t("Las próximas alertas iguales se suprimirán.")
              : t("Hace falta otra confirmación para suprimir automáticamente."),
          }),
          "success",
        );
      } else {
        showToast(
          t("Marcada como sospechosa: {process}. Las próximas alertas iguales te seguirán avisando.", {
            process: rule.processName,
          }),
          "info",
        );
      }
      refreshMeta();
      reload();
    } catch (err) {
      showToast(t("No se pudo registrar el feedback: {error}", { error: errorMessage(err) }), "error");
    } finally {
      setFeedbackBusyId(null);
    }
  };

  return (
    <div>
      <ViewHeader
        title={t("Anomalías")}
        actions={
          <div className="flex items-center gap-2">
            <span className="num text-[11px] text-faint">
              {items.length === 1 ? t("1 evento") : t("{n} eventos", { n: items.length })}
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
              {t("Umbrales")}
            </button>
            <button
              type="button"
              onClick={() => {
                reload();
                refreshMeta();
              }}
              title={t("Actualizar")}
              aria-label={t("Actualizar feed de anomalías")}
              className="inline-flex h-7 w-7 items-center justify-center rounded-md border border-line bg-white/[0.02] text-muted transition-colors hover:bg-white/[0.05] hover:text-ink"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            </button>
          </div>
        }
      />

      <div className="mb-3 flex flex-wrap items-center justify-between gap-2.5">
        <Segmented
          options={kindFilters}
          value={kind}
          onChange={setKind}
          ariaLabel={t("Filtrar por tipo de anomalía")}
        />
        <Segmented
          options={severityFilters}
          value={severity}
          onChange={setSeverity}
          ariaLabel={t("Filtrar por severidad")}
        />
      </div>

      {showRules ? (
        <div className="panel mb-3 grid grid-cols-2 gap-x-4 gap-y-2 px-4 py-3 text-[11px] sm:grid-cols-3">
          <div>
            <span className="label">{t("SSD")}</span>
            <div className="num mt-0.5 text-muted">
              &gt; {settings.ssdLatencyMs} ms (&lt; {settings.ssdThroughputCeilingMbS} MB/s)
            </div>
          </div>
          <div>
            <span className="label">{t("CPU sostenida")}</span>
            <div className="num mt-0.5 text-muted">
              {t("> {pct}% por {secs} s", {
                pct: settings.cpuSustainedPct,
                secs: settings.cpuSustainedSeconds,
              })}
            </div>
          </div>
          <div>
            <span className="label">{t("RAM / Térmica")}</span>
            <div className="num mt-0.5 text-muted">
              &gt; {settings.ramPressurePct}% · &gt; {settings.thermalLimitC} °C
            </div>
          </div>
          <div>
            <span className="label">{t("Ventilador")}</span>
            <div className="num mt-0.5 text-muted">
              {t("CPU > {pct}% en {secs} s", {
                pct: settings.fanLoadCpuPct,
                secs: settings.fanLoadWindowSeconds,
              })}
            </div>
          </div>
          <div className="col-span-2">
            <span className="label">{t("CPU limitada")}</span>
            <div className="num mt-0.5 text-muted">
              {t("≤ {mhz} MHz con carga ≥ {load}% por {secs} s", {
                mhz: settings.cpuThrottleMaxMhz,
                load: settings.cpuThrottleLoadPct,
                secs: settings.cpuThrottleSeconds,
              })}
            </div>
          </div>
        </div>
      ) : null}

      {error ? (
        <div className="panel border-critical/30 px-4 py-5 text-[12.5px] text-critical">
          {t("No se pudieron cargar las anomalías: {error}", { error })}
        </div>
      ) : loading && items.length === 0 ? (
        <div className="panel flex items-center justify-center gap-2.5 py-16 text-[12.5px] text-muted">
          <LoaderCircle className="h-4 w-4 animate-spin text-faint" />
          {t("Cargando anomalías...")}
        </div>
      ) : items.length === 0 ? (
        <EmptyState
          icon={Radar}
          title={t("Sin anomalías para estos filtros")}
          description={t(
            "Cuando se supere un umbral, el episodio aparecerá acá con su pico, duración y proceso principal.",
          )}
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
