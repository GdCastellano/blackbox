import { useState } from "react";
import { ChevronDown, LoaderCircle, Radar, RefreshCw } from "lucide-react";

import { ViewHeader } from "../components/layout/ViewHeader";
import { Badge, type BadgeTone } from "../components/ui/Badge";
import { EmptyState } from "../components/ui/EmptyState";
import { useAnomalies } from "../hooks/useAnomalies";
import {
  episodeDurationLabel,
  fmtNum,
  kindLabel,
  severityLabel,
  smartTime,
} from "../lib/format";
import type { Anomaly, AnomalyContext, Settings } from "../lib/types";

const KIND_FILTERS = [
  { value: "all", label: "Todas" },
  { value: "ssd_latency", label: "SSD" },
  { value: "cpu_sustained", label: "CPU" },
  { value: "ram_pressure", label: "RAM" },
  { value: "thermal", label: "Térmica" },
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

function AnomalyDetails({ anomaly }: { anomaly: Anomaly }) {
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
    </div>
  );
}

function AnomalyRow({
  anomaly,
  expanded,
  onToggle,
}: {
  anomaly: Anomaly;
  expanded: boolean;
  onToggle: () => void;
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
      {expanded ? <AnomalyDetails anomaly={anomaly} /> : null}
    </div>
  );
}

export function AnomaliesView({ settings }: { settings: Settings }) {
  const [kind, setKind] = useState("all");
  const [severity, setSeverity] = useState("all");
  const [expandedId, setExpandedId] = useState<number | null>(null);
  const { items, loading, error, reload } = useAnomalies(kind, severity);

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
              onClick={reload}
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
              expanded={expandedId === anomaly.id}
              onToggle={() => setExpandedId((current) => (current === anomaly.id ? null : anomaly.id))}
            />
          ))}
        </div>
      )}
    </div>
  );
}
