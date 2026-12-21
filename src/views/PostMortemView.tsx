import { useEffect, useMemo, useState } from "react";
import type { CSSProperties, ReactNode } from "react";
import { FileCode2, FileJson, FileText, History, LoaderCircle, Search, Zap } from "lucide-react";

import { PostMortemCharts } from "../components/charts/PostMortemCharts";
import { ViewHeader } from "../components/layout/ViewHeader";
import { Badge, type BadgeTone } from "../components/ui/Badge";
import { EmptyState } from "../components/ui/EmptyState";
import { Toast, useToast } from "../components/ui/Toast";
import { useIncidents } from "../hooks/useIncidents";
import {
  clock,
  dateTime,
  eventLevelLabel,
  eventScopeLabel,
  fmtInt,
  fmtNum,
  humanDurationMs,
  incidentHeadline,
  incidentKindLabel,
  smartTime,
} from "../lib/format";
import { useI18n } from "../lib/i18n";
import { api, errorMessage } from "../lib/ipc";
import { toneDotClass, type Tone } from "../lib/theme";
import type { Incident, IncidentProcess, ProcessInspectionTarget, Sample } from "../lib/types";

const POWER_CHANGE_MARK_MS = 5_000;

function incidentTone(kind: string): Tone {
  if (kind === "sudden_shutdown") return "critical";
  if (kind === "app_terminated") return "warning";
  if (kind === "manual_bookmark") return "healthy";
  return "neutral";
}

function eventLevelTone(level: number): BadgeTone {
  if (level === 1 || level === 2) return "critical";
  if (level === 3) return "warning";
  return "neutral";
}

function processOrder(a: IncidentProcess, b: IncidentProcess): number {
  const rankCpuA = a.rankCpu ?? 99;
  const rankCpuB = b.rankCpu ?? 99;
  if (rankCpuA !== rankCpuB) return rankCpuA - rankCpuB;
  const rankIoA = a.rankIo ?? 99;
  const rankIoB = b.rankIo ?? 99;
  if (rankIoA !== rankIoB) return rankIoA - rankIoB;
  return b.cpuPct - a.cpuPct;
}

function MiniStat({ label, value, sub }: { label: string; value: string; sub?: string }) {
  return (
    <div className="min-w-0 rounded-lg border border-line-soft bg-white/[0.015] px-3 py-2">
      <div className="label">{label}</div>
      <div className="num mt-1 truncate text-[12.5px] text-zinc-100" title={value}>
        {value}
      </div>
      {sub ? (
        <div className="num mt-0.5 truncate text-[10.5px] text-faint" title={sub}>
          {sub}
        </div>
      ) : null}
    </div>
  );
}

function PeakItem({ label, value }: { label: string; value: string }) {
  return (
    <span className="inline-flex items-baseline gap-1.5 text-[11px]">
      <span className="text-faint">{label}</span>
      <span className="num text-zinc-200">{value}</span>
    </span>
  );
}

function IncidentListItem({
  incident,
  selected,
  onSelect,
}: {
  incident: Incident;
  selected: boolean;
  onSelect: () => void;
}) {
  const { t, lang } = useI18n();
  const tone = incidentTone(incident.kind);
  const summary = incident.summary ?? {};
  const downtime = summary.downtimeMs ?? incident.detectedAt - incident.lastHeartbeatAt;
  const recentPowerChange =
    summary.powerSource?.lastChange != null &&
    summary.powerSource.lastChange.beforeLastHeartbeatMs <= POWER_CHANGE_MARK_MS;
  return (
    <button
      type="button"
      onClick={onSelect}
      aria-current={selected ? "true" : undefined}
      className={`w-full rounded-lg border px-3 py-2.5 text-left transition-colors ${
        selected
          ? "border-line bg-panel shadow-[0_0_0_1px_rgba(255,255,255,0.02)]"
          : "border-transparent bg-white/[0.015] hover:bg-white/[0.035]"
      }`}
    >
      <div className="flex items-center gap-2">
        <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${toneDotClass[tone]}`} />
        <span className="truncate text-[12px] font-medium text-ink">
          {incidentKindLabel(incident.kind, lang)}
        </span>
        {recentPowerChange ? (
          <span title={t("Cambio de energía reciente")} className="shrink-0 text-warning">
            <Zap className="h-3 w-3" strokeWidth={1.8} />
          </span>
        ) : null}
        <span className="num ml-auto text-[10.5px] text-faint">#{incident.id}</span>
      </div>
      <div className="num mt-1.5 text-[11px] text-muted">
        {t("Latido {time} · {detected}", {
          time: clock(incident.lastHeartbeatAt),
          detected: smartTime(incident.detectedAt),
        })}
      </div>
      <div className="num mt-0.5 text-[10.5px] text-faint">
        {t("{count} muestras · caída {downtime}", {
          count: summary.sampleCount ?? 0,
          downtime: humanDurationMs(downtime),
        })}
      </div>
    </button>
  );
}

function SelectedSecond({
  sample,
  processes,
  onInspectProcess,
}: {
  sample: Sample;
  processes: IncidentProcess[];
  onInspectProcess: (target: ProcessInspectionTarget) => void;
}) {
  const { t } = useI18n();
  const metrics: { label: string; value: string }[] = [
    { label: t("CPU"), value: `${sample.cpuPct.toFixed(1)} %` },
    {
      label: t("Frecuencia"),
      value: sample.cpuFreqMhz != null ? `${fmtInt(sample.cpuFreqMhz)} MHz` : "--",
    },
    { label: t("RAM"), value: `${sample.ramPct.toFixed(1)} % · ${sample.ramUsedGb.toFixed(2)} GB` },
    {
      label: t("Commit"),
      value:
        sample.commitPct != null
          ? `${fmtNum(sample.commitUsedGb, 1)} GB (${sample.commitPct.toFixed(0)} %)`
          : "--",
    },
    {
      label: t("Latencia disco"),
      value: sample.diskLatencyMs != null ? `${sample.diskLatencyMs.toFixed(1)} ms` : "--",
    },
    {
      label: t("Latencia L / E"),
      value: `${fmtNum(sample.diskReadLatencyMs, 1)} / ${fmtNum(sample.diskWriteLatencyMs, 1)} ms`,
    },
    { label: t("Cola de disco"), value: fmtNum(sample.diskQueueLength, 2) },
    {
      label: t("Lectura / Escritura"),
      value: `${fmtNum(sample.diskReadMbS, 2)} / ${fmtNum(sample.diskWriteMbS, 2)} MB/s`,
    },
    {
      label: t("Disco activo"),
      value: sample.diskBusyPct != null ? `${sample.diskBusyPct.toFixed(0)} %` : "--",
    },
    {
      label: t("Sensores"),
      value:
        sample.cpuTempC != null || sample.ssdTempC != null
          ? `CPU ${fmtNum(sample.cpuTempC, 1)} °C · SSD ${fmtNum(sample.ssdTempC, 1)} °C`
          : "--",
    },
    {
      label: t("Energía"),
      value: sample.acOnline == null ? "—" : sample.acOnline ? t("AC") : t("Batería"),
    },
  ];

  return (
    <div>
      <div className="grid grid-cols-2 gap-x-4 gap-y-3 px-4 py-3.5 sm:grid-cols-4">
        {metrics.map((metric) => (
          <div key={metric.label} className="min-w-0">
            <div className="label">{metric.label}</div>
            <div className="num mt-0.5 truncate text-[12px] text-zinc-200" title={metric.value}>
              {metric.value}
            </div>
          </div>
        ))}
      </div>
      <div className="border-t border-line-soft px-4 py-3.5">
        <div className="label mb-2">{t("Procesos activos en ese segundo")}</div>
        {processes.length === 0 ? (
          <div className="text-[12px] text-faint">
            {t("Sin procesos registrados en este segundo.")}
          </div>
        ) : (
          <table className="w-full text-[11.5px]">
            <thead>
              <tr className="text-left text-faint">
                <th className="pb-1.5 font-normal">{t("Proceso")}</th>
                <th className="w-[72px] pb-1.5 text-right font-normal">{t("CPU %")}</th>
                <th className="w-[84px] pb-1.5 text-right font-normal">{t("RAM MB")}</th>
                <th className="w-[128px] pb-1.5 text-right font-normal">{t("L / E MB/s")}</th>
              </tr>
            </thead>
            <tbody>
              {processes.map((process) => (
                <tr
                  key={process.pid}
                  onClick={() => onInspectProcess({ pid: process.pid, name: process.name })}
                  className="group cursor-pointer border-t border-line-soft transition-colors hover:bg-white/[0.03]"
                >
                  <td className="py-1.5 pr-3">
                    <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                      <span className="font-medium text-zinc-100 group-hover:text-healthy">
                        {process.name}
                      </span>
                      <span className="num text-[10px] text-faint">
                        {t("PID {pid}", { pid: process.pid })}
                      </span>
                      <Search className="h-3 w-3 self-center text-faint opacity-0 transition-opacity group-hover:opacity-100" />
                    </div>
                  </td>
                  <td className="num py-1.5 text-right text-zinc-200">
                    {process.cpuPct.toFixed(1)}
                  </td>
                  <td className="num py-1.5 text-right text-zinc-300">
                    {process.ramMb.toFixed(1)}
                  </td>
                  <td className="num py-1.5 text-right text-zinc-300">
                    {process.diskReadMbS.toFixed(2)} / {process.diskWriteMbS.toFixed(2)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

export function PostMortemView({
  onInspectProcess,
}: {
  onInspectProcess: (target: ProcessInspectionTarget) => void;
}) {
  const { t, lang } = useI18n();
  const state = useIncidents();
  const { toast, showToast, dismiss } = useToast();
  const [windowSeconds, setWindowSeconds] = useState<number>(60);
  const [selectedIndex, setSelectedIndex] = useState<number>(0);
  const [exporting, setExporting] = useState<"json" | "markdown" | "html" | null>(null);

  const detail = state.detail;
  const incident = detail?.incident ?? null;

  const windowedSamples = useMemo<Sample[]>(() => {
    if (!detail) return [];
    const from = detail.incident.lastHeartbeatAt - windowSeconds * 1000;
    return detail.samples.filter((sample) => sample.ts >= from);
  }, [detail, windowSeconds]);

  useEffect(() => {
    if (!detail) return;
    const from = detail.incident.lastHeartbeatAt - windowSeconds * 1000;
    const count = detail.samples.filter((sample) => sample.ts >= from).length;
    setSelectedIndex(Math.max(count - 1, 0));
  }, [detail, windowSeconds]);

  const lastIndex = Math.max(windowedSamples.length - 1, 0);
  const safeIndex = Math.min(Math.max(selectedIndex, 0), lastIndex);
  const selectedSample = windowedSamples[safeIndex] ?? null;
  const selectedTs = selectedSample?.ts ?? null;

  const processesByTs = useMemo(() => {
    const map = new Map<number, IncidentProcess[]>();
    for (const process of detail?.topProcesses ?? []) {
      const list = map.get(process.ts);
      if (list) list.push(process);
      else map.set(process.ts, [process]);
    }
    return map;
  }, [detail]);

  const selectedProcesses = useMemo(() => {
    if (selectedTs == null) return [];
    return [...(processesByTs.get(selectedTs) ?? [])].sort(processOrder);
  }, [processesByTs, selectedTs]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      if (target && ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName)) return;
      if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
      event.preventDefault();
      setSelectedIndex((current) => {
        const next = event.key === "ArrowLeft" ? current - 1 : current + 1;
        return Math.min(Math.max(next, 0), lastIndex);
      });
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [lastIndex]);

  const handleExport = async (format: "json" | "markdown" | "html") => {
    if (!incident) return;
    setExporting(format);
    try {
      const path = await api.exportIncident(incident.id, format);
      showToast(t("Reporte exportado: {path}", { path }), "success");
    } catch (err) {
      showToast(t("No se pudo exportar el reporte: {error}", { error: errorMessage(err) }), "error");
    } finally {
      setExporting(null);
    }
  };

  const exportButtons = (
    <>
      <button
        type="button"
        disabled={!incident || exporting != null}
        onClick={() => void handleExport("json")}
        className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line bg-white/[0.02] px-2.5 text-[11.5px] text-zinc-200 transition-colors hover:bg-white/[0.05] disabled:opacity-40"
      >
        {exporting === "json" ? (
          <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
        ) : (
          <FileJson className="h-3.5 w-3.5 text-faint" />
        )}
        {t("Exportar JSON")}
      </button>
      <button
        type="button"
        disabled={!incident || exporting != null}
        onClick={() => void handleExport("markdown")}
        className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line bg-white/[0.02] px-2.5 text-[11.5px] text-zinc-200 transition-colors hover:bg-white/[0.05] disabled:opacity-40"
      >
        {exporting === "markdown" ? (
          <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
        ) : (
          <FileText className="h-3.5 w-3.5 text-faint" />
        )}
        {t("Markdown")}
      </button>
      <button
        type="button"
        disabled={!incident || exporting != null}
        onClick={() => void handleExport("html")}
        title={t("Exportar paquete HTML autocontenido listo para compartir")}
        className="inline-flex h-8 items-center gap-1.5 rounded-md border border-healthy/30 bg-healthy/10 px-2.5 text-[11.5px] font-medium text-healthy transition-colors hover:bg-healthy/20 disabled:opacity-40"
      >
        {exporting === "html" ? (
          <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
        ) : (
          <FileCode2 className="h-3.5 w-3.5" />
        )}
        {t("Reporte HTML")}
      </button>
    </>
  );

  let body: ReactNode;

  if (state.listError) {
    body = (
      <div className="panel border-critical/30 px-4 py-5 text-[12.5px] text-critical">
        {t("No se pudieron cargar los incidentes: {error}", { error: state.listError })}
      </div>
    );
  } else if (state.listLoading && state.incidents.length === 0) {
    body = (
      <div className="panel flex items-center justify-center gap-2.5 py-16 text-[12.5px] text-muted">
        <LoaderCircle className="h-4 w-4 animate-spin text-faint" />
        {t("Cargando incidentes…")}
      </div>
    );
  } else if (state.incidents.length === 0) {
    body = (
      <EmptyState
        icon={History}
        title={t("Sin incidentes post-mortem")}
        description={t(
          "Si el equipo se congela o se apaga de golpe, los últimos minutos de telemetría y los eventos críticos del sistema aparecerán congelados acá.",
        )}
      />
    );
  } else {
    const peaks = incident?.summary?.peaks ?? {};
    const topAtHeartbeat = incident?.summary?.topProcessesAtHeartbeat ?? [];
    const sampleCount = detail?.samples.length ?? 0;
    const fillPct = lastIndex > 0 ? (safeIndex / lastIndex) * 100 : 100;
    const powerSource = incident?.summary?.powerSource ?? null;
    const lastPowerChange = powerSource?.lastChange ?? null;
    const powerLabel = (source: "ac" | "battery" | null | undefined) =>
      source === "ac" ? t("AC") : source === "battery" ? t("Batería") : "—";
    const powerChangeWhen = (ms: number) =>
      ms <= 1_000
        ? t("en el último segundo")
        : t("{seconds} s antes del latido", { seconds: Math.max(0, Math.round(ms / 1000)) });
    const recentPowerChange =
      lastPowerChange != null && lastPowerChange.beforeLastHeartbeatMs <= POWER_CHANGE_MARK_MS;

    body = (
      <div className="grid grid-cols-1 items-start gap-4 lg:grid-cols-[240px_minmax(0,1fr)]">
        <div className="flex flex-col gap-2">
          {state.incidents.map((item) => (
            <IncidentListItem
              key={item.id}
              incident={item}
              selected={item.id === state.selectedId}
              onSelect={() => state.select(item.id)}
            />
          ))}
        </div>

        <div className="min-w-0">
          {state.detailError ? (
            <div className="panel border-critical/30 px-4 py-5 text-[12.5px] text-critical">
              {t("No se pudo cargar el incidente: {error}", { error: state.detailError })}
            </div>
          ) : !detail || !incident ? (
            <div className="panel flex items-center justify-center gap-2.5 py-16 text-[12.5px] text-muted">
              <LoaderCircle className="h-4 w-4 animate-spin text-faint" />
              {t("Cargando incidente...")}
            </div>
          ) : (
            <div className={state.detailLoading ? "opacity-60 transition-opacity" : undefined}>
              <section className="panel px-5 py-4">
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-[15px] font-semibold tracking-tight text-ink">
                    {incidentHeadline(incident.kind, incident.headline, lang)}
                  </h2>
                  <Badge tone={incidentTone(incident.kind) as BadgeTone} dot>
                    {incidentKindLabel(incident.kind, lang)}
                  </Badge>
                </div>
                  <div className="num mt-1 text-[11px] text-faint">
                    {t("Incidente #{id} · sesión #{session} · detectado {date}", {
                      id: incident.id,
                      session: incident.sessionId,
                      date: dateTime(incident.detectedAt),
                    })}
                  </div>

                  {recentPowerChange && lastPowerChange ? (
                    <div
                      role="status"
                      className="mt-3 flex items-start gap-2 rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-[12px] text-warning"
                    >
                      <Zap className="mt-0.5 h-3.5 w-3.5 shrink-0" strokeWidth={1.8} />
                      <span>
                        {t("Cambio de energía {from} → {to} ({when})", {
                          from: powerLabel(lastPowerChange.from),
                          to: powerLabel(lastPowerChange.to),
                          when: powerChangeWhen(lastPowerChange.beforeLastHeartbeatMs),
                        })}
                      </span>
                    </div>
                  ) : null}

                  <div className="mt-3.5 grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                  <MiniStat
                    label={t("Último latido")}
                    value={clock(incident.lastHeartbeatAt)}
                    sub={dateTime(incident.lastHeartbeatAt)}
                  />
                  <MiniStat
                    label={t("Ventana congelada")}
                    value={humanDurationMs(incident.lastHeartbeatAt - incident.windowStartAt)}
                    sub={t("{count} muestras", { count: sampleCount })}
                  />
                  <MiniStat
                    label={t("Caída")}
                    value={humanDurationMs(
                      incident.summary?.downtimeMs ??
                        incident.detectedAt - incident.lastHeartbeatAt,
                    )}
                    sub={t("hasta detección")}
                  />
                  <MiniStat
                    label={t("Latencia pico")}
                    value={
                      peaks.diskLatencyMs != null ? `${fmtNum(peaks.diskLatencyMs, 1)} ms` : "--"
                    }
                    sub={
                      peaks.diskQueueLength != null
                        ? t("cola {value}", { value: fmtNum(peaks.diskQueueLength, 1) })
                        : t("sin datos de cola")
                    }
                  />
                </div>

                <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-line-soft pt-2.5">
                  <PeakItem label={t("CPU pico")} value={`${fmtNum(peaks.cpuPct, 1)}%`} />
                  <PeakItem label={t("RAM pico")} value={`${fmtNum(peaks.ramPct, 1)}%`} />
                  <PeakItem
                    label={t("Temp pico")}
                    value={peaks.temperatureC != null ? `${fmtNum(peaks.temperatureC, 1)} °C` : "--"}
                  />
                  <PeakItem
                    label={t("Energía al latido")}
                    value={powerLabel(powerSource?.atHeartbeat)}
                  />
                  {lastPowerChange ? (
                    <PeakItem
                      label={t("Último cambio de energía")}
                      value={`${powerLabel(lastPowerChange.from)} → ${powerLabel(lastPowerChange.to)} (${powerChangeWhen(lastPowerChange.beforeLastHeartbeatMs)})`}
                    />
                  ) : null}
                  <PeakItem
                    label={t("Top al latido")}
                    value={
                      topAtHeartbeat.length > 0
                        ? `${topAtHeartbeat[0].name} (${topAtHeartbeat[0].cpuPct.toFixed(1)}%)`
                        : "--"
                    }
                  />
                </div>
              </section>

                <section className="panel mt-4 px-5 py-4">
                  <div className="mb-2.5 flex flex-wrap items-center justify-between gap-3">
                    <div className="flex items-baseline gap-2">
                      <span className="label">{t("Línea de tiempo")}</span>
                      <span className="text-[11px] text-faint">
                        {t("mover el cursor sobre las gráficas o usar el deslizador")}
                      </span>
                    </div>
                    <div className="flex rounded-md border border-line p-0.5 text-[11px]">
                      {[60, 300].map((seconds) => (
                        <button
                          key={seconds}
                          type="button"
                          onClick={() => setWindowSeconds(seconds)}
                          className={`h-6 rounded px-2.5 transition-colors ${
                            windowSeconds === seconds
                              ? "bg-white/[0.07] text-ink"
                              : "text-muted hover:text-ink"
                          }`}
                        >
                          {seconds === 60 ? t("60 s") : t("hasta 300 s")}
                        </button>
                      ))}
                    </div>
                  </div>

                  {windowedSamples.length === 0 ? (
                    <div className="px-4 py-8 text-center text-[12px] text-faint">
                      {t("El incidente no contiene muestras de telemetría en esta ventana.")}
                    </div>
                  ) : (
                    <>
                      <PostMortemCharts
                        samples={windowedSamples}
                        lastHeartbeatAt={incident.lastHeartbeatAt}
                        onSelectIndex={setSelectedIndex}
                      />
                      <div className="mt-3 flex items-center gap-3 px-1">
                        <span className="num w-[62px] shrink-0 text-[10.5px] text-faint">
                          {clock(windowedSamples[0].ts)}
                        </span>
                        <input
                          type="range"
                          className="scrubber flex-1"
                          min={0}
                          max={lastIndex}
                          step={1}
                          value={safeIndex}
                          aria-label={t("Deslizador de la línea de tiempo")}
                          onChange={(event) => setSelectedIndex(Number(event.target.value))}
                          style={{ "--fill": `${fillPct}%` } as CSSProperties}
                        />
                        <span className="num w-[62px] shrink-0 text-right text-[10.5px] text-ink">
                          {clock(incident.lastHeartbeatAt)}
                        </span>
                      </div>
                    </>
                  )}
                </section>

                <section className="panel mt-4 overflow-hidden">
                  <header className="flex h-10 items-center justify-between gap-3 border-b border-line px-4">
                    <div className="flex items-baseline gap-2.5">
                      <span className="label">{t("Segundo seleccionado")}</span>
                      <span className="num text-[12px] text-ink">
                        {selectedSample ? clock(selectedSample.ts) : "--"}
                      </span>
                      {selectedSample && selectedSample.ts === incident.lastHeartbeatAt ? (
                        <Badge tone="warning">{t("último latido")}</Badge>
                      ) : null}
                      {selectedSample ? (
                        <span className="num text-[10.5px] text-faint">
                          {t("{seconds} s respecto del latido", {
                            seconds: Math.round(
                              (selectedSample.ts - incident.lastHeartbeatAt) / 1000,
                            ),
                          })}
                        </span>
                      ) : null}
                    </div>
                    <span className="hidden text-[10.5px] text-faint xl:inline">
                      {t("← → para moverte segundo a segundo")}
                    </span>
                  </header>
                  {selectedSample ? (
                    <SelectedSecond
                      sample={selectedSample}
                      processes={selectedProcesses}
                      onInspectProcess={onInspectProcess}
                    />
                  ) : (
                    <div className="px-4 py-6 text-center text-[12px] text-faint">
                      {t("Sin muestras en la ventana.")}
                    </div>
                  )}
                </section>

                <section className="panel mt-4 overflow-hidden">
                  <header className="flex h-10 items-center justify-between gap-3 border-b border-line px-4">
                    <div className="flex items-baseline gap-2.5">
                      <span className="label">{t("Visor de Eventos")}</span>
                      <span className="text-[11px] text-faint">
                        {t("eventos críticos correlacionados")}
                      </span>
                    </div>
                    <span className="num text-[11px] text-faint">
                      {detail.events.length === 1
                        ? t("{count} evento", { count: detail.events.length })
                        : t("{count} eventos", { count: detail.events.length })}
                    </span>
                  </header>
                  {detail.events.length === 0 ? (
                    <div className="px-4 py-4 text-[12px] text-faint">
                      {t(
                        "Sin eventos críticos correlacionados en el canal System para esta ventana.",
                      )}
                    </div>
                  ) : (
                    <div>
                      {detail.events.map((event) => (
                        <div
                          key={event.id}
                          className="flex gap-3 border-t border-line-soft px-4 py-2.5 first:border-t-0"
                        >
                          <span className="num w-[64px] shrink-0 pt-0.5 text-[11.5px] text-muted">
                            {clock(event.ts)}
                          </span>
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <Badge tone={eventLevelTone(event.level)} dot>
                                {eventLevelLabel(event.level, lang)}
                              </Badge>
                              <Badge tone={event.scope === "boot" ? "warning" : "outline"}>
                                {eventScopeLabel(event.scope, lang)}
                              </Badge>
                              <span className="num text-[11px] text-zinc-300">
                                {event.provider}
                              </span>
                              <span className="num rounded bg-white/[0.04] px-1.5 text-[10px] text-muted">
                                {t("ID {id}", { id: event.eventId })}
                              </span>
                            </div>
                            <div className="mt-1 text-[12px] leading-relaxed break-words text-zinc-300">
                              {event.message}
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </section>
              </div>
            )}
          </div>
        </div>
    );
  }

  return (
    <div>
      <ViewHeader title={t("Post-Mortem")} actions={exportButtons} />
      {body}
      <Toast toast={toast} onDismiss={dismiss} />
    </div>
  );
}
