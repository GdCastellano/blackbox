import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  ArrowDownUp,
  BatteryCharging,
  Cpu,
  Database,
  Gauge,
  HardDrive,
  LoaderCircle,
  MemoryStick,
  Search,
  SlidersHorizontal,
  Thermometer,
  Timer,
  Zap,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";

import { Sparkline } from "../components/charts/Sparkline";
import { DvrBar, type DvrSelection } from "../components/dvr/DvrBar";
import { ViewHeader } from "../components/layout/ViewHeader";
import { FileText, HelpCircle, Printer, X } from "lucide-react";
import { generateForensicReportHtml } from "../lib/forensicReport";
import { InternetPanel } from "../components/live/InternetPanel";
import { LiveSensorsSection } from "../components/sensors/LiveSensorsSection";
import { TemperatureBand } from "../components/sensors/TemperatureBand";
import { clock, fmtInt, fmtNum } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { api } from "../lib/ipc";
import {
  effectiveLiveMonitorBlocks,
  effectiveLiveMonitorExtras,
} from "../lib/personalization";
import {
  formatSensorValue,
  sensorCategory,
  sensorDisplayName,
  sensorTone,
  type SensorCategory,
} from "../lib/sensors";
import { toneColor, toneDotClass, type Tone } from "../lib/theme";
import type {
  ExtraSensor,
  LiveSnapshot,
  ProcessInspectionTarget,
  ProcessUsage,
  Sample,
  SensorHistory,
  Settings,
} from "../lib/types";

function levelTone(value: number | null | undefined, warn: number, critical: number): Tone {
  if (value == null) return "neutral";
  if (value >= critical) return "critical";
  if (value > warn) return "warning";
  return "healthy";
}

function ssdTone(sample: Sample | null | undefined, settings: Settings): Tone {
  if (!sample || sample.diskLatencyMs == null) return "neutral";
  const throughput = (sample.diskReadMbS ?? 0) + (sample.diskWriteMbS ?? 0);
  if (
    sample.diskLatencyMs > settings.ssdLatencyMs &&
    throughput < settings.ssdThroughputCeilingMbS
  ) {
    return sample.diskLatencyMs >= settings.ssdLatencyCriticalMs ? "critical" : "warning";
  }
  return "healthy";
}

function storageTone(pct: number | null | undefined): Tone {
  if (pct == null) return "neutral";
  if (pct >= 92) return "critical";
  if (pct >= 85) return "warning";
  return "healthy";
}

function MetricCard({
  label,
  icon: Icon,
  value,
  unit,
  sub,
  subTitle,
  spark,
  barPct,
  tone,
  min,
  max,
}: {
  label: string;
  icon: LucideIcon;
  value: string;
  unit: string;
  sub: string;
  subTitle?: string;
  spark?: (number | null)[];
  barPct?: number | null;
  tone: Tone;
  min?: number;
  max?: number;
}) {
  return (
    <div className="panel flex min-w-0 flex-col px-4 pt-3.5 pb-2.5">
      <div className="flex items-center justify-between gap-2">
        <span className="label flex items-center gap-1.5">
          <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${toneDotClass[tone]}`} />
          {label}
        </span>
        <Icon className="h-3.5 w-3.5 shrink-0 text-faint" strokeWidth={1.7} />
      </div>
      <div className="mt-2.5 flex items-baseline gap-1.5">
        <span className="num text-[27px] leading-none font-medium tracking-tight text-ink">
          {value}
        </span>
        <span className="num text-[11.5px] text-muted">{unit}</span>
      </div>
      <div className="num mt-2 truncate text-[11px] text-faint" title={subTitle ?? sub}>
        {sub}
      </div>
      <div className="mt-2 -mx-1">
        {barPct != null ? (
          <div className="flex h-[34px] flex-col justify-center">
            <div
              className="h-2 w-full overflow-hidden rounded-full bg-white/[0.06]"
              role="progressbar"
              aria-label={label}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={Math.round(barPct)}
            >
              <div
                className="h-full rounded-full transition-[width] duration-500"
                style={{
                  width: `${Math.min(100, Math.max(0, barPct))}%`,
                  backgroundColor: toneColor[tone],
                }}
              />
            </div>
          </div>
        ) : (
          <Sparkline values={spark ?? []} color={toneColor[tone]} height={34} min={min} max={max} />
        )}
      </div>
    </div>
  );
}

const EXTRA_CARD_ICONS: Record<SensorCategory, LucideIcon> = {
  temperature: Thermometer,
  power: Zap,
  electrical: Timer,
  load: Gauge,
  battery: BatteryCharging,
  storage: HardDrive,
  other: Activity,
};

function ProcessTable({
  processes,
  onInspect,
}: {
  processes: ProcessUsage[];
  onInspect: (target: ProcessInspectionTarget) => void;
}) {
  const { t } = useI18n();
  if (processes.length === 0) {
    return (
      <div className="px-4 py-8 text-center text-[12px] text-faint">
        {t("Sin procesos con actividad relevante en este segundo.")}
      </div>
    );
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-[12px]">
        <thead>
          <tr className="text-left">
            <th className="label py-2 pr-3 pl-4 font-medium">{t("Proceso")}</th>
            <th className="label w-[86px] px-3 py-2 text-right font-medium">{t("CPU %")}</th>
            <th className="label w-[92px] px-3 py-2 text-right font-medium">{t("RAM MB")}</th>
            <th className="label w-[108px] px-3 py-2 text-right font-medium">{t("Lectura")}</th>
            <th className="label w-[104px] pr-4 pl-3 py-2 text-right font-medium">
              {t("Escritura")}
            </th>
          </tr>
        </thead>
        <tbody>
          {processes.map((process) => (
            <tr
              key={process.pid}
              onClick={() => onInspect({ pid: process.pid, name: process.name })}
              title={t("Clic para abrir inspector forense")}
              className="group cursor-pointer border-t border-line-soft transition-colors hover:bg-white/[0.03]"
            >
              <td className="max-w-0 py-2 pr-3 pl-4">
                <div className="flex min-w-0 items-center gap-2">
                  <span className="truncate font-medium text-ink group-hover:text-healthy">
                    {process.name}
                  </span>
                  <span className="num shrink-0 text-[10.5px] text-faint">PID {process.pid}</span>
                  <Search className="h-3 w-3 shrink-0 text-faint opacity-0 transition-opacity group-hover:opacity-100" />
                </div>
              </td>
              <td className="num px-3 py-2 text-right text-zinc-200">
                {process.cpuPct.toFixed(1)}
              </td>
              <td className="num px-3 py-2 text-right text-zinc-300">
                {process.ramMb.toFixed(1)}
              </td>
              <td className="num px-3 py-2 text-right text-zinc-300">
                {process.diskReadMbS.toFixed(2)}
              </td>
              <td className="num py-2 pr-4 pl-3 text-right text-zinc-300">
                {process.diskWriteMbS.toFixed(2)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function LiveMonitorView({
  live,
  settings,
  fallbackMessage,
  onInspectProcess,
  onOpenSensors,
  onOpenSettings,
  jumpTs,
  onClearJump,
}: {
  live: LiveSnapshot | null;
  settings: Settings;
  fallbackMessage: string;
  onInspectProcess: (target: ProcessInspectionTarget) => void;
  onOpenSensors: () => void;
  onOpenSettings: () => void;
  jumpTs?: number | null;
  onClearJump?: () => void;
}) {
  const { t } = useI18n();
  const [extras, setExtras] = useState<ExtraSensor[]>([]);
  const [sensorHistory, setSensorHistory] = useState<SensorHistory | null>(null);
  const [dvr, setDvr] = useState<DvrSelection | null>(null);
  const [reportHtml, setReportHtml] = useState<string | null>(null);
  const [tourStep, setTourStep] = useState<number | null>(null);

  const TOUR_STEPS = [
    {
      title: t("1. Telemetría en vivo a 1 Hz"),
      body: t("BlackBox graba CPU, RAM, latencia SSD y sensores cada segundo en SQLite WAL para sobrevivir congelamientos."),
    },
    {
      title: t("2. DVR y Top Procesos"),
      body: t("Usa la barra superior para retroceder 15m, 1h, 6h o 24h y haz clic en cualquier proceso para inspeccionar su firma y ruta."),
    },
    {
      title: t("3. Informe Forense (PDF + SHA-256)"),
      body: t("Pulsa Informe Forense para generar un reporte imprimible con gráficos, procesos culpables y sello de integridad."),
    },
  ];
  const handleDvrChange = useCallback((selection: DvrSelection | null) => {
    setDvr(selection);
  }, []);
  useEffect(() => {
    let cancelled = false;
    const refresh = () => {
      api
        .sensorSnapshot()
        .then((snapshot) => {
          if (!cancelled) setExtras(snapshot.values);
        })
        .catch(() => {
          /* extra sensors are optional */
        });
      api
        .sensorHistory(300)
        .then((history) => {
          if (!cancelled) setSensorHistory(history);
        })
        .catch(() => {
          /* history sparklines are optional */
        });
    };
    refresh();
    const timer = window.setInterval(refresh, 15_000);
    window.addEventListener("focus", refresh);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
      window.removeEventListener("focus", refresh);
    };
  }, []);

  const latest = live?.latest ?? null;
  const liveSample = latest?.sample ?? null;
  const sample = dvr?.sample ?? liveSample;
  const history = dvr?.history ?? live?.history ?? [];
  const processes = dvr?.processes ?? latest?.topProcesses ?? [];
  const session = live?.session ?? null;
  const isDvr = dvr != null;

  if (!live || !sample || !session) {
    return (
      <div>
        <ViewHeader title={t("Live Monitor")} />
        <div className="panel flex items-center justify-center gap-2.5 py-16 text-[12.5px] text-muted">
          <LoaderCircle className="h-4 w-4 animate-spin text-faint" />
          {t("Esperando la primera muestra...")}
        </div>
      </div>
    );
  }

  const throughput = (sample.diskReadMbS ?? 0) + (sample.diskWriteMbS ?? 0);
  const cpuTone = levelTone(sample.cpuPct, settings.cpuSustainedPct, settings.cpuCriticalPct);
  const ramTone = levelTone(sample.ramPct, settings.ramPressurePct, settings.ramCriticalPct);
  const diskTone = ssdTone(sample, settings);
  const storagePct = latest?.diskUsedPct ?? null;
  const storageState = storageTone(storagePct);
  const storageSub =
    storagePct != null
      ? t("{free}% libre en la SSD", {
          free: Math.max(0, 100 - storagePct).toFixed(1),
        })
      : t("No disponible");

  const cpuSub = t("{freq} · {threads} hilos", {
    freq: sample.cpuFreqMhz != null ? `${(sample.cpuFreqMhz / 1000).toFixed(2)} GHz` : "-- GHz",
    threads: session.cpuCores,
  });
  const cpuTitle = t("{freq} · {threads} hilos lógicos · umbral {pct}% por {secs} s", {
    freq: sample.cpuFreqMhz != null ? `${fmtInt(sample.cpuFreqMhz)} MHz` : t("frecuencia --"),
    threads: session.cpuCores,
    pct: settings.cpuSustainedPct,
    secs: settings.cpuSustainedSeconds,
  });
  const ramSub = `${sample.ramUsedGb.toFixed(1)}/${session.ramTotalGb.toFixed(0)} GB · commit ${fmtNum(sample.commitPct, 0)}%`;
  const ramTitle = t("{used} GB usados de {total} GB{commit}", {
    used: sample.ramUsedGb.toFixed(2),
    total: session.ramTotalGb.toFixed(1),
    commit:
      sample.commitUsedGb != null
        ? ` · commit ${sample.commitUsedGb.toFixed(1)} GB (${fmtNum(sample.commitPct, 1)}%)`
        : "",
  });
  const diskSub = t("Cola {queue} · L/E {read}/{write} ms", {
    queue: fmtNum(sample.diskQueueLength, 1),
    read: fmtNum(sample.diskReadLatencyMs, 1),
    write: fmtNum(sample.diskWriteLatencyMs, 1),
  });
  const diskTitle = t("Latencia promedio {latency} ms · cola {queue} · umbral {threshold} ms", {
    latency: fmtNum(sample.diskLatencyMs, 1),
    queue: fmtNum(sample.diskQueueLength, 2),
    threshold: settings.ssdLatencyMs,
  });
  const ioSub = t("L {read} · E {write} MB/s", {
    read: fmtNum(sample.diskReadMbS, 1),
    write: fmtNum(sample.diskWriteMbS, 1),
  });
  const ioTitle = t(
    "Lectura {read} MB/s · escritura {write} MB/s · disco activo {busy}%",
    {
      read: fmtNum(sample.diskReadMbS, 2),
      write: fmtNum(sample.diskWriteMbS, 2),
      busy: fmtNum(sample.diskBusyPct, 1),
    },
  );

  const visibleBlocks = new Set(effectiveLiveMonitorBlocks(settings));
  const extraKeys = effectiveLiveMonitorExtras(settings);
  const extraSeriesByKey = new Map(
    (sensorHistory?.sensors ?? []).map((entry) => [entry.key, entry]),
  );
  const extrasByKey = new Map(extras.map((sensor) => [sensor.key, sensor]));
  const extraCards = extraKeys.flatMap((key) => {
    const sensor = extrasByKey.get(key);
    const series = extraSeriesByKey.get(key);
    if (!sensor && !series) return [];
    const unit = sensor?.unit ?? series?.unit ?? "";
    const current = sensor?.value ?? series?.current ?? null;
    const label = sensorDisplayName(key, sensor?.name ?? series?.name ?? key, t);
    const formatted = formatSensorValue(current, unit);
    const category = sensorCategory(key, sensor?.sensorType ?? series?.sensorType ?? "");
    const min = series ? formatSensorValue(series.min, unit).text : "—";
    const max = series ? formatSensorValue(series.max, unit).text : "—";
    return [
      {
        key,
        label,
        icon: EXTRA_CARD_ICONS[category],
        value: formatted.text,
        unit: formatted.unit,
        sub: series
          ? t("Mín {min} · Máx {max} · últimos 5 min", { min, max })
          : t("Sin historial reciente"),
        spark: series?.points.map((point) => point.value) ?? [],
        tone: sensorTone(key, current, settings),
      },
    ];
  });
  const hasCoreCards =
    visibleBlocks.has("cpu") ||
    visibleBlocks.has("ram") ||
    visibleBlocks.has("disk") ||
    visibleBlocks.has("io") ||
    visibleBlocks.has("storage");
  const showTemperature = visibleBlocks.has("temperature");
  const showInternet = visibleBlocks.has("internet");
  const showSensors = visibleBlocks.has("sensors");
  const showProcesses = visibleBlocks.has("processes");
  const hasAnyBlock =
    hasCoreCards ||
    extraCards.length > 0 ||
    showTemperature ||
    showInternet ||
    showSensors ||
    showProcesses;

  return (
    <div>
      <ViewHeader
        title={t("Live Monitor")}
        actions={
          <div className="flex flex-wrap items-center justify-end gap-2 text-[11.5px] text-muted">
            {(() => {
              const tones = [cpuTone, ramTone, diskTone];
              const overall: Tone = tones.includes("critical")
                ? "critical"
                : tones.includes("warning")
                  ? "warning"
                  : "healthy";
              const statusLabel =
                overall === "critical"
                  ? t("Alerta crítica")
                  : overall === "warning"
                    ? t("Carga elevada")
                    : t("Equipo sano");
              return (
                <span className="inline-flex items-center gap-1.5 text-ink">
                  <span className={`h-1.5 w-1.5 rounded-full ${toneDotClass[overall]}`} />
                  <span>{statusLabel}</span>
                </span>
              );
            })()}
            <span className="text-faint">·</span>
            <span>{isDvr ? t("Historial") : t("En vivo")}</span>
            <span className="num text-faint">· {clock(sample.ts)}</span>
            <button
              type="button"
              onClick={() => setTourStep(0)}
              title={t("Ver tour rápido de esta pantalla")}
              className="inline-flex items-center gap-1 rounded-md border border-line px-2 py-1 text-[11px] text-muted transition-colors hover:bg-white/[0.04] hover:text-ink"
            >
              <HelpCircle className="h-3 w-3" />
              <span>{t("Tour")}</span>
            </button>
            <button
              type="button"
              onClick={() => {
                void generateForensicReportHtml({ sample, processes }).then(setReportHtml);
              }}
              className="inline-flex items-center gap-1.5 rounded-md border border-line px-2.5 py-1 text-[11px] font-medium text-ink transition-colors hover:bg-white/[0.04]"
            >
              <FileText className="h-3 w-3 text-muted" />
              <span>{t("Informe Forense")}</span>
            </button>
            <button
              type="button"
              onClick={onOpenSettings}
              title={t("Personalizar Live Monitor")}
              className="inline-flex h-7 items-center gap-1.5 rounded-md border border-line bg-white/[0.02] px-2.5 text-[11px] text-muted transition-colors hover:bg-white/[0.05] hover:text-ink"
            >
              <SlidersHorizontal className="h-3.5 w-3.5" strokeWidth={1.8} aria-hidden="true" />
              {t("Personalizar")}
            </button>
          </div>
        }
      />

      {tourStep != null && TOUR_STEPS[tourStep] ? (
        <div className="fixed right-5 bottom-5 z-50 w-[340px] rounded-xl border border-healthy/50 bg-panel p-4 shadow-2xl">
          <div className="flex items-start justify-between gap-2">
            <div className="text-[13px] font-semibold text-healthy">{TOUR_STEPS[tourStep].title}</div>
            <button
              type="button"
              onClick={() => setTourStep(null)}
              aria-label={t("Cerrar")}
              className="text-muted hover:text-ink"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
          <p className="mt-1.5 text-[12px] leading-relaxed text-muted">{TOUR_STEPS[tourStep].body}</p>
          <div className="mt-3 flex items-center justify-between">
            <span className="num text-[11px] text-faint">
              {tourStep + 1} / {TOUR_STEPS.length}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setTourStep(null)}
                className="rounded-md px-2 py-1 text-[11px] text-muted hover:text-ink"
              >
                {t("Saltar")}
              </button>
              <button
                type="button"
                onClick={() =>
                  setTourStep((prev) => (prev != null && prev + 1 < TOUR_STEPS.length ? prev + 1 : null))
                }
                className="rounded-md bg-healthy px-2.5 py-1 text-[11px] font-semibold text-black hover:opacity-90"
              >
                {tourStep + 1 === TOUR_STEPS.length ? t("Finalizar") : t("Siguiente")}
              </button>
            </div>
          </div>
        </div>
      ) : null}

      {reportHtml ? (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-6 backdrop-blur-sm">
          <div className="flex h-[88vh] w-full max-w-[920px] flex-col overflow-hidden rounded-xl border border-line bg-panel shadow-2xl">
            <div className="flex items-center justify-between border-b border-line px-4 py-2.5">
              <span className="text-[13px] font-semibold text-ink">{t("Vista previa: Informe Forense")}</span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    const frame = document.getElementById("forensic-preview-frame") as HTMLIFrameElement | null;
                    frame?.contentWindow?.print();
                  }}
                  className="inline-flex items-center gap-1.5 rounded-md bg-healthy px-3 py-1 text-[11.5px] font-medium text-black transition-opacity hover:opacity-90"
                >
                  <Printer className="h-3.5 w-3.5" />
                  <span>{t("Imprimir / PDF")}</span>
                </button>
                <button
                  type="button"
                  onClick={() => setReportHtml(null)}
                  aria-label={t("Cerrar")}
                  className="inline-flex h-7 w-7 items-center justify-center rounded-md text-muted hover:bg-white/[0.06] hover:text-ink"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>
            <iframe
              id="forensic-preview-frame"
              title="Informe Forense"
              srcDoc={reportHtml}
              className="h-full w-full flex-1 bg-white"
            />
          </div>
        </div>
      ) : null}

      <DvrBar jumpTs={jumpTs} onClearJump={onClearJump} onSelectionChange={handleDvrChange} />

      {hasCoreCards || extraCards.length > 0 ? (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-3 lg:grid-cols-5">
          {visibleBlocks.has("cpu") ? (
            <MetricCard
              label={t("CPU")}
              icon={Cpu}
              value={sample.cpuPct.toFixed(1)}
              unit="%"
              sub={cpuSub}
              subTitle={cpuTitle}
              spark={history.map((item) => item.cpuPct)}
              tone={cpuTone}
              min={0}
              max={100}
            />
          ) : null}
          {visibleBlocks.has("ram") ? (
            <MetricCard
              label={t("Memoria RAM")}
              icon={MemoryStick}
              value={sample.ramPct.toFixed(1)}
              unit="%"
              sub={ramSub}
              subTitle={ramTitle}
              spark={history.map((item) => item.ramPct)}
              tone={ramTone}
              min={0}
              max={100}
            />
          ) : null}
          {visibleBlocks.has("disk") ? (
            <MetricCard
              label={t("Latencia de disco")}
              icon={HardDrive}
              value={fmtNum(sample.diskLatencyMs, 1)}
              unit="ms"
              sub={diskSub}
              subTitle={diskTitle}
              spark={history.map((item) => item.diskLatencyMs)}
              tone={diskTone}
            />
          ) : null}
          {visibleBlocks.has("io") ? (
            <MetricCard
              label={t("Actividad I/O")}
              icon={ArrowDownUp}
              value={throughput.toFixed(1)}
              unit="MB/s"
              sub={ioSub}
              subTitle={ioTitle}
              spark={history.map((item) => (item.diskReadMbS ?? 0) + (item.diskWriteMbS ?? 0))}
              tone="healthy"
            />
          ) : null}
          {visibleBlocks.has("storage") ? (
            <MetricCard
              label={t("Almacenamiento")}
              icon={Database}
              value={storagePct != null ? storagePct.toFixed(1) : "—"}
              unit="%"
              sub={storageSub}
              subTitle={t("Porcentaje de almacenamiento usado en la SSD del sistema")}
              barPct={storagePct}
              tone={storageState}
            />
          ) : null}
          {extraCards.map((card) => (
            <MetricCard
              key={`extra-${card.key}`}
              label={card.label}
              icon={card.icon}
              value={card.value}
              unit={card.unit}
              sub={card.sub}
              spark={card.spark}
              tone={card.tone}
            />
          ))}
        </div>
      ) : null}

      {showTemperature ? (
        <TemperatureBand
          sample={sample}
          history={history}
          settings={settings}
          fallbackMessage={fallbackMessage}
        />
      ) : null}

      {showInternet ? <InternetPanel network={latest?.network ?? null} /> : null}

      {showSensors ? (
        <LiveSensorsSection
          extras={extras}
          history={sensorHistory}
          settings={settings}
          fallbackMessage={fallbackMessage}
          onOpenSensors={onOpenSensors}
        />
      ) : null}

      {showProcesses ? (
        <section className="panel mt-4 overflow-hidden">
          <header className="flex h-10 items-center justify-between border-b border-line px-4">
            <div className="flex items-baseline gap-2">
              <span className="label">{t("Top procesos")}</span>
              <span className="text-[10.5px] text-faint">{t("clic para inspeccionar")}</span>
            </div>
            <span className="num text-[11px] text-faint">{clock(sample.ts)}</span>
          </header>
          <ProcessTable processes={processes} onInspect={onInspectProcess} />
        </section>
      ) : null}

      {!hasAnyBlock ? (
        <div className="panel mt-4 flex flex-col items-center gap-2 px-4 py-10 text-center text-[12px] text-muted">
          <SlidersHorizontal className="h-4 w-4 text-faint" aria-hidden="true" />
          <p>{t("No hay bloques visibles en el Live Monitor.")}</p>
          <button
            type="button"
            onClick={onOpenSettings}
            className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line bg-white/[0.03] px-3 text-[11.5px] font-medium text-zinc-200 transition-colors hover:bg-white/[0.06]"
          >
            {t("Personalizar en Ajustes")}
          </button>
        </div>
      ) : null}
    </div>
  );
}
