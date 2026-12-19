import { useEffect, useState } from "react";
import {
  ArrowDownUp,
  Cpu,
  HardDrive,
  LoaderCircle,
  MemoryStick,
  Thermometer,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";

import { Sparkline } from "../components/charts/Sparkline";
import { ViewHeader } from "../components/layout/ViewHeader";
import { clock, fmtInt, fmtNum } from "../lib/format";
import { api } from "../lib/ipc";
import { toneColor, toneDotClass, type Tone } from "../lib/theme";
import type {
  ExtraSensor,
  LiveSnapshot,
  ProcessUsage,
  Sample,
  Settings,
  TickPayload,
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

function MetricCard({
  label,
  icon: Icon,
  value,
  unit,
  sub,
  subTitle,
  spark,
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
  spark: (number | null)[];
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
        <Sparkline values={spark} color={toneColor[tone]} height={34} min={min} max={max} />
      </div>
    </div>
  );
}

function SensorsStrip({ latest, fallbackMessage }: { latest: TickPayload | null; fallbackMessage: string }) {
  const sample = latest?.sample;
  const items: { label: string; value: string }[] = [];
  if (sample?.cpuTempC != null) items.push({ label: "CPU", value: `${sample.cpuTempC.toFixed(1)} °C` });
  if (sample?.ssdTempC != null) items.push({ label: "SSD", value: `${sample.ssdTempC.toFixed(1)} °C` });
  if (sample?.fanRpm != null) items.push({ label: "Ventilador", value: `${Math.round(sample.fanRpm)} rpm` });

  return (
    <div className="mt-3 flex flex-wrap items-center gap-x-2 gap-y-1.5 text-[11px]">
      <span className="label mr-1">Sensores</span>
      {items.length > 0 ? (
        items.map((item) => (
          <span
            key={item.label}
            className="inline-flex items-center gap-1.5 rounded-md border border-line bg-white/[0.02] px-2 py-[3px] text-muted"
          >
            {item.label} <span className="num text-ink">{item.value}</span>
          </span>
        ))
      ) : (
        <span className="inline-flex items-center gap-1.5 text-faint">
          <Thermometer className="h-3 w-3" strokeWidth={1.8} />
          {fallbackMessage}
        </span>
      )}
    </div>
  );
}

function formatExtraValue(value: number): string {
  const abs = Math.abs(value);
  if (abs >= 1000) return Math.round(value).toString();
  if (abs >= 10) return value.toFixed(1);
  return value.toFixed(2);
}

function ExtraSensorsStrip({ sensors }: { sensors: ExtraSensor[] }) {
  if (sensors.length === 0) return null;
  return (
    <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1.5 text-[11px]">
      <span className="label mr-1">Sensores LHM</span>
      {sensors.map((sensor) => (
        <span
          key={sensor.key}
          title={sensor.key}
          className="inline-flex items-center gap-1.5 rounded-md border border-line bg-white/[0.02] px-2 py-[3px] text-muted"
        >
          {sensor.name}{" "}
          <span className="num text-ink">
            {formatExtraValue(sensor.value)} {sensor.unit}
          </span>
        </span>
      ))}
    </div>
  );
}

function ProcessTable({ processes }: { processes: ProcessUsage[] }) {
  if (processes.length === 0) {
    return (
      <div className="px-4 py-8 text-center text-[12px] text-faint">
        Sin procesos con actividad relevante en este segundo.
      </div>
    );
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-[12px]">
        <thead>
          <tr className="text-left">
            <th className="label py-2 pr-3 pl-4 font-medium">Proceso</th>
            <th className="label w-[86px] px-3 py-2 text-right font-medium">CPU %</th>
            <th className="label w-[92px] px-3 py-2 text-right font-medium">RAM MB</th>
            <th className="label w-[108px] px-3 py-2 text-right font-medium">Lectura</th>
            <th className="label w-[104px] pr-4 pl-3 py-2 text-right font-medium">Escritura</th>
          </tr>
        </thead>
        <tbody>
          {processes.map((process) => (
            <tr
              key={process.pid}
              className="border-t border-line-soft transition-colors hover:bg-white/[0.02]"
            >
              <td className="max-w-0 py-2 pr-3 pl-4">
                <div className="flex min-w-0 items-center gap-2">
                  <span className="truncate font-medium text-ink">{process.name}</span>
                  <span className="num shrink-0 text-[10.5px] text-faint">PID {process.pid}</span>
                  {process.rankCpu != null ? (
                    <span className="num shrink-0 text-[10px] text-faint">
                      CPU #{process.rankCpu}
                    </span>
                  ) : null}
                  {process.rankIo != null ? (
                    <span className="num shrink-0 text-[10px] text-faint">
                      IO #{process.rankIo}
                    </span>
                  ) : null}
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
}: {
  live: LiveSnapshot | null;
  settings: Settings;
  fallbackMessage: string;
}) {
  const [extras, setExtras] = useState<ExtraSensor[]>([]);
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
  const sample = latest?.sample ?? null;
  const history = live?.history ?? [];
  const session = live?.session ?? null;

  if (!live || !sample || !session) {
    return (
      <div>
        <ViewHeader
          title="Live Monitor"
          subtitle="Telemetría en tiempo real · muestreo cada segundo"
        />
        <div className="panel flex items-center justify-center gap-2.5 py-16 text-[12.5px] text-muted">
          <LoaderCircle className="h-4 w-4 animate-spin text-faint" />
          Esperando la primera muestra…
        </div>
      </div>
    );
  }

  const throughput = (sample.diskReadMbS ?? 0) + (sample.diskWriteMbS ?? 0);
  const cpuTone = levelTone(sample.cpuPct, settings.cpuSustainedPct, settings.cpuCriticalPct);
  const ramTone = levelTone(sample.ramPct, settings.ramPressurePct, settings.ramCriticalPct);
  const diskTone = ssdTone(sample, settings);

  const cpuSub = `${
    sample.cpuFreqMhz != null ? `${(sample.cpuFreqMhz / 1000).toFixed(2)} GHz` : "— GHz"
  } · ${settings.cpuSustainedPct}% en ${settings.cpuSustainedSeconds} s`;
  const cpuTitle = `${
    sample.cpuFreqMhz != null ? `${fmtInt(sample.cpuFreqMhz)} MHz` : "frecuencia —"
  } · ${session.cpuCores} hilos lógicos · umbral ${settings.cpuSustainedPct}% durante ${settings.cpuSustainedSeconds} s (crítico ${settings.cpuCriticalPct}%)`;
  const ramSub = `${sample.ramUsedGb.toFixed(2)}/${session.ramTotalGb.toFixed(1)} GB · commit ${fmtNum(sample.commitPct, 0)}%`;
  const ramTitle = `${sample.ramUsedGb.toFixed(2)} GB usados de ${session.ramTotalGb.toFixed(1)} GB${
    sample.commitUsedGb != null
      ? ` · commit ${sample.commitUsedGb.toFixed(1)} GB (${fmtNum(sample.commitPct, 1)}%)`
      : ""
  } · umbral ${settings.ramPressurePct}% (crítico ${settings.ramCriticalPct}%)`;
  const diskSub = `Cola ${fmtNum(sample.diskQueueLength, 1)} · L/E ${fmtNum(sample.diskReadLatencyMs, 1)}/${fmtNum(sample.diskWriteLatencyMs, 1)} ms`;
  const diskTitle = `Latencia promedio ${fmtNum(sample.diskLatencyMs, 1)} ms · cola ${fmtNum(sample.diskQueueLength, 2)} · lectura ${fmtNum(sample.diskReadLatencyMs, 1)} ms · escritura ${fmtNum(sample.diskWriteLatencyMs, 1)} ms · umbral ${settings.ssdLatencyMs} ms (crítico ${settings.ssdLatencyCriticalMs} ms con transferencia < ${settings.ssdThroughputCeilingMbS} MB/s)`;
  const ioSub = `L ${fmtNum(sample.diskReadMbS, 2)} · E ${fmtNum(sample.diskWriteMbS, 2)} MB/s · ${fmtNum(sample.diskBusyPct, 0)}%`;
  const ioTitle = `Lectura ${fmtNum(sample.diskReadMbS, 2)} MB/s · escritura ${fmtNum(sample.diskWriteMbS, 2)} MB/s · disco activo ${fmtNum(sample.diskBusyPct, 1)}% (sin tope) · transferencia total ${throughput.toFixed(2)} MB/s`;

  return (
    <div>
      <ViewHeader
        title="Live Monitor"
        subtitle="Telemetría en tiempo real · muestreo cada segundo"
        actions={
          <div className="flex items-center gap-2 text-[11.5px] text-muted">
            <span className="live-dot h-1.5 w-1.5 rounded-full bg-healthy" />
            <span>En vivo</span>
            <span className="num text-faint">· {clock(sample.ts)}</span>
          </div>
        }
      />

      <div className="grid grid-cols-4 gap-3">
        <MetricCard
          label="CPU"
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
        <MetricCard
          label="Memoria RAM"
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
        <MetricCard
          label="Latencia de disco"
          icon={HardDrive}
          value={fmtNum(sample.diskLatencyMs, 1)}
          unit="ms"
          sub={diskSub}
          subTitle={diskTitle}
          spark={history.map((item) => item.diskLatencyMs)}
          tone={diskTone}
        />
        <MetricCard
          label="Actividad / I/O"
          icon={ArrowDownUp}
          value={throughput.toFixed(1)}
          unit="MB/s"
          sub={ioSub}
          subTitle={ioTitle}
          spark={history.map((item) => (item.diskReadMbS ?? 0) + (item.diskWriteMbS ?? 0))}
          tone="healthy"
        />
      </div>

      <SensorsStrip latest={latest} fallbackMessage={fallbackMessage} />
      <ExtraSensorsStrip sensors={extras} />

      <section className="panel mt-4 overflow-hidden">
        <header className="flex h-10 items-center justify-between border-b border-line px-4">
          <div className="flex items-baseline gap-2.5">
            <span className="label">Top procesos</span>
            <span className="text-[11px] text-faint">Top 5 CPU ∪ Top 5 I/O del último segundo</span>
          </div>
          <span className="num text-[11px] text-faint">{clock(sample.ts)}</span>
        </header>
        <ProcessTable processes={latest?.topProcesses ?? []} />
      </section>
    </div>
  );
}
