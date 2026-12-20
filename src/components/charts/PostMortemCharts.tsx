import { useMemo } from "react";
import type { ReactNode } from "react";
import type uPlot from "uplot";

import { clock } from "../../lib/format";
import { useI18n } from "../../lib/i18n";
import { palette } from "../../lib/theme";
import type { Sample } from "../../lib/types";
import { UChart } from "./UChart";

const CHART_FONT = "10px 'JetBrains Mono Variable', ui-monospace, monospace";

const BASE_AXIS = {
  stroke: palette.faint,
  grid: { show: true, stroke: "rgba(255,255,255,0.055)", width: 1 },
  ticks: { show: true, stroke: "rgba(255,255,255,0.09)", width: 1, size: 4 },
  font: CHART_FONT,
  gap: 6,
};

const CURSOR = {
  show: true,
  points: { show: true, size: 6, width: 1.5 },
  drag: { x: false, y: false, setScale: false },
  sync: { key: "blackbox-pm" },
};

const CHART_BASE = {
  legend: { show: false },
  cursor: CURSOR,
};

/** X values are seconds relative to the last heartbeat (0 = heartbeat). */
function xAxis(lastHeartbeatAt: number): uPlot.Axis {
  return {
    ...BASE_AXIS,
    side: 2,
    size: 22,
    values: (_self: uPlot, splits: number[]) =>
      splits.map((value) => clock(lastHeartbeatAt + value * 1000)),
  };
}

function ChartBlock({
  title,
  hint,
  legend,
  children,
}: {
  title: string;
  hint?: string;
  legend: { label: string; color: string }[];
  children: ReactNode;
}) {
  return (
    <div className="rounded-lg border border-line-soft bg-bg/40 px-3 pt-2.5 pb-1">
      <div className="mb-1 flex items-center justify-between gap-2 px-1">
        <div className="flex items-center gap-2">
          <span className="label">{title}</span>
          {hint ? <span className="num text-[10px] text-faint">{hint}</span> : null}
        </div>
        <div className="flex items-center gap-3">
          {legend.map((item) => (
            <span key={item.label} className="flex items-center gap-1.5 text-[10.5px] text-muted">
              <span
                className="h-[2px] w-3.5 rounded-full"
                style={{ backgroundColor: item.color }}
              />
              {item.label}
            </span>
          ))}
        </div>
      </div>
      {children}
    </div>
  );
}

export function PostMortemCharts({
  samples,
  lastHeartbeatAt,
  onSelectIndex,
}: {
  samples: Sample[];
  lastHeartbeatAt: number;
  onSelectIndex: (index: number) => void;
}) {
  const { t } = useI18n();
  const xs = useMemo(
    () => samples.map((sample) => (sample.ts - lastHeartbeatAt) / 1000),
    [samples, lastHeartbeatAt],
  );

  const cpuData = useMemo<uPlot.AlignedData>(
    () => [xs, samples.map((s) => s.cpuPct), samples.map((s) => s.ramPct)],
    [xs, samples],
  );
  const diskData = useMemo<uPlot.AlignedData>(
    () => [xs, samples.map((s) => s.diskLatencyMs), samples.map((s) => s.diskQueueLength)],
    [xs, samples],
  );
  const ioData = useMemo<uPlot.AlignedData>(
    () => [xs, samples.map((s) => s.diskReadMbS ?? 0), samples.map((s) => s.diskWriteMbS ?? 0)],
    [xs, samples],
  );

  const cpuOptions = useMemo(() => {
    return {
      ...CHART_BASE,
      scales: { x: { time: false }, y: { range: [0, 100] as [number, number] } },
      series: [
        { label: "x" },
        {
          label: t("CPU %"),
          stroke: palette.healthy,
          width: 1.6,
          fill: "rgba(16,185,129,0.07)",
          points: { show: false },
        },
        {
          label: t("RAM %"),
          stroke: palette.seriesNeutral,
          width: 1.4,
          points: { show: false },
        },
      ],
      axes: [
        xAxis(lastHeartbeatAt),
        {
          ...BASE_AXIS,
          side: 3,
          size: 30,
          values: (_self: uPlot, splits: number[]) => splits.map((value) => `${Math.round(value)}`),
        },
      ],
    } satisfies Omit<uPlot.Options, "width" | "height">;
  }, [lastHeartbeatAt, t]);

  const diskOptions = useMemo(() => {
    return {
      ...CHART_BASE,
      scales: {
        x: { time: false },
        ms: {
          range: (_self: uPlot, _min: number, max: number): [number, number] => [
            0,
            max && max > 0 ? max * 1.15 : 10,
          ],
        },
        queue: {
          range: (_self: uPlot, _min: number, max: number): [number, number] => [
            0,
            max && max > 0 ? max * 1.25 : 1,
          ],
        },
      },
      series: [
        { label: "x" },
        {
          label: t("Latencia ms"),
          scale: "ms",
          stroke: palette.warning,
          width: 1.6,
          fill: "rgba(245,158,11,0.06)",
          points: { show: false },
        },
        {
          label: t("Cola"),
          scale: "queue",
          stroke: palette.seriesMuted,
          width: 1.3,
          points: { show: false },
        },
      ],
      axes: [
        xAxis(lastHeartbeatAt),
        { ...BASE_AXIS, side: 3, scale: "ms", size: 38 },
        { ...BASE_AXIS, side: 1, scale: "queue", size: 28 },
      ],
    } satisfies Omit<uPlot.Options, "width" | "height">;
  }, [lastHeartbeatAt, t]);

  const ioOptions = useMemo(() => {
    return {
      ...CHART_BASE,
      scales: {
        x: { time: false },
        y: {
          range: (_self: uPlot, _min: number, max: number): [number, number] => [
            0,
            max && max > 0 ? max * 1.15 : 1,
          ],
        },
      },
      series: [
        { label: "x" },
        {
          label: t("Lectura MB/s"),
          stroke: palette.healthy,
          width: 1.6,
          fill: "rgba(16,185,129,0.06)",
          points: { show: false },
        },
        {
          label: t("Escritura MB/s"),
          stroke: palette.seriesMuted,
          width: 1.3,
          points: { show: false },
        },
      ],
      axes: [
        xAxis(lastHeartbeatAt),
        { ...BASE_AXIS, side: 3, size: 38 },
      ],
    } satisfies Omit<uPlot.Options, "width" | "height">;
  }, [lastHeartbeatAt, t]);

  const handleCursor = (index: number | null) => {
    if (index != null) onSelectIndex(index);
  };

  return (
    <div className="flex flex-col gap-2.5">
      <ChartBlock
        title={t("CPU y RAM")}
        hint="%"
        legend={[
          { label: t("CPU"), color: palette.healthy },
          { label: t("RAM"), color: palette.seriesNeutral },
        ]}
      >
        <UChart data={cpuData} options={cpuOptions} height={100} onCursorIndex={handleCursor} />
      </ChartBlock>
      <ChartBlock
        title={t("Disco")}
        hint={t("ms / cola")}
        legend={[
          { label: t("Latencia (ms)"), color: palette.warning },
          { label: t("Cola"), color: palette.seriesMuted },
        ]}
      >
        <UChart data={diskData} options={diskOptions} height={100} />
      </ChartBlock>
      <ChartBlock
        title={t("Actividad de disco")}
        hint="MB/s"
        legend={[
          { label: t("Lectura"), color: palette.healthy },
          { label: t("Escritura"), color: palette.seriesMuted },
        ]}
      >
        <UChart data={ioData} options={ioOptions} height={100} />
      </ChartBlock>
    </div>
  );
}
