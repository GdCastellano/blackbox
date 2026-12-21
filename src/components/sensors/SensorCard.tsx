import {
  Activity,
  BatteryCharging,
  Gauge,
  HardDrive,
  Minus,
  Thermometer,
  Timer,
  TrendingDown,
  TrendingUp,
  Zap,
  type LucideIcon,
} from "lucide-react";

import { TrendChart } from "../charts/TrendChart";
import { useI18n } from "../../lib/i18n";
import {
  formatSensorDelta,
  formatSensorValue,
  sensorCategory,
  sensorDisplayName,
  sensorTone,
  type SensorCategory,
} from "../../lib/sensors";
import { palette, toneColor, toneDotClass } from "../../lib/theme";
import type { SensorSeries, Settings } from "../../lib/types";

const CATEGORY_ICONS: Record<SensorCategory, LucideIcon> = {
  temperature: Thermometer,
  power: Zap,
  electrical: Timer,
  load: Gauge,
  battery: BatteryCharging,
  storage: HardDrive,
  other: Activity,
};

export function SensorCard({
  series,
  settings,
}: {
  series: SensorSeries;
  settings: Settings;
}) {
  const { t } = useI18n();
  const category = sensorCategory(series.key, series.sensorType);
  const label = sensorDisplayName(series.key, series.name, t);
  const tone = sensorTone(series.key, series.current, settings);
  const value = formatSensorValue(series.current, series.unit);
  const delta =
    series.points.length >= 2 && series.key !== "cpu_core_clock_mhz"
      ? formatSensorDelta(series.change, series.unit)
      : null;
  const DeltaIcon =
    delta?.direction === "up" ? TrendingUp : delta?.direction === "down" ? TrendingDown : Minus;
  const Icon = CATEGORY_ICONS[category];
  const thresholds =
    category === "temperature"
      ? [
          { value: settings.thermalLimitC, color: palette.warning },
          { value: settings.thermalCriticalC, color: palette.critical },
        ]
      : [];

  const stats: { label: string; value: string }[] = [
    { label: t("Mín"), value: formatSensorValue(series.min, series.unit).text },
    { label: t("Prom"), value: formatSensorValue(series.avg, series.unit).text },
    { label: t("Máx"), value: formatSensorValue(series.max, series.unit).text },
  ];

  return (
    <article className="panel flex min-w-0 flex-col px-4 pt-3.5 pb-3" aria-label={label}>
      <header className="flex items-center justify-between gap-2">
        <span className="flex min-w-0 items-center gap-2">
          <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${toneDotClass[tone]}`} />
          <span className="truncate text-[11.5px] font-medium text-zinc-200">{label}</span>
        </span>
        <Icon className="h-3.5 w-3.5 shrink-0 text-faint" strokeWidth={1.7} aria-hidden="true" />
      </header>

      <div className="mt-2.5 flex items-baseline justify-between gap-2">
        <span className="flex min-w-0 items-baseline gap-1.5">
          <span className="num text-[25px] leading-none font-medium tracking-tight text-ink">
            {value.text}
          </span>
          <span className="num text-[11px] text-muted">{value.unit}</span>
        </span>
        {delta ? (
          <span className="num flex shrink-0 items-center gap-1 text-[10.5px] text-faint">
            <DeltaIcon className="h-3 w-3" strokeWidth={1.8} aria-hidden="true" />
            {delta.text}
          </span>
        ) : null}
      </div>

      <div className="mt-2.5">
        <TrendChart
          points={series.points}
          color={toneColor[tone]}
          height={42}
          thresholds={thresholds}
          ariaLabel={t("Tendencia de {name}", { name: label })}
        />
      </div>

      <dl className="mt-2.5 grid grid-cols-3 gap-2 border-t border-line-soft/70 pt-2">
        {stats.map((stat) => (
          <div key={stat.label} className="min-w-0">
            <dt className="text-[9.5px] tracking-[0.08em] text-faint uppercase">{stat.label}</dt>
            <dd className="num mt-0.5 truncate text-[11px] text-zinc-200">{stat.value}</dd>
          </div>
        ))}
      </dl>
    </article>
  );
}
