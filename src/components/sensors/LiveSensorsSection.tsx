import { useState } from "react";
import { ArrowUpRight, ChevronDown, Thermometer } from "lucide-react";

import { TrendChart } from "../charts/TrendChart";
import { useI18n } from "../../lib/i18n";
import {
  formatSensorValue,
  sensorDisplayName,
  sensorTone,
} from "../../lib/sensors";
import { toneColor, toneDotClass } from "../../lib/theme";
import type { ExtraSensor, SensorHistory, SensorSeries, Settings } from "../../lib/types";

const FEATURED_KEYS = [
  "cpu_package_power_w",
  "cpu_core_clock_mhz",
  "gpu_load_pct",
  "battery_charge_pct",
];

function FeaturedSensor({
  sensor,
  series,
  settings,
}: {
  sensor: ExtraSensor;
  series: SensorSeries | null;
  settings: Settings;
}) {
  const { t } = useI18n();
  const label = sensorDisplayName(sensor.key, sensor.name, t);
  const tone = sensorTone(sensor.key, sensor.value, settings);
  const value = formatSensorValue(sensor.value, sensor.unit);
  return (
    <article className="panel flex min-w-0 flex-col px-3.5 pt-3 pb-2.5" aria-label={label}>
      <header className="flex items-center justify-between gap-2">
        <span className="flex min-w-0 items-center gap-2">
          <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${toneDotClass[tone]}`} />
          <span className="truncate text-[11px] text-muted">{label}</span>
        </span>
      </header>
      <div className="mt-2 flex items-baseline gap-1.5">
        <span className="num text-[22px] leading-none font-medium tracking-tight text-ink">
          {value.text}
        </span>
        <span className="num text-[10.5px] text-muted">{value.unit}</span>
      </div>
      <div className="mt-2">
        <TrendChart
          points={series?.points ?? []}
          color={toneColor[tone]}
          height={30}
          showArea={false}
          ariaLabel={t("Tendencia de {name}", { name: label })}
        />
      </div>
    </article>
  );
}

export function LiveSensorsSection({
  extras,
  history,
  settings,
  fallbackMessage,
  onOpenSensors,
}: {
  extras: ExtraSensor[];
  history: SensorHistory | null;
  settings: Settings;
  fallbackMessage: string;
  onOpenSensors: () => void;
}) {
  const { t } = useI18n();
  const [expanded, setExpanded] = useState(false);
  const seriesByKey = new Map((history?.sensors ?? []).map((series) => [series.key, series]));
  const extrasByKey = new Map(extras.map((sensor) => [sensor.key, sensor]));
  const featured: ExtraSensor[] = [];
  for (const key of FEATURED_KEYS) {
    const sensor = extrasByKey.get(key);
    if (sensor) featured.push(sensor);
  }
  if (featured.length < 4) {
    for (const sensor of extras) {
      if (featured.length >= 4) break;
      if (featured.some((item) => item.key === sensor.key)) continue;
      if (sensor.key === "cpu_package_temp_c") continue;
      featured.push(sensor);
    }
  }
  const featuredKeys = new Set(featured.map((item) => item.key));
  const secondary = extras.filter((sensor) => !featuredKeys.has(sensor.key));

  return (
    <section className="mt-4" aria-label={t("Sensores")}>
      <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-baseline gap-2">
          <span className="label">{t("Sensores")}</span>
          <span className="text-[11px] text-faint">
            {extras.length > 0
              ? t("{n} activos", { n: extras.length })
              : t("Sin datos")}
          </span>
        </div>
        <button
          type="button"
          onClick={onOpenSensors}
          className="inline-flex h-7 items-center gap-1.5 rounded-md border border-line bg-white/[0.02] px-2.5 text-[11px] text-muted transition-colors hover:bg-white/[0.05] hover:text-ink"
        >
          {t("Ver todos")}
          <ArrowUpRight className="h-3 w-3" strokeWidth={1.8} aria-hidden="true" />
        </button>
      </div>

      {extras.length === 0 ? (
        <div className="panel flex items-center gap-2.5 px-4 py-3.5 text-[11.5px] text-faint">
          <Thermometer className="h-3.5 w-3.5 shrink-0" strokeWidth={1.8} aria-hidden="true" />
          {fallbackMessage}
        </div>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            {featured.map((sensor) => (
              <FeaturedSensor
                key={sensor.key}
                sensor={sensor}
                series={seriesByKey.get(sensor.key) ?? null}
                settings={settings}
              />
            ))}
          </div>
          {secondary.length > 0 ? (
            <div className="mt-2.5">
              <button
                type="button"
                onClick={() => setExpanded((current) => !current)}
                aria-expanded={expanded}
                className="inline-flex items-center gap-1 rounded-md border border-line-soft px-2 py-1 text-[11px] text-faint transition-colors hover:border-line hover:text-muted"
              >
                <span>{expanded ? t("Ocultar") : t("+{n} más", { n: secondary.length })}</span>
                <ChevronDown
                  className={`h-3 w-3 transition-transform ${expanded ? "rotate-180" : ""}`}
                  aria-hidden="true"
                />
              </button>
              {expanded ? (
                <div className="panel mt-2 grid grid-cols-2 gap-x-4 gap-y-1.5 px-3.5 py-2.5 text-[11px] sm:grid-cols-3 lg:grid-cols-4">
                  {secondary.map((sensor) => {
                    const tone = sensorTone(sensor.key, sensor.value, settings);
                    const value = formatSensorValue(sensor.value, sensor.unit);
                    return (
                      <div
                        key={sensor.key}
                        className="flex min-w-0 items-baseline justify-between gap-2"
                      >
                        <span className="flex min-w-0 items-center gap-1.5 text-faint">
                          <span
                            className={`h-1 w-1 shrink-0 rounded-full ${toneDotClass[tone]}`}
                          />
                          <span className="truncate">
                            {sensorDisplayName(sensor.key, sensor.name, t)}
                          </span>
                        </span>
                        <span className="num shrink-0 text-zinc-200">
                          {value.text} {value.unit}
                        </span>
                      </div>
                    );
                  })}
                </div>
              ) : null}
            </div>
          ) : null}
        </>
      )}
    </section>
  );
}
