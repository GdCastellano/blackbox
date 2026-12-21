import { Thermometer } from "lucide-react";

import { TrendChart } from "../charts/TrendChart";
import { smartTime } from "../../lib/format";
import { useI18n } from "../../lib/i18n";
import {
  formatSensorDelta,
  formatSensorValue,
  temperatureStatusLabel,
  temperatureTone,
} from "../../lib/sensors";
import { palette, toneColor, toneDotClass, toneTextClass } from "../../lib/theme";
import type { SensorSeries, Settings } from "../../lib/types";

const SCALE_MAX_C = 110;

export function TemperatureHero({
  liveTempC,
  series,
  settings,
}: {
  liveTempC: number | null;
  series: SensorSeries | null;
  settings: Settings;
}) {
  const { t } = useI18n();
  const current = liveTempC ?? series?.current ?? null;
  const tone = temperatureTone(current, settings);
  const status = temperatureStatusLabel(current, settings, t);
  const value = formatSensorValue(current, "°C");
  const pct = current != null ? Math.min(100, Math.max(0, (current / SCALE_MAX_C) * 100)) : 0;
  const limitPct = Math.min(100, Math.max(0, (settings.thermalLimitC / SCALE_MAX_C) * 100));
  const criticalPct = Math.min(
    100,
    Math.max(0, (settings.thermalCriticalC / SCALE_MAX_C) * 100),
  );
  const points = series?.points ?? [];
  const delta =
    series && series.points.length >= 2 ? formatSensorDelta(series.change, "°C") : null;
  const stats = series
    ? [
        { label: t("Mín"), value: formatSensorValue(series.min, "°C").text },
        { label: t("Prom"), value: formatSensorValue(series.avg, "°C").text },
        { label: t("Máx"), value: formatSensorValue(series.max, "°C").text },
        { label: t("Cambio"), value: delta ? delta.text : "—" },
      ]
    : [];

  return (
    <section className="panel px-5 py-4" aria-label={t("Temperatura CPU")}>
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-[minmax(0,300px)_minmax(0,1fr)] lg:gap-7">
        <div className="flex min-w-0 flex-col">
          <div className="flex items-center justify-between gap-2">
            <span className="label flex items-center gap-1.5">
              <Thermometer className="h-3.5 w-3.5" strokeWidth={1.8} aria-hidden="true" />
              {t("Temperatura CPU")}
            </span>
            {current != null ? (
              <span
                className={`inline-flex items-center gap-1.5 text-[11px] font-medium ${toneTextClass[tone]}`}
              >
                <span className={`h-1.5 w-1.5 rounded-full ${toneDotClass[tone]}`} />
                {status}
              </span>
            ) : null}
          </div>

          <div className="mt-3 flex items-baseline gap-2">
            <span className="num text-[56px] leading-none font-medium tracking-tight text-ink">
              {value.text}
            </span>
            <span className="num text-[16px] text-muted">{value.unit}</span>
          </div>
          <p className="mt-2 text-[11.5px] leading-relaxed text-muted">
            {current != null
              ? t("Máximo de los sensores de CPU · alerta {warn} °C · crítico {crit} °C", {
                  warn: settings.thermalLimitC,
                  crit: settings.thermalCriticalC,
                })
              : t("Sin lectura de temperatura disponible.")}
          </p>

          <div className="mt-4">
            <div
              className="relative h-2 w-full rounded-full bg-white/[0.06]"
              role="meter"
              aria-label={t("Temperatura CPU")}
              aria-valuemin={0}
              aria-valuemax={SCALE_MAX_C}
              aria-valuenow={current != null ? Math.round(current) : undefined}
            >
              <div
                className="h-full rounded-full transition-[width] duration-500"
                style={{ width: `${pct}%`, backgroundColor: toneColor[tone] }}
              />
              <span
                className="absolute -top-[3px] h-[14px] w-px"
                style={{ left: `${limitPct}%`, backgroundColor: palette.warning }}
                aria-hidden="true"
              />
              <span
                className="absolute -top-[3px] h-[14px] w-px"
                style={{ left: `${criticalPct}%`, backgroundColor: palette.critical }}
                aria-hidden="true"
              />
            </div>
            <div className="num mt-1.5 flex items-center justify-between text-[10px] text-faint">
              <span>0 °C</span>
              <span>{SCALE_MAX_C} °C</span>
            </div>
          </div>

          {stats.length > 0 ? (
            <dl className="mt-4 grid grid-cols-2 gap-x-4 gap-y-2.5 border-t border-line-soft/70 pt-3 sm:grid-cols-4 lg:grid-cols-2">
              {stats.map((stat) => (
                <div key={stat.label} className="min-w-0">
                  <dt className="text-[9.5px] tracking-[0.08em] text-faint uppercase">
                    {stat.label}
                  </dt>
                  <dd className="num mt-0.5 truncate text-[12px] text-zinc-200">{stat.value}</dd>
                </div>
              ))}
            </dl>
          ) : null}
        </div>

        <div className="flex min-w-0 flex-col">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="label">{t("Tendencia")}</span>
            <div className="flex flex-wrap items-center gap-3 text-[10.5px] text-faint">
              <span className="inline-flex items-center gap-1.5">
                <span
                  className="inline-block h-0 w-3 border-t border-dashed"
                  style={{ borderColor: palette.warning }}
                  aria-hidden="true"
                />
                {t("Alerta {temp} °C", { temp: settings.thermalLimitC })}
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span
                  className="inline-block h-0 w-3 border-t border-dashed"
                  style={{ borderColor: palette.critical }}
                  aria-hidden="true"
                />
                {t("Crítico {temp} °C", { temp: settings.thermalCriticalC })}
              </span>
            </div>
          </div>
          <div className="mt-2">
            <TrendChart
              points={points}
              color={toneColor[tone]}
              height={128}
              thresholds={[
                { value: settings.thermalLimitC, color: palette.warning },
                { value: settings.thermalCriticalC, color: palette.critical },
              ]}
              ariaLabel={t("Tendencia de temperatura CPU")}
            />
          </div>
          <div className="num mt-1.5 flex items-center justify-between text-[10.5px] text-faint">
            <span>{points.length ? smartTime(points[0].ts) : "—"}</span>
            <span>{points.length ? smartTime(points[points.length - 1].ts) : "—"}</span>
          </div>
        </div>
      </div>
    </section>
  );
}
