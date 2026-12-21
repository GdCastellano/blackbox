import { Thermometer } from "lucide-react";

import { TrendChart } from "../charts/TrendChart";
import { useI18n } from "../../lib/i18n";
import {
  formatSensorValue,
  temperatureStatusLabel,
  temperatureTone,
} from "../../lib/sensors";
import { palette, toneColor, toneDotClass, toneTextClass } from "../../lib/theme";
import type { Sample, Settings } from "../../lib/types";

const SCALE_MAX_C = 110;

export function TemperatureBand({
  sample,
  history,
  settings,
  fallbackMessage,
}: {
  sample: Sample | null;
  history: Sample[];
  settings: Settings;
  fallbackMessage: string;
}) {
  const { t } = useI18n();
  const current = sample?.cpuTempC ?? null;
  const tone = temperatureTone(current, settings);
  const status = temperatureStatusLabel(current, settings, t);
  const value = formatSensorValue(current, "°C");
  const pct = current != null ? Math.min(100, Math.max(0, (current / SCALE_MAX_C) * 100)) : 0;
  const points = history
    .filter((item) => item.cpuTempC != null && Number.isFinite(item.cpuTempC))
    .map((item) => ({ ts: item.ts, value: item.cpuTempC as number }));

  return (
    <section className="panel mt-3 px-4 py-3.5" aria-label={t("Temperatura CPU")}>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-[minmax(0,280px)_minmax(0,1fr)] md:items-center md:gap-6">
        <div className="min-w-0">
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
          <div className="mt-2 flex items-baseline gap-2">
            <span className="num text-[40px] leading-none font-medium tracking-tight text-ink">
              {value.text}
            </span>
            <span className="num text-[14px] text-muted">{value.unit}</span>
          </div>
          {current != null ? (
            <div className="mt-2.5">
              <div
                className="h-1.5 w-full rounded-full bg-white/[0.06]"
                role="meter"
                aria-label={t("Temperatura CPU")}
                aria-valuemin={0}
                aria-valuemax={SCALE_MAX_C}
                aria-valuenow={Math.round(current)}
              >
                <div
                  className="h-full rounded-full transition-[width] duration-500"
                  style={{ width: `${pct}%`, backgroundColor: toneColor[tone] }}
                />
              </div>
              <div className="num mt-1.5 flex items-center justify-between text-[10px] text-faint">
                <span>{t("Alerta {temp} °C", { temp: settings.thermalLimitC })}</span>
                <span>{t("Crítico {temp} °C", { temp: settings.thermalCriticalC })}</span>
              </div>
            </div>
          ) : (
            <p className="mt-2 text-[11px] leading-relaxed text-faint">{fallbackMessage}</p>
          )}
        </div>

        <div className="min-w-0">
          <TrendChart
            points={points}
            color={toneColor[tone]}
            height={72}
            thresholds={[
              { value: settings.thermalLimitC, color: palette.warning },
              { value: settings.thermalCriticalC, color: palette.critical },
            ]}
            ariaLabel={t("Tendencia de temperatura CPU")}
          />
        </div>
      </div>
    </section>
  );
}
