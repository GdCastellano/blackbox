import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  BatteryCharging,
  Gauge,
  HardDrive,
  RefreshCw,
  Thermometer,
  Timer,
  TriangleAlert,
  Zap,
  type LucideIcon,
} from "lucide-react";

import { ViewHeader } from "../components/layout/ViewHeader";
import { SensorCard } from "../components/sensors/SensorCard";
import { TemperatureHero } from "../components/sensors/TemperatureHero";
import { EmptyState } from "../components/ui/EmptyState";
import { useI18n } from "../lib/i18n";
import { api, errorMessage } from "../lib/ipc";
import {
  SENSOR_CATEGORY_ORDER,
  SENSOR_RANGES,
  sensorCategory,
  sensorCategoryLabel,
  type SensorCategory,
} from "../lib/sensors";
import type {
  ExtraSensor,
  LiveSnapshot,
  SensorHistory,
  SensorSeries,
  Settings,
} from "../lib/types";

const CATEGORY_ICONS: Record<SensorCategory, LucideIcon> = {
  temperature: Thermometer,
  power: Zap,
  electrical: Timer,
  load: Gauge,
  battery: BatteryCharging,
  storage: HardDrive,
  other: Activity,
};

function mergeSnapshotSeries(
  history: SensorHistory | null,
  extras: ExtraSensor[],
): SensorSeries[] {
  const list = history?.sensors ? [...history.sensors] : [];
  const known = new Set(list.map((item) => item.key));
  for (const sensor of extras) {
    if (known.has(sensor.key)) continue;
    list.push({
      key: sensor.key,
      name: sensor.name,
      sensorType: sensor.sensorType,
      unit: sensor.unit,
      current: sensor.value,
      min: sensor.value,
      avg: sensor.value,
      max: sensor.value,
      change: 0,
      points: [],
    });
  }
  return list;
}

function SensorsSkeleton() {
  return (
    <div aria-hidden="true" className="animate-pulse">
      <div className="panel h-[286px]" />
      <div className="mt-5 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {Array.from({ length: 6 }).map((_, index) => (
          <div key={index} className="panel h-[176px]" />
        ))}
      </div>
    </div>
  );
}

export function SensorsView({
  live,
  settings,
  onOpenSettings,
}: {
  live: LiveSnapshot | null;
  settings: Settings;
  onOpenSettings: () => void;
}) {
  const { t } = useI18n();
  const [rangeSecs, setRangeSecs] = useState<number>(900);
  const [history, setHistory] = useState<SensorHistory | null>(null);
  const [extras, setExtras] = useState<ExtraSensor[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(
    async (options?: { silent?: boolean }) => {
      if (!options?.silent) setRefreshing(true);
      try {
        const [nextHistory, snapshot] = await Promise.all([
          api.sensorHistory(rangeSecs),
          api.sensorSnapshot().catch(() => ({ ts: null, values: [] as ExtraSensor[] })),
        ]);
        setHistory(nextHistory);
        setExtras(snapshot.values);
        setError(null);
      } catch (err) {
        setError(errorMessage(err));
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [rangeSecs],
  );

  useEffect(() => {
    setLoading(true);
    void load();
  }, [load]);

  useEffect(() => {
    const interval = rangeSecs >= 86_400 ? 60_000 : 15_000;
    const timer = window.setInterval(() => void load({ silent: true }), interval);
    const onFocus = () => void load({ silent: true });
    window.addEventListener("focus", onFocus);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", onFocus);
    };
  }, [load, rangeSecs]);

  const series = useMemo(() => mergeSnapshotSeries(history, extras), [history, extras]);
  const tempSeries = series.find((item) => item.key === "cpu_temp_c") ?? null;
  const grouped = useMemo(() => {
    const map = new Map<SensorCategory, SensorSeries[]>();
    for (const item of series) {
      if (item.key === "cpu_temp_c") continue;
      const category = sensorCategory(item.key, item.sensorType);
      const list = map.get(category) ?? [];
      list.push(item);
      map.set(category, list);
    }
    for (const list of map.values()) list.sort((a, b) => a.key.localeCompare(b.key));
    return SENSOR_CATEGORY_ORDER.map((category) => ({
      category,
      items: map.get(category) ?? [],
    })).filter((group) => group.items.length > 0);
  }, [series]);
  const hasAnyData = series.length > 0;
  const liveTemp = live?.latest?.sample?.cpuTempC ?? null;

  return (
    <div>
      <ViewHeader
        title={t("Sensores")}
        actions={
          <div className="flex items-center gap-2">
            <div
              className="flex items-center rounded-md border border-line p-0.5"
              role="group"
              aria-label={t("Rango de tiempo")}
            >
              {SENSOR_RANGES.map((range) => (
                <button
                  key={range.secs}
                  type="button"
                  onClick={() => setRangeSecs(range.secs)}
                  aria-pressed={rangeSecs === range.secs}
                  className={`h-6 rounded px-2.5 text-[11px] transition-colors ${
                    rangeSecs === range.secs
                      ? "bg-white/[0.07] font-medium text-ink"
                      : "text-muted hover:text-ink"
                  }`}
                >
                  {range.label}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={() => void load()}
              title={t("Actualizar")}
              aria-label={t("Actualizar sensores")}
              className="inline-flex h-7 w-7 items-center justify-center rounded-md border border-line bg-white/[0.02] text-muted transition-colors hover:bg-white/[0.05] hover:text-ink"
            >
              <RefreshCw
                className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
            </button>
          </div>
        }
      />

      {error && !hasAnyData ? (
        <div className="panel border-critical/30 px-4 py-5 text-[12.5px] text-critical">
          <div className="flex items-start gap-2">
            <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <div className="min-w-0">
              <p>{t("No se pudo cargar el historial de sensores: {error}", { error })}</p>
              <button
                type="button"
                onClick={() => void load()}
                className="mt-3 inline-flex h-8 items-center gap-1.5 rounded-md border border-line bg-white/[0.02] px-3 text-[11.5px] text-zinc-200 transition-colors hover:bg-white/[0.05]"
              >
                {t("Reintentar")}
              </button>
            </div>
          </div>
        </div>
      ) : loading && !history ? (
        <SensorsSkeleton />
      ) : !hasAnyData ? (
        <EmptyState
          icon={Thermometer}
          title={t("Sin sensores disponibles")}
          description={t(
            "Instala el helper de sensores integrado en Ajustes para ver temperatura, potencia, relojes y batería.",
          )}
        >
          <button
            type="button"
            onClick={onOpenSettings}
            className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line bg-white/[0.03] px-3 text-[11.5px] font-medium text-zinc-200 transition-colors hover:bg-white/[0.06]"
          >
            {t("Abrir Ajustes")}
          </button>
        </EmptyState>
      ) : (
        <>
          {error ? (
            <div className="panel mb-3 border-warning/30 px-4 py-2.5 text-[11.5px] text-warning">
              {t("No se pudo actualizar el historial: {error}", { error })}
            </div>
          ) : null}
          <TemperatureHero liveTempC={liveTemp} series={tempSeries} settings={settings} />
          <div className="mt-5 flex flex-col gap-5">
            {grouped.map(({ category, items }) => {
              const Icon = CATEGORY_ICONS[category];
              return (
                <section key={category} aria-label={sensorCategoryLabel(category, t)}>
                  <div className="mb-2.5 flex items-center gap-2">
                    <Icon
                      className="h-3.5 w-3.5 text-faint"
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />
                    <h2 className="text-[12px] font-medium text-zinc-200">
                      {sensorCategoryLabel(category, t)}
                    </h2>
                    <span className="num text-[10.5px] text-faint">{items.length}</span>
                  </div>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
                    {items.map((item) => (
                      <SensorCard key={item.key} series={item} settings={settings} />
                    ))}
                  </div>
                </section>
              );
            })}
          </div>
          <p className="mt-4 text-[10.5px] text-faint">
            {t(
              "Las tarjetas muestran el último valor y su evolución en el rango seleccionado. El historial se actualiza automáticamente.",
            )}
          </p>
        </>
      )}
    </div>
  );
}
