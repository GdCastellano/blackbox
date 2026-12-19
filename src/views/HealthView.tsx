import { useCallback, useEffect, useState } from "react";
import { BatteryCharging, Gauge, LoaderCircle, RefreshCw, Thermometer, Zap } from "lucide-react";
import type { LucideIcon } from "lucide-react";

import { Sparkline } from "../components/charts/Sparkline";
import { ViewHeader } from "../components/layout/ViewHeader";
import { dateTime, fmtNum } from "../lib/format";
import { api, errorMessage } from "../lib/ipc";
import type { BatteryThermalReport, HealthEpisode, StatBlock } from "../lib/types";

const RANGES = [
  { hours: 24, label: "24 h" },
  { hours: 72, label: "3 días" },
  { hours: 168, label: "7 días" },
];

function mwhToWh(value: number | undefined): string {
  return value != null ? `${(value / 1000).toFixed(1)} Wh` : "—";
}

function Card({
  label,
  icon: Icon,
  value,
  unit,
  sub,
}: {
  label: string;
  icon: LucideIcon;
  value: string;
  unit?: string;
  sub: string;
}) {
  return (
    <div className="panel flex min-w-0 flex-col px-4 py-3.5">
      <div className="flex items-center justify-between gap-2">
        <span className="label">{label}</span>
        <Icon className="h-3.5 w-3.5 shrink-0 text-faint" strokeWidth={1.7} />
      </div>
      <div className="mt-2.5 flex items-baseline gap-1.5">
        <span className="num text-[25px] leading-none font-medium tracking-tight text-ink">
          {value}
        </span>
        {unit ? <span className="num text-[11.5px] text-muted">{unit}</span> : null}
      </div>
      <div className="num mt-2 truncate text-[11px] text-faint" title={sub}>
        {sub}
      </div>
    </div>
  );
}

function TrendCard({
  title,
  unit,
  points,
}: {
  title: string;
  unit: string;
  points: { hour: string; min: number; avg: number; max: number }[];
}) {
  const values = points.map((point) => point.avg);
  const latest = points.length > 0 ? points[points.length - 1] : null;
  return (
    <div className="panel px-4 py-3.5">
      <div className="flex items-baseline justify-between gap-2">
        <span className="label">{title}</span>
        <span className="num text-[11px] text-muted">
          {latest ? `${fmtNum(latest.avg, 1)} ${unit}` : "—"}
        </span>
      </div>
      <div className="mt-2">
        <Sparkline values={values} color="#10B981" height={36} />
      </div>
      <div className="num mt-1.5 text-[10.5px] text-faint">
        {points.length === 0
          ? "Sin resúmenes horarios todavía"
          : `${points.length} h · mín ${fmtNum(Math.min(...points.map((p) => p.min)), 1)} / máx ${fmtNum(
              Math.max(...points.map((p) => p.max)),
              1,
            )} ${unit}`}
      </div>
    </div>
  );
}

function StatRow({ label, stat, unit }: { label: string; stat: StatBlock | undefined; unit: string }) {
  if (!stat || (stat.max == null && stat.latest == null)) return null;
  return (
    <div className="flex items-baseline justify-between gap-3 border-b border-line-soft/60 py-1.5 last:border-b-0">
      <span className="text-[11.5px] text-muted">{label}</span>
      <span className="num text-[11.5px] text-zinc-200">
        {stat.latest != null ? `${fmtNum(stat.latest, 1)} ${unit}` : "—"}
        {stat.max != null ? (
          <span className="text-faint">
            {" "}
            · mín {fmtNum(stat.min, 1)} / prom {fmtNum(stat.avg, 1)} / máx {fmtNum(stat.max, 1)} {unit}
          </span>
        ) : null}
      </span>
    </div>
  );
}

function EpisodeList({
  episodes,
  empty,
  kind,
}: {
  episodes: HealthEpisode[];
  empty: string;
  kind: "throttle" | "fan";
}) {
  if (episodes.length === 0) {
    return <div className="py-2 text-[11.5px] text-faint">{empty}</div>;
  }
  return (
    <div className="flex flex-col">
      {episodes.map((episode) => (
        <div
          key={`${kind}-${episode.id}`}
          className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 border-b border-line-soft/60 py-1.5 text-[11px] last:border-b-0"
        >
          <span className="num text-muted">{episode.startedLocal}</span>
          <span className="num text-zinc-200">
            {episode.durationSeconds}s
          </span>
          {kind === "throttle" ? (
            <span className="num text-zinc-200">
              {fmtNum(episode.minClockMhz, 0)} MHz (umbral {fmtNum(episode.thresholdMhz, 0)})
            </span>
          ) : (
            <span className="num text-zinc-200">
              CPU prom {fmtNum(episode.avgCpuPct, 1)} % (umbral {fmtNum(episode.thresholdPct, 0)} %)
            </span>
          )}
          {episode.topProcess ? (
            <span className="font-medium text-zinc-100">{episode.topProcess}</span>
          ) : null}
          {episode.message ? (
            <span className="w-full text-[10.5px] text-faint">{episode.message}</span>
          ) : null}
        </div>
      ))}
    </div>
  );
}

export function HealthView() {
  const [hours, setHours] = useState(24);
  const [report, setReport] = useState<BatteryThermalReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const next = await api.batteryThermalReport(hours);
      setReport(next);
      setError(null);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [hours]);

  useEffect(() => {
    setLoading(true);
    void load();
  }, [load]);

  useEffect(() => {
    const timer = window.setInterval(() => void load(), 60_000);
    const onFocus = () => void load();
    window.addEventListener("focus", onFocus);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", onFocus);
    };
  }, [load]);

  const battery = report?.battery;
  const thermal = report?.thermal;
  const trend = report?.trend ?? {};
  const tempStat = thermal?.cpuPackageTempC ?? thermal?.cpuTempSamplesC;
  const powerStat = thermal?.cpuPackagePowerW;

  return (
    <div>
      <ViewHeader
        title="Batería y térmica"
        subtitle="Salud de batería, temperatura, potencia y episodios de CPU limitada (datos LHM + sensores)"
        actions={
          <div className="flex items-center gap-2">
            <div className="flex items-center rounded-md border border-line p-0.5">
              {RANGES.map((range) => (
                <button
                  key={range.hours}
                  type="button"
                  onClick={() => setHours(range.hours)}
                  aria-pressed={hours === range.hours}
                  className={`h-6 rounded px-2.5 text-[11px] transition-colors ${
                    hours === range.hours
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
              title="Actualizar"
              aria-label="Actualizar informe de batería y térmica"
              className="inline-flex h-7 w-7 items-center justify-center rounded-md border border-line bg-white/[0.02] text-muted transition-colors hover:bg-white/[0.05] hover:text-ink"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            </button>
          </div>
        }
      />

      {error ? (
        <div className="panel border-critical/30 px-4 py-5 text-[12.5px] text-critical">
          No se pudo cargar el informe: {error}
        </div>
      ) : loading && !report ? (
        <div className="panel flex items-center justify-center gap-2.5 py-16 text-[12.5px] text-muted">
          <LoaderCircle className="h-4 w-4 animate-spin text-faint" />
          Cargando salud de batería y térmica…
        </div>
      ) : report ? (
        <>
          <div className="grid grid-cols-4 gap-3">
            <Card
              label="Salud de batería"
              icon={BatteryCharging}
              value={battery?.healthPct != null ? fmtNum(battery.healthPct, 1) : "—"}
              unit={battery?.healthPct != null ? "%" : undefined}
              sub={
                battery?.degradationPct != null
                  ? `Degradación ${fmtNum(battery.degradationPct, 2)} % · ${mwhToWh(battery.remainingMwh)} de ${mwhToWh(battery.designedMwh)}`
                  : "Requiere LHM 0.9.4 activo"
              }
            />
            <Card
              label="Temperatura CPU"
              icon={Thermometer}
              value={tempStat?.latest != null ? fmtNum(tempStat.latest, 1) : tempStat?.max != null ? fmtNum(tempStat.max, 1) : "—"}
              unit="°C"
              sub={
                thermal?.hotSamples != null
                  ? `máx ${fmtNum(tempStat?.max, 1)} °C · ${thermal.hotSamples} muestras ≥ ${fmtNum(thermal.thermalLimitC, 0)} °C`
                  : "Sin sensores térmicos"
              }
            />
            <Card
              label="Potencia CPU"
              icon={Zap}
              value={powerStat?.latest != null ? fmtNum(powerStat.latest, 1) : "—"}
              unit="W"
              sub={
                powerStat?.max != null
                  ? `prom ${fmtNum(powerStat.avg, 1)} W · máx ${fmtNum(powerStat.max, 1)} W`
                  : "Sin datos de potencia"
              }
            />
            <Card
              label="CPU limitada"
              icon={Gauge}
              value={String(report.throttle.count)}
              unit={report.throttle.count === 1 ? "episodio" : "episodios"}
              sub={`${report.throttle.totalSeconds} s en total · ventana ${hours} h`}
            />
          </div>

          <section className="panel mt-4 px-4 py-3.5">
            <div className="label mb-2">Tendencias horarias (promedio por hora)</div>
            <div className="grid grid-cols-3 gap-3">
              <TrendCard title="Temp CPU Package" unit="°C" points={trend.cpu_package_temp_c ?? []} />
              <TrendCard title="Potencia CPU Package" unit="W" points={trend.cpu_package_power_w ?? []} />
              <TrendCard
                title="Degradación batería"
                unit="%"
                points={trend.battery_degradation_pct ?? []}
              />
            </div>
            <div className="mt-2 text-[10.5px] text-faint">{report.trendNote}</div>
          </section>

          <div className="mt-4 grid grid-cols-2 gap-4">
            <section className="panel px-4 py-3.5">
              <div className="label mb-2">Batería</div>
              <div className="flex flex-col">
                <StatRow label="Carga" stat={{ latest: battery?.chargePct }} unit="%" />
                <StatRow label="Degradación" stat={{ latest: battery?.degradationPct }} unit="%" />
                <StatRow label="Salud" stat={{ latest: battery?.healthPct }} unit="%" />
                <StatRow
                  label="Capacidad restante / completa / diseño"
                  stat={{ latest: battery?.remainingMwh }}
                  unit="mWh"
                />
                <div className="flex items-baseline justify-between gap-3 py-1.5 text-[11.5px]">
                  <span className="text-muted">Diseño / llena</span>
                  <span className="num text-zinc-200">
                    {mwhToWh(battery?.designedMwh)} / {mwhToWh(battery?.fullyChargedMwh)}
                  </span>
                </div>
                {battery?.window ? (
                  <div className="flex items-baseline justify-between gap-3 py-1.5 text-[11.5px]">
                    <span className="text-muted">Rango en ventana</span>
                    <span className="num text-zinc-200">
                      carga {fmtNum(battery.window.chargeMinPct, 0)}–{fmtNum(battery.window.chargeMaxPct, 0)} % ·
                      degradación {fmtNum(battery.window.degradationMinPct, 2)}–{fmtNum(battery.window.degradationMaxPct, 2)} %
                    </span>
                  </div>
                ) : null}
                {battery?.degradationUpdatedLocal ? (
                  <div className="pt-1 text-[10.5px] text-faint">
                    Última lectura: {dateTime(report.generatedAt)} · degradación medida {battery.degradationUpdatedLocal}
                  </div>
                ) : null}
              </div>
            </section>

            <section className="panel px-4 py-3.5">
              <div className="label mb-2">Térmica y CPU</div>
              <StatRow label="Temp CPU package" stat={thermal?.cpuPackageTempC} unit="°C" />
              <StatRow label="Temp CPU (muestras 1 Hz)" stat={thermal?.cpuTempSamplesC} unit="°C" />
              <StatRow label="Potencia CPU package" stat={thermal?.cpuPackagePowerW} unit="W" />
              <StatRow label="Potencia CPU platform" stat={thermal?.cpuPlatformPowerW} unit="W" />
              <StatRow label="Clock CPU" stat={thermal?.cpuCoreClockMhz} unit="MHz" />
              <StatRow label="Carga GPU" stat={thermal?.gpuLoadPct} unit="%" />
              <StatRow label="Potencia GPU" stat={thermal?.gpuPowerW} unit="W" />
              <div className="pt-1 text-[10.5px] text-faint">
                Sin sensor de RPM/temperatura de ventilador en esta laptop; usá los episodios de ventilador y CPU limitada.
              </div>
            </section>
          </div>

          <div className="mt-4 grid grid-cols-2 gap-4">
            <section className="panel px-4 py-3.5">
              <div className="flex items-baseline justify-between gap-2">
                <div className="label">Episodios de CPU limitada (throttling)</div>
                <span className="num text-[10.5px] text-faint">
                  {report.throttle.count} · {report.throttle.totalSeconds} s
                </span>
              </div>
              <div className="mt-1.5">
                <EpisodeList
                  episodes={report.throttle.episodes}
                  empty="Sin episodios en la ventana (el clock de LHM no bajó del umbral con carga)."
                  kind="throttle"
                />
              </div>
            </section>
            <section className="panel px-4 py-3.5">
              <div className="flex items-baseline justify-between gap-2">
                <div className="label">Carga sostenida (ventilador)</div>
                <span className="num text-[10.5px] text-faint">
                  {report.fanLoad.count} · {report.fanLoad.totalSeconds} s
                </span>
              </div>
              <div className="mt-1.5">
                <EpisodeList
                  episodes={report.fanLoad.recent}
                  empty="Sin episodios de carga sostenida en la ventana."
                  kind="fan"
                />
              </div>
            </section>
          </div>
        </>
      ) : null}
    </div>
  );
}
