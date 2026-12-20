import { useCallback, useEffect, useState } from "react";
import { LoaderCircle, RefreshCw, Search } from "lucide-react";

import { Sparkline } from "../components/charts/Sparkline";
import { ViewHeader } from "../components/layout/ViewHeader";
import { Badge } from "../components/ui/Badge";
import { anomalyMessage, fmtNum, kindLabel } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { api, errorMessage } from "../lib/ipc";
import type {
  BatteryThermalReport,
  HealthEpisode,
  ProcessInspectionTarget,
  StatBlock,
} from "../lib/types";

function mwhToWh(value: number | undefined): string {
  return value != null ? `${(value / 1000).toFixed(1)} Wh` : "--";
}

function Card({
  label,
  value,
  unit,
  sub,
}: {
  label: string;
  value: string;
  unit?: string;
  sub: string;
}) {
  return (
    <div className="panel flex min-w-0 flex-col px-4 py-3.5">
      <span className="label">{label}</span>
      <div className="mt-2 flex items-baseline gap-1.5">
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
  const { t } = useI18n();
  const values = points.map((point) => point.avg);
  const latest = points.length > 0 ? points[points.length - 1] : null;
  return (
    <div className="min-w-0 py-1 md:px-4 md:first:pl-0 md:last:pr-0">
      <div className="flex items-baseline justify-between gap-2">
        <span className="label">{title}</span>
        <span className="num text-[11px] text-zinc-200">
          {latest ? `${fmtNum(latest.avg, 1)} ${unit}` : "--"}
        </span>
      </div>
      <div className="mt-2">
        <Sparkline values={values} color="#10B981" height={34} />
      </div>
      <div className="num mt-1.5 text-[10.5px] text-faint">
        {points.length === 0
          ? t("Sin datos horarios todavía")
          : t("{hours} h · mín {min} / máx {max} {unit}", {
              hours: points.length,
              min: fmtNum(Math.min(...points.map((p) => p.min)), 1),
              max: fmtNum(Math.max(...points.map((p) => p.max)), 1),
              unit,
            })}
      </div>
    </div>
  );
}

function StatTableRow({
  label,
  stat,
  unit,
}: {
  label: string;
  stat: StatBlock | undefined;
  unit: string;
}) {
  if (!stat || (stat.max == null && stat.latest == null)) return null;
  return (
    <tr className="border-t border-line-soft/60">
      <td className="py-1.5 pr-3 text-muted">{label}</td>
      <td className="num py-1.5 px-2 text-right text-zinc-200">
        {stat.latest != null ? `${fmtNum(stat.latest, 1)} ${unit}` : "--"}
      </td>
      <td className="num py-1.5 px-2 text-right text-faint">
        {stat.avg != null ? `${fmtNum(stat.avg, 1)}` : "--"}
      </td>
      <td className="num py-1.5 pl-2 text-right text-zinc-300">
        {stat.max != null ? `${fmtNum(stat.max, 1)}` : "--"}
      </td>
    </tr>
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
  const { t, lang } = useI18n();
  if (episodes.length === 0) {
    return <div className="py-2 text-[11.5px] text-faint">{empty}</div>;
  }
  const messageKind = kind === "throttle" ? "cpu_throttle" : "fan_load";
  return (
    <div className="flex flex-col">
      {episodes.map((episode) => (
        <div
          key={`${kind}-${episode.id}`}
          title={episode.message ? anomalyMessage(messageKind, episode.message, lang) : undefined}
          className="flex flex-wrap items-center justify-between gap-x-3 gap-y-0.5 border-b border-line-soft/60 py-1.5 text-[11.5px] last:border-b-0"
        >
          <div className="flex min-w-0 items-center gap-2">
            <span className="truncate font-medium text-zinc-100">
              {episode.topProcess ?? t("Sistema")}
            </span>
            <span className="num shrink-0 text-[11px] text-muted">
              {kind === "throttle"
                ? `${fmtNum(episode.minClockMhz, 0)} MHz`
                : `CPU ${fmtNum(episode.avgCpuPct, 1)}%`}
            </span>
            <span className="num shrink-0 text-[10.5px] text-faint">
              {episode.durationSeconds} s
            </span>
          </div>
          <span className="num shrink-0 text-[10.5px] text-faint">{episode.startedLocal}</span>
        </div>
      ))}
    </div>
  );
}

export function HealthView({
  onInspectProcess,
}: {
  onInspectProcess: (target: ProcessInspectionTarget) => void;
}) {
  const { t, lang } = useI18n();
  const ranges = [
    { hours: 24, label: t("24 h") },
    { hours: 72, label: t("3 días") },
    { hours: 168, label: t("7 días") },
  ];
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
        title={t("Batería y térmica")}
        actions={
          <div className="flex items-center gap-2">
            <div className="flex items-center rounded-md border border-line p-0.5">
              {ranges.map((range) => (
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
              title={t("Actualizar")}
              aria-label={t("Actualizar informe de batería y térmica")}
              className="inline-flex h-7 w-7 items-center justify-center rounded-md border border-line bg-white/[0.02] text-muted transition-colors hover:bg-white/[0.05] hover:text-ink"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            </button>
          </div>
        }
      />

      {error ? (
        <div className="panel border-critical/30 px-4 py-5 text-[12.5px] text-critical">
          {t("No se pudo cargar el informe: {error}", { error })}
        </div>
      ) : loading && !report ? (
        <div className="panel flex items-center justify-center gap-2.5 py-16 text-[12.5px] text-muted">
          <LoaderCircle className="h-4 w-4 animate-spin text-faint" />
          {t("Cargando informe...")}
        </div>
      ) : report ? (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <Card
              label={t("Salud batería")}
              value={battery?.healthPct != null ? fmtNum(battery.healthPct, 1) : "--"}
              unit={battery?.healthPct != null ? "%" : undefined}
              sub={
                battery?.degradationPct != null
                  ? t("Degradación {pct}%", { pct: fmtNum(battery.degradationPct, 2) })
                  : t("Requiere LibreHardwareMonitor")
              }
            />
            <Card
              label={t("Temperatura CPU")}
              value={
                tempStat?.latest != null
                  ? fmtNum(tempStat.latest, 1)
                  : tempStat?.max != null
                    ? fmtNum(tempStat.max, 1)
                    : "--"
              }
              unit="°C"
              sub={
                thermal?.hotSamples != null
                  ? t("Máx {temp} °C · {count} muestras altas", {
                      temp: fmtNum(tempStat?.max, 1),
                      count: thermal.hotSamples,
                    })
                  : t("Sin sensores térmicos")
              }
            />
            <Card
              label={t("Potencia CPU")}
              value={powerStat?.latest != null ? fmtNum(powerStat.latest, 1) : "--"}
              unit="W"
              sub={
                powerStat?.max != null
                  ? t("Prom {avg} W · máx {max} W", {
                      avg: fmtNum(powerStat.avg, 1),
                      max: fmtNum(powerStat.max, 1),
                    })
                  : t("Sin datos de potencia")
              }
            />
            <Card
              label={t("CPU limitada")}
              value={String(report.throttle.count)}
              unit={report.throttle.count === 1 ? t("episodio") : t("episodios")}
              sub={t("{secs} s en {hours} h", {
                secs: report.throttle.totalSeconds,
                hours,
              })}
            />
          </div>

          <section className="panel mt-4 px-4 py-3.5">
            <div className="label mb-3">{t("Tendencias horarias")}</div>
            <div className="grid grid-cols-1 gap-4 md:grid-cols-3 md:gap-0 md:divide-x md:divide-line-soft/70">
              <TrendCard title={t("Temp CPU")} unit="°C" points={trend.cpu_package_temp_c ?? []} />
              <TrendCard title={t("Potencia CPU")} unit="W" points={trend.cpu_package_power_w ?? []} />
              <TrendCard
                title={t("Degradación batería")}
                unit="%"
                points={trend.battery_degradation_pct ?? []}
              />
            </div>
          </section>

          <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-2">
            <section className="panel px-4 py-3.5">
              <div className="label mb-2">{t("Detalle de batería")}</div>
              <dl className="divide-y divide-line-soft/60 text-[11.5px]">
                <div className="flex items-baseline justify-between gap-3 py-1.5">
                  <dt className="text-muted">{t("Carga actual")}</dt>
                  <dd className="num text-zinc-200">
                    {battery?.chargePct != null ? `${fmtNum(battery.chargePct, 1)}%` : "--"}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-3 py-1.5">
                  <dt className="text-muted">{t("Capacidad restante")}</dt>
                  <dd className="num text-zinc-200">{mwhToWh(battery?.remainingMwh)}</dd>
                </div>
                <div className="flex items-baseline justify-between gap-3 py-1.5">
                  <dt className="text-muted">{t("Carga llena / diseño")}</dt>
                  <dd className="num text-zinc-200">
                    {mwhToWh(battery?.fullyChargedMwh)} / {mwhToWh(battery?.designedMwh)}
                  </dd>
                </div>
                {battery?.window ? (
                  <div className="flex items-baseline justify-between gap-3 py-1.5">
                    <dt className="text-muted">{t("Rango de carga ({hours} h)", { hours })}</dt>
                    <dd className="num text-zinc-200">
                      {t("{min}% a {max}%", {
                        min: fmtNum(battery.window.chargeMinPct, 0),
                        max: fmtNum(battery.window.chargeMaxPct, 0),
                      })}
                    </dd>
                  </div>
                ) : null}
              </dl>
              {battery?.degradationUpdatedLocal ? (
                <div className="mt-2 text-[10.5px] text-faint">
                  {t("Medido: {time}", { time: battery.degradationUpdatedLocal })}
                </div>
              ) : null}
            </section>

            <section className="panel px-4 py-3.5">
              <div className="label mb-2">{t("Térmica y CPU")}</div>
              <table className="w-full border-collapse text-[11.5px]">
                <thead>
                  <tr className="text-left text-[10px] uppercase tracking-wider text-faint">
                    <th className="pb-1.5 pr-3 font-medium">{t("Métrica")}</th>
                    <th className="pb-1.5 px-2 text-right font-medium">{t("Actual")}</th>
                    <th className="pb-1.5 px-2 text-right font-medium">{t("Prom")}</th>
                    <th className="pb-1.5 pl-2 text-right font-medium">{t("Máx")}</th>
                  </tr>
                </thead>
                <tbody>
                  <StatTableRow
                    label={t("Temp CPU package")}
                    stat={thermal?.cpuPackageTempC}
                    unit="°C"
                  />
                  <StatTableRow
                    label={t("Temp CPU (1 Hz)")}
                    stat={thermal?.cpuTempSamplesC}
                    unit="°C"
                  />
                  <StatTableRow
                    label={t("Potencia package")}
                    stat={thermal?.cpuPackagePowerW}
                    unit="W"
                  />
                  <StatTableRow
                    label={t("Potencia platform")}
                    stat={thermal?.cpuPlatformPowerW}
                    unit="W"
                  />
                  <StatTableRow
                    label={t("Clock CPU")}
                    stat={thermal?.cpuCoreClockMhz}
                    unit="MHz"
                  />
                  <StatTableRow label={t("Carga GPU")} stat={thermal?.gpuLoadPct} unit="%" />
                  <StatTableRow label={t("Potencia GPU")} stat={thermal?.gpuPowerW} unit="W" />
                </tbody>
              </table>
            </section>
          </div>

          <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-2">
            <section className="panel px-4 py-3.5">
              <div className="flex items-baseline justify-between gap-2">
                <div className="label">{t("Top culpables ({hours} h)", { hours })}</div>
                <span className="num text-[10.5px] text-faint">
                  {t("{n} procesos", { n: report.topOffenders?.length ?? 0 })}
                </span>
              </div>
              <div className="mt-2">
                {!report.topOffenders || report.topOffenders.length === 0 ? (
                  <div className="py-2 text-[11.5px] text-faint">
                    {t("Sin procesos culpables de anomalías en esta ventana.")}
                  </div>
                ) : (
                  <div className="flex flex-col">
                    {report.topOffenders.map((item) => (
                      <button
                        key={item.processName}
                        type="button"
                        onClick={() => onInspectProcess({ name: item.processName })}
                        className="group flex items-center justify-between gap-2 border-b border-line-soft/60 py-1.5 text-left text-[11.5px] transition-colors last:border-b-0 hover:bg-white/[0.03]"
                      >
                        <div className="flex min-w-0 items-center gap-2">
                          <span className="truncate font-medium text-zinc-100 group-hover:text-healthy">
                            {item.processName}
                          </span>
                          <Badge tone={item.criticalCount > 0 ? "critical" : "warning"}>
                            {kindLabel(item.topKind, lang)}
                          </Badge>
                          <Search className="h-3 w-3 shrink-0 text-faint opacity-0 transition-opacity group-hover:opacity-100" />
                        </div>
                        <span className="num shrink-0 text-[11px] text-muted">
                          {item.count === 1 ? t("1 evento") : t("{n} eventos", { n: item.count })}
                          {item.criticalCount > 0
                            ? ` · ${t("{n} crít.", { n: item.criticalCount })}`
                            : ""}
                        </span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            </section>

            <section className="panel px-4 py-3.5">
              <div className="flex items-baseline justify-between gap-2">
                <div className="label">{t("Drenaje en suspensión (Modern Standby)")}</div>
                <span className="num text-[10.5px] text-faint">
                  {report.sleepDrain?.avgDrainPctPerHour != null
                    ? t("{rate}%/h prom", {
                        rate: fmtNum(report.sleepDrain.avgDrainPctPerHour, 1),
                      })
                    : t("sin sesiones")}
                </span>
              </div>
              <div className="mt-2">
                {!report.sleepDrain || report.sleepDrain.sessions.length === 0 ? (
                  <div className="py-2 text-[11.5px] text-faint">
                    {t("Sin sesiones de suspensión con descarga detectadas en esta ventana.")}
                  </div>
                ) : (
                  <div className="flex flex-col">
                    {report.sleepDrain.sessions.map((session, idx) => {
                      const rateTone =
                        session.drainPctPerHour >= 3
                          ? "text-critical"
                          : session.drainPctPerHour >= 1.5
                            ? "text-warning"
                            : "text-healthy";
                      return (
                        <div
                          key={`${session.sleepStartLocal}-${idx}`}
                          className="flex flex-wrap items-center justify-between gap-2 border-b border-line-soft/60 py-1.5 text-[11.5px] last:border-b-0"
                        >
                          <div className="flex items-center gap-2">
                            <span className="num text-zinc-200">
                              {session.startPct.toFixed(0)}% → {session.endPct.toFixed(0)}%
                            </span>
                            <span className="num text-[11px] text-faint">
                              ({Math.round(session.durationMinutes)} min)
                            </span>
                          </div>
                          <div className="flex items-center gap-2.5">
                            <span className={`num font-medium ${rateTone}`}>
                              -{session.drainPctPerHour.toFixed(1)}%/h
                            </span>
                            <span className="num text-[10.5px] text-faint">
                              {session.wakeLocal.slice(11, 16)}
                            </span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </section>
          </div>

          <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-2">
            <section className="panel px-4 py-3.5">
              <div className="flex items-baseline justify-between gap-2">
                <div className="label">{t("Episodios de CPU limitada")}</div>
                <span className="num text-[10.5px] text-faint">
                  {report.throttle.count} · {report.throttle.totalSeconds} s
                </span>
              </div>
              <div className="mt-2">
                <EpisodeList
                  episodes={report.throttle.episodes}
                  empty={t("Sin episodios de throttling en esta ventana.")}
                  kind="throttle"
                />
              </div>
            </section>
            <section className="panel px-4 py-3.5">
              <div className="flex items-baseline justify-between gap-2">
                <div className="label">{t("Carga sostenida (ventilador)")}</div>
                <span className="num text-[10.5px] text-faint">
                  {report.fanLoad.count} · {report.fanLoad.totalSeconds} s
                </span>
              </div>
              <div className="mt-2">
                <EpisodeList
                  episodes={report.fanLoad.recent}
                  empty={t("Sin episodios de carga sostenida en esta ventana.")}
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
