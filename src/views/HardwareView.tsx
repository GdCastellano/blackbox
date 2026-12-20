import { useCallback, useEffect, useMemo, useState } from "react";
import { LoaderCircle, Search } from "lucide-react";

import { DvrBar, type DvrSelection } from "../components/dvr/DvrBar";
import {
  LaptopBlueprint,
  type ChassisTelemetry,
  type HardwareComponentId,
} from "../components/hardware/LaptopBlueprint";
import { ViewHeader } from "../components/layout/ViewHeader";
import { Badge, type BadgeTone } from "../components/ui/Badge";
import { BrandWordmark } from "../components/ui/BrandLogos";
import { clock, fmtInt, fmtNum } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { api } from "../lib/ipc";
import { toneDotClass, type Tone } from "../lib/theme";
import type {
  ExtraSensor,
  HardwareProfile,
  LiveSnapshot,
  ProcessInspectionTarget,
  ProcessUsage,
  Sample,
  Settings,
} from "../lib/types";

function toneBadge(
  tone: Tone,
  t: (text: string) => string,
): { label: string; badge: BadgeTone } {
  if (tone === "critical") return { label: t("Crítico"), badge: "critical" };
  if (tone === "warning") return { label: t("Exigido"), badge: "warning" };
  if (tone === "healthy") return { label: t("Normal"), badge: "healthy" };
  return { label: t("Sin sensor"), badge: "neutral" };
}

function levelTone(value: number | null | undefined, warn: number, critical: number): Tone {
  if (value == null) return "neutral";
  if (value >= critical) return "critical";
  if (value > warn) return "warning";
  return "healthy";
}

function ssdTone(sample: Sample, settings: Settings): Tone {
  if (sample.diskLatencyMs == null) return "neutral";
  const throughput = (sample.diskReadMbS ?? 0) + (sample.diskWriteMbS ?? 0);
  if (
    sample.diskLatencyMs > settings.ssdLatencyMs &&
    throughput < settings.ssdThroughputCeilingMbS
  ) {
    return sample.diskLatencyMs >= settings.ssdLatencyCriticalMs ? "critical" : "warning";
  }
  if (sample.ssdTempC != null && sample.ssdTempC >= settings.thermalLimitC) {
    return sample.ssdTempC >= settings.thermalCriticalC ? "critical" : "warning";
  }
  return "healthy";
}

function worstTone(a: Tone, b: Tone): Tone {
  const rank: Record<Tone, number> = { neutral: 0, healthy: 1, warning: 2, critical: 3 };
  return rank[a] >= rank[b] ? a : b;
}

export function HardwareView({
  live,
  settings,
  onInspectProcess,
}: {
  live: LiveSnapshot | null;
  settings: Settings;
  onInspectProcess: (target: ProcessInspectionTarget) => void;
}) {
  const { t } = useI18n();
  const components: { id: HardwareComponentId; label: string }[] = [
    { id: "cpu", label: t("CPU") },
    { id: "fan", label: t("Ventilador") },
    { id: "ram", label: t("RAM") },
    { id: "ssd", label: t("SSD NVMe") },
    { id: "battery", label: t("Batería") },
  ];
  const [selected, setSelected] = useState<HardwareComponentId>("cpu");
  const [extras, setExtras] = useState<ExtraSensor[]>([]);
  const [profile, setProfile] = useState<HardwareProfile | null>(null);
  const [dvr, setDvr] = useState<DvrSelection | null>(null);
  const handleDvrChange = useCallback((selection: DvrSelection | null) => {
    setDvr(selection);
  }, []);

  useEffect(() => {
    let cancelled = false;
    api
      .hardwareProfile()
      .then((data) => {
        if (!cancelled) setProfile(data);
      })
      .catch(() => {
        /* falls back to generic labels */
      });
    return () => {
      cancelled = true;
    };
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

  const extraMap = useMemo(() => {
    const map = new Map<string, ExtraSensor>();
    for (const item of extras) map.set(item.key, item);
    return map;
  }, [extras]);

  const latest = live?.latest ?? null;
  const sample = dvr?.sample ?? latest?.sample ?? null;
  const session = live?.session ?? null;
  const isDvr = dvr != null;

  if (!live || !sample || !session) {
    return (
      <div>
        <ViewHeader title={t("Hardware")} />
        <div className="panel flex items-center justify-center gap-2.5 py-16 text-[12.5px] text-muted">
          <LoaderCircle className="h-4 w-4 animate-spin text-faint" />
          {t("Esperando telemetría del equipo...")}
        </div>
      </div>
    );
  }

  const cpuTemp = sample.cpuTempC ?? extraMap.get("cpu_package_temp_c")?.value ?? null;
  const cpuPower = extraMap.get("cpu_package_power_w")?.value ?? null;
  const cpuClock = extraMap.get("cpu_core_clock_mhz")?.value ?? sample.cpuFreqMhz ?? null;
  const gpuLoad = extraMap.get("gpu_load_pct")?.value ?? null;
  const batCharge = extraMap.get("battery_charge_pct")?.value ?? null;
  const batDegradation = extraMap.get("battery_degradation_pct")?.value ?? null;
  const batPower = extraMap.get("battery_power_w")?.value ?? null;
  const batRemainingMwh = extraMap.get("battery_remaining_mwh")?.value ?? null;
  const batDesignedMwh = extraMap.get("battery_designed_mwh")?.value ?? null;

  const cpuLoadTone = levelTone(sample.cpuPct, settings.cpuSustainedPct, settings.cpuCriticalPct);
  const cpuTempTone = levelTone(cpuTemp, settings.thermalLimitC, settings.thermalCriticalC);
  const cpuTone = worstTone(cpuLoadTone, cpuTempTone);

  // Fan tone uses real RPM if available, or sustained CPU load proxy otherwise.
  const fanTone: Tone =
    sample.fanRpm != null
      ? levelTone(sample.fanRpm, 3500, 4800)
      : levelTone(sample.cpuPct, settings.fanLoadCpuPct, settings.cpuCriticalPct);

  // Map CPU load or RPM to smooth impeller spin speed (0.45s fast .. 3.2s idle).
  const fanIntensity =
    sample.fanRpm != null
      ? Math.min(1, Math.max(0, sample.fanRpm / 5000))
      : Math.min(1, Math.max(0, sample.cpuPct / 100));
  const fanSpinSec = Number((3.0 - fanIntensity * 2.55).toFixed(2));

  const ramTone = levelTone(sample.ramPct, settings.ramPressurePct, settings.ramCriticalPct);
  const diskTone = ssdTone(sample, settings);

  const batTone: Tone =
    batCharge == null
      ? "neutral"
      : batCharge <= 15
        ? "critical"
        : batCharge <= 30 || (batDegradation != null && batDegradation >= 25)
          ? "warning"
          : "healthy";

  const throughput = (sample.diskReadMbS ?? 0) + (sample.diskWriteMbS ?? 0);

  const primaryDisk = profile?.disks?.[0] ?? null;
  const ram0 = profile?.ramModules?.[0] ?? null;
  const ram1 = profile?.ramModules?.[1] ?? null;
  const systemLabel =
    profile && (profile.systemVendor || profile.systemModel)
      ? `${profile.systemVendor} ${profile.systemModel}`.trim()
      : t("Sistema detectado");
  const shortCpu = profile?.cpuName
    ? profile.cpuName.replace(/\(R\)|\(TM\)|@.*/gi, "").replace(/\s+/g, " ").trim().slice(0, 24)
    : t("{n} hilos", { n: session.cpuCores });

  const batHealth =
    batDegradation != null ? (100 - batDegradation).toFixed(0) : null;

  const chassis: ChassisTelemetry = {
    systemLabel,
    cpuVendor: profile?.cpuVendor,
    cpuLabel: profile?.cpuVendor ? `${profile.cpuVendor.toLowerCase()} · ${shortCpu}` : shortCpu,
    ramLeftLabel: ram0
      ? `${ram0.manufacturer} · ${ram0.capacityGb.toFixed(0)} GB (${sample.ramPct.toFixed(0)}%)`
      : `RAM · ${sample.ramPct.toFixed(0)}%`,
    ramRightLabel: ram1
      ? `${ram1.manufacturer} · ${ram1.capacityGb.toFixed(0)} GB`
      : profile && profile.ramModules.length === 1
        ? t("Slot libre")
        : t("SO-DIMM"),
    ssdLabel: primaryDisk
      ? `${primaryDisk.brand} ${primaryDisk.sizeGb.toFixed(0)} GB`
      : t("NVMe SSD"),
    ssdSubLabel: t("{rate} MB/s · cola {queue}", {
      rate: throughput.toFixed(1),
      queue: fmtNum(sample.diskQueueLength, 1),
    }),
    batteryLabel: profile?.batteryName
      ? `${profile.systemVendor ? `${profile.systemVendor.toUpperCase()} · ` : ""}${profile.batteryName}`
      : t("BATERÍA"),
    cpu: {
      tone: cpuTone,
      primaryText: `${sample.cpuPct.toFixed(0)}%`,
      secondaryText:
        cpuTemp != null
          ? `${cpuTemp.toFixed(0)} °C${cpuPower != null ? ` · ${cpuPower.toFixed(1)} W` : ""}`
          : cpuClock != null
            ? `${(cpuClock / 1000).toFixed(2)} GHz`
            : t("{n} hilos", { n: session.cpuCores }),
      loadRatio: sample.cpuPct / 100,
    },
    fan: {
      tone: fanTone,
      primaryText:
        sample.fanRpm != null
          ? `${Math.round(sample.fanRpm)} rpm`
          : fanTone === "critical"
            ? t("ALTA")
            : fanTone === "warning"
              ? t("ACTIVO")
              : t("SUAVE"),
      loadRatio: fanIntensity,
      spinDurationSec: fanSpinSec,
    },
    ram: {
      tone: ramTone,
      primaryText: `${sample.ramPct.toFixed(0)}%`,
      secondaryText: `${sample.ramUsedGb.toFixed(1)} / ${session.ramTotalGb.toFixed(0)} GB`,
      loadRatio: sample.ramPct / 100,
    },
    ssd: {
      tone: diskTone,
      primaryText: sample.diskLatencyMs != null ? `${sample.diskLatencyMs.toFixed(1)} ms` : "--",
      secondaryText: t("{rate} MB/s · cola {queue}", {
        rate: throughput.toFixed(1),
        queue: fmtNum(sample.diskQueueLength, 1),
      }),
      loadRatio: Math.min(1, (sample.diskLatencyMs ?? 0) / settings.ssdLatencyCriticalMs),
    },
    battery: {
      tone: batTone,
      primaryText: batCharge != null ? `${batCharge.toFixed(0)}%` : "--",
      secondaryText:
        batPower != null
          ? batHealth != null
            ? t("{power} W · salud {health}%", {
                power: batPower.toFixed(1),
                health: batHealth,
              })
            : `${batPower.toFixed(1)} W`
          : batHealth != null
            ? t("Salud {health}%", { health: batHealth })
            : t("Requiere LibreHardwareMonitor"),
      loadRatio: batCharge != null ? batCharge / 100 : 0,
    },
  };

  const processes = dvr?.processes ?? latest?.topProcesses ?? [];
  const relevantProcesses: ProcessUsage[] = useMemo(() => {
    const copy = [...processes];
    if (selected === "ram") {
      copy.sort((a, b) => b.ramMb - a.ramMb);
    } else if (selected === "ssd") {
      copy.sort((a, b) => b.diskReadMbS + b.diskWriteMbS - (a.diskReadMbS + a.diskWriteMbS));
    } else {
      copy.sort((a, b) => b.cpuPct - a.cpuPct);
    }
    return copy.slice(0, 4);
  }, [processes, selected]);

  const activeVisual = chassis[selected];
  const badgeInfo = toneBadge(activeVisual.tone, t);

  const detailRows: { label: string; value: string }[] = (() => {
    switch (selected) {
      case "cpu":
        return [
          { label: t("Uso actual"), value: `${sample.cpuPct.toFixed(1)}%` },
          { label: t("Temperatura"), value: cpuTemp != null ? `${cpuTemp.toFixed(1)} °C` : "--" },
          { label: t("Frecuencia"), value: cpuClock != null ? `${fmtInt(cpuClock)} MHz` : "--" },
          { label: t("Potencia"), value: cpuPower != null ? `${cpuPower.toFixed(1)} W` : "--" },
          { label: t("GPU integrada"), value: gpuLoad != null ? `${gpuLoad.toFixed(0)}%` : "--" },
          {
            label: t("Umbral aviso / crítico"),
            value: `${settings.cpuSustainedPct}% / ${settings.cpuCriticalPct}%`,
          },
        ];
      case "fan":
        return [
          {
            label: t("Velocidad RPM"),
            value:
              sample.fanRpm != null
                ? `${Math.round(sample.fanRpm)} rpm`
                : t("Proxy por carga"),
          },
          { label: t("Carga CPU actual"), value: `${sample.cpuPct.toFixed(1)}%` },
          { label: t("Temperatura CPU"), value: cpuTemp != null ? `${cpuTemp.toFixed(1)} °C` : "--" },
          {
            label: t("Umbral carga sostenida"),
            value: t("> {pct}% en {secs} s", {
              pct: settings.fanLoadCpuPct,
              secs: settings.fanLoadWindowSeconds,
            }),
          },
        ];
      case "ram":
        return [
          {
            label: t("En uso"),
            value: `${sample.ramUsedGb.toFixed(2)} GB (${sample.ramPct.toFixed(1)}%)`,
          },
          { label: t("Total instalada"), value: `${session.ramTotalGb.toFixed(1)} GB` },
          {
            label: t("Memoria commit"),
            value:
              sample.commitPct != null
                ? `${fmtNum(sample.commitUsedGb, 1)} GB (${sample.commitPct.toFixed(0)}%)`
                : "--",
          },
          {
            label: t("Umbral aviso / crítico"),
            value: `${settings.ramPressurePct}% / ${settings.ramCriticalPct}%`,
          },
        ];
      case "ssd":
        return [
          {
            label: t("Latencia promedio"),
            value: sample.diskLatencyMs != null ? `${sample.diskLatencyMs.toFixed(1)} ms` : "--",
          },
          {
            label: t("Latencia L / E"),
            value: `${fmtNum(sample.diskReadLatencyMs, 1)} / ${fmtNum(sample.diskWriteLatencyMs, 1)} ms`,
          },
          {
            label: t("Lectura / Escritura"),
            value: `${fmtNum(sample.diskReadMbS, 2)} / ${fmtNum(sample.diskWriteMbS, 2)} MB/s`,
          },
          { label: t("Cola de disco"), value: fmtNum(sample.diskQueueLength, 2) },
          {
            label: t("Temperatura SSD"),
            value: sample.ssdTempC != null ? `${sample.ssdTempC.toFixed(1)} °C` : "--",
          },
          {
            label: t("Umbral aviso / crítico"),
            value: `${settings.ssdLatencyMs} / ${settings.ssdLatencyCriticalMs} ms`,
          },
        ];
      case "battery":
        return [
          {
            label: t("Carga actual"),
            value: batCharge != null ? `${batCharge.toFixed(1)}%` : "--",
          },
          {
            label: t("Salud estimada"),
            value: batDegradation != null ? `${(100 - batDegradation).toFixed(1)}%` : "--",
          },
          {
            label: t("Consumo / carga"),
            value: batPower != null ? `${batPower.toFixed(1)} W` : "--",
          },
          {
            label: t("Capacidad restante"),
            value: batRemainingMwh != null ? `${(batRemainingMwh / 1000).toFixed(1)} Wh` : "--",
          },
          {
            label: t("Diseño original"),
            value: batDesignedMwh != null ? `${(batDesignedMwh / 1000).toFixed(1)} Wh` : "41.0 Wh",
          },
        ];
    }
  })();

  const selectedMeta = components.find((c) => c.id === selected) ?? components[0];

  return (
    <div>
      <ViewHeader
        title={t("Hardware")}
        actions={
          <div className="flex items-center gap-2 text-[11.5px] text-muted">
            <span
              className={`h-1.5 w-1.5 rounded-full ${isDvr ? "bg-warning" : "live-dot bg-healthy"}`}
            />
            <span>{isDvr ? t("Historial") : t("En vivo")}</span>
            <span className="num text-faint">· {clock(sample.ts)}</span>
          </div>
        }
      />

      <DvrBar onSelectionChange={handleDvrChange} />

      <div className="mb-3 flex flex-wrap items-center gap-1.5">
        {components.map(({ id, label }) => {
          const active = selected === id;
          const comp = chassis[id];
          return (
            <button
              key={id}
              type="button"
              onClick={() => setSelected(id)}
              aria-pressed={active}
              className={`inline-flex h-8 items-center gap-2 rounded-md border px-3 text-[11.5px] transition-colors ${
                active
                  ? "border-line bg-white/[0.07] font-medium text-ink"
                  : "border-line-soft bg-white/[0.015] text-muted hover:border-line hover:text-ink"
              }`}
            >
              <span className={`h-1.5 w-1.5 rounded-full ${toneDotClass[comp.tone]}`} />
              <span>{label}</span>
              <span className="num text-[10.5px] text-faint">{comp.primaryText}</span>
            </button>
          );
        })}
      </div>

      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-[minmax(0,1fr)_320px]">
        <LaptopBlueprint data={chassis} selected={selected} onSelect={setSelected} />

        <aside className="panel flex flex-col gap-4 p-4">
          <div className="flex items-center justify-between gap-2 border-b border-line-soft pb-3">
            <div className="flex min-w-0 items-center gap-2">
              <h2 className="text-[14px] font-semibold tracking-tight text-ink">
                {selectedMeta.label}
              </h2>
              {selected === "cpu" && profile?.cpuVendor?.toUpperCase() === "INTEL" ? (
                <BrandWordmark brand="intel" />
              ) : null}
              {selected === "ssd" && primaryDisk?.brand === "Kingston" ? (
                <BrandWordmark brand="kingston" />
              ) : null}
              {selected === "ssd" && primaryDisk?.brand === "KIOXIA" ? (
                <BrandWordmark brand="kioxia" />
              ) : null}
              {selected === "battery" &&
              profile?.systemVendor?.toUpperCase().includes("DELL") ? (
                <BrandWordmark brand="dell" />
              ) : null}
            </div>
            <Badge tone={badgeInfo.badge} dot>
              {badgeInfo.label}
            </Badge>
          </div>

          {selected === "ram" && profile && profile.ramModules.length > 0 ? (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-md bg-white/[0.02] px-2.5 py-2 text-[10.5px]">
              {profile.ramModules.map((mod, idx) => (
                <div key={`${mod.partNumber}-${idx}`} className="flex items-center gap-1.5">
                  {mod.manufacturer === "Micron" ? (
                    <BrandWordmark brand="micron" />
                  ) : mod.manufacturer === "Samsung" ? (
                    <BrandWordmark brand="samsung" />
                  ) : (
                    <span className="font-medium text-zinc-200">{mod.manufacturer}</span>
                  )}
                  <span className="num text-faint">
                    {mod.capacityGb.toFixed(0)} GB
                    {mod.speedMhz ? ` @ ${mod.speedMhz}` : ""}
                  </span>
                </div>
              ))}
            </div>
          ) : null}

          {selected === "ssd" && primaryDisk ? (
            <div className="flex items-center justify-between gap-2 rounded-md bg-white/[0.02] px-2.5 py-2 text-[10.5px] text-faint">
              <span className="num truncate">{primaryDisk.model}</span>
              <span className="num shrink-0 text-muted">{primaryDisk.sizeGb.toFixed(0)} GB</span>
            </div>
          ) : null}

          <dl className="divide-y divide-line-soft/60 text-[11.5px]">
            {detailRows.map((row) => (
              <div key={row.label} className="flex items-baseline justify-between gap-3 py-1.5">
                <dt className="text-muted">{row.label}</dt>
                <dd className="num text-right text-zinc-200">{row.value}</dd>
              </div>
            ))}
          </dl>

          {selected !== "battery" ? (
            <div className="border-t border-line-soft pt-3">
              <div className="label mb-2">
                {selected === "ssd"
                  ? t("Procesos con más I/O")
                  : selected === "ram"
                    ? t("Procesos con más RAM")
                    : t("Procesos con más CPU")}
              </div>
              {relevantProcesses.length === 0 ? (
                <div className="text-[11.5px] text-faint">{t("Sin actividad destacada.")}</div>
              ) : (
                <div className="flex flex-col gap-1">
                  {relevantProcesses.map((proc) => (
                    <button
                      key={proc.pid}
                      type="button"
                      onClick={() => onInspectProcess({ pid: proc.pid, name: proc.name })}
                      className="group flex items-center justify-between gap-2 rounded px-1.5 py-1 text-left text-[11.5px] transition-colors hover:bg-white/[0.04]"
                    >
                      <span className="flex min-w-0 items-center gap-1.5">
                        <span className="truncate text-zinc-200 group-hover:text-healthy">
                          {proc.name}
                        </span>
                        <Search className="h-3 w-3 shrink-0 text-faint opacity-0 transition-opacity group-hover:opacity-100" />
                      </span>
                      <span className="num shrink-0 text-[11px] text-muted">
                        {selected === "ram"
                          ? `${proc.ramMb.toFixed(0)} MB`
                          : selected === "ssd"
                            ? `${(proc.diskReadMbS + proc.diskWriteMbS).toFixed(2)} MB/s`
                            : `${proc.cpuPct.toFixed(1)}%`}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          ) : null}
        </aside>
      </div>
    </div>
  );
}
