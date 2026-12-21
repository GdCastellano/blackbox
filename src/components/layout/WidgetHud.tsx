import { Fragment, useEffect, useRef, useState } from "react";
import { LogicalSize } from "@tauri-apps/api/dpi";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { Maximize2, Pin, X } from "lucide-react";

import { useI18n } from "../../lib/i18n";
import { api, onTick } from "../../lib/ipc";
import {
  DEFAULT_HUD_ITEMS,
  effectiveHudItems,
  type HudItemId,
} from "../../lib/personalization";
import { temperatureTone } from "../../lib/sensors";
import type { ExtraSensor, LiveSnapshot, Settings } from "../../lib/types";

const HUD_HEIGHT = 42;
const NEUTRAL_VALUE = "text-zinc-100";

function formatMbps(value: number | null | undefined): string {
  if (value == null || !Number.isFinite(value)) return "--";
  return `${value >= 10 ? value.toFixed(1) : value.toFixed(2)} Mbps`;
}

interface HudMetric {
  id: HudItemId;
  label: string;
  value: string;
  valueClass: string;
  title?: string;
}

export function WidgetHud() {
  const { t } = useI18n();
  const [live, setLive] = useState<LiveSnapshot | null>(null);
  const [sensors, setSensors] = useState<ExtraSensor[]>([]);
  const [settings, setSettings] = useState<Settings | null>(null);
  const leftRef = useRef<HTMLDivElement>(null);
  const rightRef = useRef<HTMLDivElement>(null);
  const appliedWidthRef = useRef(0);

  useEffect(() => {
    let disposed = false;
    void api.liveSnapshot(5).then((snap) => {
      if (!disposed) setLive(snap);
    });
    const refreshSlow = () => {
      void api
        .sensorSnapshot()
        .then((snap) => {
          if (!disposed) setSensors(snap.values);
        })
        .catch(() => {
          /* optional */
        });
      void api
        .getSettings()
        .then((value) => {
          if (!disposed) setSettings(value);
        })
        .catch(() => {
          /* thermal thresholds and layout are optional */
        });
    };
    refreshSlow();
    const slowTimer = window.setInterval(refreshSlow, 5000);

    let unlisten: (() => void) | undefined;
    void onTick((payload) => {
      setLive((prev) => (prev ? { ...prev, latest: payload } : prev));
    }).then((fn) => {
      if (disposed) fn();
      else unlisten = fn;
    });
    return () => {
      disposed = true;
      window.clearInterval(slowTimer);
      unlisten?.();
    };
  }, []);

  const sample = live?.latest?.sample ?? null;
  const network = live?.latest?.network ?? null;
  const extras = new Map(sensors.map((sensor) => [sensor.key, sensor.value]));
  const gpuPct = extras.get("gpu_load_pct") ?? null;
  const batteryPct = extras.get("battery_charge_pct") ?? null;
  const items = settings ? effectiveHudItems(settings) : [...DEFAULT_HUD_ITEMS];

  const metricFor = (id: HudItemId): HudMetric => {
    switch (id) {
      case "temp": {
        const tone = settings ? temperatureTone(sample?.cpuTempC, settings) : "neutral";
        return {
          id,
          label: t("TEMP"),
          value: sample?.cpuTempC != null ? `${sample.cpuTempC.toFixed(0)}°C` : "--",
          valueClass:
            tone === "critical"
              ? "font-semibold text-critical"
              : tone === "warning"
                ? "font-semibold text-warning"
                : NEUTRAL_VALUE,
          title: t("Temperatura CPU"),
        };
      }
      case "cpu":
        return {
          id,
          label: "CPU",
          value: sample ? `${sample.cpuPct.toFixed(0)}%` : "--",
          valueClass: (sample?.cpuPct ?? 0) >= 90 ? "font-semibold text-critical" : NEUTRAL_VALUE,
        };
      case "gpu":
        return {
          id,
          label: "GPU",
          value: gpuPct != null ? `${gpuPct.toFixed(0)}%` : "--",
          valueClass: NEUTRAL_VALUE,
        };
      case "ram":
        return {
          id,
          label: "RAM",
          value: sample ? `${sample.ramPct.toFixed(0)}%` : "--",
          valueClass: NEUTRAL_VALUE,
        };
      case "ssd":
        return {
          id,
          label: "SSD",
          value: sample?.diskLatencyMs != null ? `${sample.diskLatencyMs.toFixed(0)}ms` : "--",
          valueClass:
            (sample?.diskLatencyMs ?? 0) >= 200
              ? "font-semibold text-critical"
              : NEUTRAL_VALUE,
        };
      case "battery":
        return {
          id,
          label: t("BAT"),
          value: batteryPct != null ? `${batteryPct.toFixed(0)}%` : "--",
          valueClass: NEUTRAL_VALUE,
        };
      case "netDown":
        return {
          id,
          label: t("RED ↓"),
          value: formatMbps(network?.rxMbps),
          valueClass: NEUTRAL_VALUE,
        };
      case "netUp":
        return {
          id,
          label: t("RED ↑"),
          value: formatMbps(network?.txMbps),
          valueClass: NEUTRAL_VALUE,
        };
      case "netLatency":
        return {
          id,
          label: t("LAT"),
          value: network?.latencyMs != null ? `${network.latencyMs.toFixed(0)}ms` : "--",
          valueClass: NEUTRAL_VALUE,
        };
    }
  };

  const metrics = items.map(metricFor);
  const metricsKey = metrics
    .map((metric) => `${metric.id}:${metric.label}:${metric.value}`)
    .join("|");

  useEffect(() => {
    const left = leftRef.current;
    const right = rightRef.current;
    if (!left || !right) return;
    const needed = Math.min(
      960,
      Math.max(180, Math.ceil(left.scrollWidth + right.scrollWidth + 24 + 8 + 2)),
    );
    if (Math.abs(needed - appliedWidthRef.current) < 1) return;
    appliedWidthRef.current = needed;
    void getCurrentWindow()
      .setSize(new LogicalSize(needed, HUD_HEIGHT))
      .catch(() => {
        /* the current width stays usable */
      });
  }, [metricsKey]);

  return (
    <div
      data-tauri-drag-region
      onMouseDown={(event) => {
        if (event.button === 0 && !(event.target as HTMLElement).closest("button")) {
          void getCurrentWindow().startDragging();
        }
      }}
      className="flex h-full w-full cursor-move items-center justify-between gap-2 overflow-hidden rounded-xl border border-line/90 bg-[#09090b]/92 px-3 text-[11.5px] text-ink shadow-xl select-none backdrop-blur-md"
    >
      <div
        ref={leftRef}
        data-tauri-drag-region
        className="flex shrink-0 items-center gap-2 whitespace-nowrap"
      >
        <span className="live-dot h-2 w-2 shrink-0 rounded-full bg-healthy" />
        {metrics.map((metric, index) => (
          <Fragment key={metric.id}>
            {index > 0 ? <span className="text-line">·</span> : null}
            <span className="num flex items-baseline gap-1" title={metric.title}>
              <span className="text-[9.5px] text-faint">{metric.label}</span>
              <span className={metric.valueClass}>{metric.value}</span>
            </span>
          </Fragment>
        ))}
      </div>

      <div ref={rightRef} className="flex shrink-0 items-center gap-0.5">
        <button
          type="button"
          onClick={() => void api.setWidgetClickThrough(true)}
          title={t("Fijar (deja pasar clics; ciérralo desde la bandeja)")}
          aria-label="Fijar widget"
          className="inline-flex h-5 w-5 items-center justify-center rounded text-faint transition-colors hover:bg-white/[0.08] hover:text-healthy"
        >
          <Pin className="h-3 w-3" />
        </button>
        <button
          type="button"
          onClick={() => void api.openMainWindow()}
          title="Abrir BlackBox"
          aria-label="Abrir BlackBox"
          className="inline-flex h-5 w-5 items-center justify-center rounded text-faint transition-colors hover:bg-white/[0.08] hover:text-ink"
        >
          <Maximize2 className="h-3 w-3" />
        </button>
        <button
          type="button"
          onClick={() => void api.toggleWidget()}
          title="Cerrar widget"
          aria-label="Cerrar widget"
          className="inline-flex h-5 w-5 items-center justify-center rounded text-faint transition-colors hover:bg-white/[0.08] hover:text-ink"
        >
          <X className="h-3 w-3" />
        </button>
      </div>
    </div>
  );
}
