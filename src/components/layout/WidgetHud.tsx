import { useEffect, useState } from "react";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { Maximize2, Pin, X } from "lucide-react";

import { useI18n } from "../../lib/i18n";
import { api, onTick } from "../../lib/ipc";
import { temperatureTone } from "../../lib/sensors";
import type { LiveSnapshot, Settings } from "../../lib/types";

export function WidgetHud() {
  const { t } = useI18n();
  const [live, setLive] = useState<LiveSnapshot | null>(null);
  const [gpuPct, setGpuPct] = useState<number | null>(null);
  const [settings, setSettings] = useState<Settings | null>(null);

  useEffect(() => {
    let disposed = false;
    void api.liveSnapshot(5).then((snap) => {
      if (!disposed) setLive(snap);
    });
    void api
      .getSettings()
      .then((value) => {
        if (!disposed) setSettings(value);
      })
      .catch(() => {
        /* thermal thresholds are optional */
      });
    const refreshGpu = () => {
      void api
        .sensorSnapshot()
        .then((snap) => {
          if (disposed) return;
          const gpu = snap.values.find((v) => v.key === "gpu_load_pct");
          setGpuPct(gpu ? gpu.value : null);
        })
        .catch(() => {
          /* optional */
        });
    };
    refreshGpu();
    const gpuTimer = window.setInterval(refreshGpu, 5000);

    let unlisten: (() => void) | undefined;
    void onTick((payload) => {
      setLive((prev) => (prev ? { ...prev, latest: payload } : prev));
    }).then((fn) => {
      if (disposed) fn();
      else unlisten = fn;
    });
    return () => {
      disposed = true;
      window.clearInterval(gpuTimer);
      unlisten?.();
    };
  }, []);

  const sample = live?.latest?.sample ?? null;
  const cpu = sample ? `${sample.cpuPct.toFixed(0)}%` : "--";
  const ram = sample ? `${sample.ramPct.toFixed(0)}%` : "--";
  const temp = sample?.cpuTempC != null ? `${sample.cpuTempC.toFixed(0)}°C` : null;
  const tempTone = settings ? temperatureTone(sample?.cpuTempC, settings) : "neutral";
  const tempClass =
    tempTone === "critical"
      ? "font-semibold text-critical"
      : tempTone === "warning"
        ? "font-semibold text-warning"
        : "text-zinc-100";
  const ssd = sample?.diskLatencyMs != null ? `${sample.diskLatencyMs.toFixed(0)}ms` : "--";
  const ssdHot = (sample?.diskLatencyMs ?? 0) >= 200;
  const cpuHot = (sample?.cpuPct ?? 0) >= 90;

  return (
    <div
      data-tauri-drag-region
      onMouseDown={(e) => {
        if (e.button === 0 && !(e.target as HTMLElement).closest("button")) {
          void getCurrentWindow().startDragging();
        }
      }}
      className="flex h-full w-full cursor-move items-center justify-between gap-2 rounded-xl border border-line/90 bg-[#09090b]/92 px-3 text-[11.5px] text-ink shadow-xl select-none backdrop-blur-md"
    >
      <div data-tauri-drag-region className="flex items-center gap-2">
        <span className="live-dot h-2 w-2 shrink-0 rounded-full bg-healthy" />
        {temp ? (
          <>
            <span className="num flex items-baseline gap-1" title={t("Temperatura CPU")}>
              <span className="text-[9.5px] text-faint">{t("TEMP")}</span>
              <span className={tempClass}>{temp}</span>
            </span>
            <span className="text-line">·</span>
          </>
        ) : null}
        <span className="num flex items-baseline gap-1">
          <span className="text-[9.5px] text-faint">CPU</span>
          <span className={cpuHot ? "font-semibold text-critical" : "text-zinc-100"}>{cpu}</span>
        </span>
        {gpuPct != null ? (
          <>
            <span className="text-line">·</span>
            <span className="num flex items-baseline gap-1">
              <span className="text-[9.5px] text-faint">GPU</span>
              <span className="text-zinc-100">{gpuPct.toFixed(0)}%</span>
            </span>
          </>
        ) : null}
        <span className="text-line">·</span>
        <span className="num flex items-baseline gap-1">
          <span className="text-[9.5px] text-faint">RAM</span>
          <span className="text-zinc-100">{ram}</span>
        </span>
        <span className="text-line">·</span>
        <span className="num flex items-baseline gap-1">
          <span className="text-[9.5px] text-faint">SSD</span>
          <span className={ssdHot ? "font-semibold text-critical" : "text-zinc-100"}>{ssd}</span>
        </span>
      </div>

      <div className="flex items-center gap-0.5">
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
