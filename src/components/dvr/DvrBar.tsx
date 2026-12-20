import { useEffect, useState } from "react";
import type { CSSProperties } from "react";
import { History, LoaderCircle, Radio } from "lucide-react";

import { clock, smartTime } from "../../lib/format";
import { useI18n } from "../../lib/i18n";
import { api } from "../../lib/ipc";
import type { ProcessUsage, Sample } from "../../lib/types";

export interface DvrSelection {
  sample: Sample;
  history: Sample[];
  processes: ProcessUsage[];
}

const PRESETS = [15, 60, 360, 1440];

export function DvrBar({
  jumpTs,
  onClearJump,
  onSelectionChange,
}: {
  jumpTs?: number | null;
  onClearJump?: () => void;
  onSelectionChange: (selection: DvrSelection | null) => void;
}) {
  const { t } = useI18n();
  const [mode, setMode] = useState<"live" | "dvr">(jumpTs ? "dvr" : "live");
  const [minutes, setMinutes] = useState<number>(15);
  const [samples, setSamples] = useState<Sample[]>([]);
  const [index, setIndex] = useState<number>(0);
  const [loading, setLoading] = useState(false);

  // Jump straight to an anomaly timestamp when requested.
  useEffect(() => {
    if (!jumpTs) return;
    setMode("dvr");
    let cancelled = false;
    setLoading(true);
    const fromMs = jumpTs - 120_000;
    const toMs = Math.min(Date.now(), jumpTs + 60_000);
    api
      .telemetryRange(fromMs, toMs, 900)
      .then((range) => {
        if (cancelled) return;
        setSamples(range.samples);
        if (range.samples.length > 0) {
          let bestIdx = range.samples.length - 1;
          let bestDiff = Infinity;
          range.samples.forEach((s, i) => {
            const diff = Math.abs(s.ts - jumpTs);
            if (diff < bestDiff) {
              bestDiff = diff;
              bestIdx = i;
            }
          });
          setIndex(bestIdx);
        }
      })
      .catch(() => {
        if (!cancelled) setSamples([]);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [jumpTs]);

  // Load range when user switches to DVR manually or changes preset.
  useEffect(() => {
    if (mode === "live") {
      onSelectionChange(null);
      return;
    }
    if (jumpTs) return;
    let cancelled = false;
    setLoading(true);
    const toMs = Date.now();
    const fromMs = toMs - minutes * 60_000;
    api
      .telemetryRange(fromMs, toMs, 900)
      .then((range) => {
        if (cancelled) return;
        setSamples(range.samples);
        setIndex(Math.max(range.samples.length - 1, 0));
      })
      .catch(() => {
        if (!cancelled) setSamples([]);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [mode, minutes, jumpTs, onSelectionChange]);

  // Fetch top processes for the scrubbed sample and notify parent.
  useEffect(() => {
    if (mode !== "dvr") return;
    const sample = samples[index];
    if (!sample) {
      onSelectionChange(null);
      return;
    }
    const windowStart = Math.max(0, index - 59);
    const historySlice = samples.slice(windowStart, index + 1);
    let cancelled = false;
    api
      .sampleProcesses(sample.id)
      .then((processes) => {
        if (!cancelled) {
          onSelectionChange({ sample, history: historySlice, processes });
        }
      })
      .catch(() => {
        if (!cancelled) {
          onSelectionChange({ sample, history: historySlice, processes: [] });
        }
      });
    return () => {
      cancelled = true;
    };
  }, [mode, samples, index, onSelectionChange]);

  // Keyboard arrow scrubbing while in DVR mode.
  useEffect(() => {
    if (mode !== "dvr" || samples.length === 0) return;
    const onKey = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      if (target && ["INPUT", "TEXTAREA", "SELECT"].includes(target.tagName)) return;
      if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
      event.preventDefault();
      setIndex((curr) =>
        Math.min(Math.max(curr + (event.key === "ArrowLeft" ? -1 : 1), 0), samples.length - 1),
      );
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [mode, samples.length]);

  const switchToLive = () => {
    onClearJump?.();
    setMode("live");
    onSelectionChange(null);
  };

  const switchPreset = (nextMinutes: number) => {
    onClearJump?.();
    setMinutes(nextMinutes);
    setMode("dvr");
  };

  const lastIdx = Math.max(samples.length - 1, 0);
  const safeIdx = Math.min(Math.max(index, 0), lastIdx);
  const current = samples[safeIdx] ?? null;
  const fillPct = lastIdx > 0 ? (safeIdx / lastIdx) * 100 : 100;

  const presetLabel = (value: number): string => {
    switch (value) {
      case 15:
        return t("15 m");
      case 60:
        return t("1 h");
      case 360:
        return t("6 h");
      default:
        return t("24 h");
    }
  };

  return (
    <div className="mb-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1 rounded-md border border-line p-0.5 text-[11px]">
          <button
            type="button"
            onClick={switchToLive}
            aria-pressed={mode === "live"}
            className={`inline-flex h-6 items-center gap-1.5 rounded px-2.5 transition-colors ${
              mode === "live"
                ? "bg-healthy/15 font-medium text-healthy"
                : "text-muted hover:text-ink"
            }`}
          >
            <Radio className="h-3 w-3" />
            {t("En vivo")}
          </button>
          {PRESETS.map((presetMinutes) => {
            const active = mode === "dvr" && !jumpTs && minutes === presetMinutes;
            return (
              <button
                key={presetMinutes}
                type="button"
                onClick={() => switchPreset(presetMinutes)}
                aria-pressed={active}
                className={`h-6 rounded px-2 transition-colors ${
                  active ? "bg-white/[0.08] font-medium text-ink" : "text-muted hover:text-ink"
                }`}
              >
                {presetLabel(presetMinutes)}
              </button>
            );
          })}
        </div>

        {mode === "dvr" ? (
          <div className="flex items-center gap-2 text-[11px]">
            {loading ? <LoaderCircle className="h-3.5 w-3.5 animate-spin text-faint" /> : null}
            <History className="h-3.5 w-3.5 text-warning" />
            <span className="num text-zinc-200">
              {current ? smartTime(current.ts) : t("Sin muestras en este rango")}
            </span>
            <span className="hidden text-[10.5px] text-faint sm:inline">
              {t("← → segundo a segundo")}
            </span>
          </div>
        ) : null}
      </div>

      {mode === "dvr" && samples.length > 1 ? (
        <div className="panel mt-2 flex items-center gap-3 px-3.5 py-2">
          <span className="num w-[62px] shrink-0 text-[10.5px] text-faint">
            {clock(samples[0].ts)}
          </span>
          <input
            type="range"
            className="scrubber flex-1"
            min={0}
            max={lastIdx}
            step={1}
            value={safeIdx}
            aria-label={t("Rebobinar línea de tiempo")}
            onChange={(event) => setIndex(Number(event.target.value))}
            style={{ "--fill": `${fillPct}%` } as CSSProperties}
          />
          <span className="num w-[62px] shrink-0 text-right text-[10.5px] text-zinc-200">
            {clock(samples[lastIdx].ts)}
          </span>
        </div>
      ) : null}
    </div>
  );
}
