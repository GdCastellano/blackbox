import { useEffect, useRef, useState } from "react";
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Gauge,
  LoaderCircle,
  RefreshCw,
  TriangleAlert,
  Waves,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";

import { fmtNum, smartTime } from "../../lib/format";
import { useI18n } from "../../lib/i18n";
import { api } from "../../lib/ipc";
import type { NetworkStats, SpeedTestResult } from "../../lib/types";
import { runSpeedTest } from "./speedTest";

function NetTile({
  label,
  icon: Icon,
  value,
  unit,
  sub,
}: {
  label: string;
  icon: LucideIcon;
  value: string;
  unit: string;
  sub: string;
}) {
  return (
    <div className="panel flex min-h-[112px] min-w-0 flex-col px-4 pt-3.5 pb-3">
      <div className="flex items-center justify-between gap-2">
        <span className="label flex items-center gap-1.5">
          <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-faint" />
          {label}
        </span>
        <Icon className="h-3.5 w-3.5 shrink-0 text-faint" strokeWidth={1.7} />
      </div>
      <div className="mt-2.5 flex items-baseline gap-1.5">
        <span className="num text-[24px] leading-none font-medium tracking-tight text-ink">
          {value}
        </span>
        <span className="num text-[11.5px] text-muted">{unit}</span>
      </div>
      <div className="num mt-2 truncate text-[11px] text-faint" title={sub}>
        {sub}
      </div>
    </div>
  );
}

export function InternetPanel({ network }: { network: NetworkStats | null }) {
  const { t } = useI18n();
  const [lastResult, setLastResult] = useState<SpeedTestResult | null>(null);
  const [running, setRunning] = useState(false);
  const [failed, setFailed] = useState(false);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    let cancelled = false;
    void api
      .getLastSpeedTest()
      .then((result) => {
        if (!cancelled) setLastResult(result);
      })
      .catch(() => {
        // The last result is optional; a missing row must not break the view.
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(
    () => () => {
      abortRef.current?.abort();
    },
    [],
  );

  const handleRun = async () => {
    if (running) return;
    const controller = new AbortController();
    abortRef.current = controller;
    setRunning(true);
    setFailed(false);
    try {
      const measured = await runSpeedTest(controller.signal);
      const saved = await api.recordSpeedTest({
        downMbps: measured.downMbps,
        upMbps: measured.upMbps,
        latencyMs: network?.latencyMs ?? null,
        jitterMs: network?.jitterMs ?? null,
        lossPct: network?.lossPct ?? null,
      });
      if (!controller.signal.aborted) setLastResult(saved);
    } catch {
      if (!controller.signal.aborted) setFailed(true);
    } finally {
      if (abortRef.current === controller) abortRef.current = null;
      if (!controller.signal.aborted) setRunning(false);
    }
  };

  const missing = t("Sin datos");
  return (
    <section className="mt-4" aria-label={t("Internet")}>
      <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-baseline gap-2">
          <span className="label">{t("Internet")}</span>
          <span className="text-[11px] text-faint">
            {network ? t("En tiempo real") : missing}
          </span>
        </div>
        <button
          type="button"
          onClick={() => void handleRun()}
          disabled={running}
          aria-busy={running}
          className="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-md border border-line bg-white/[0.03] px-3 text-[11.5px] font-medium text-zinc-200 transition-colors hover:bg-white/[0.06] disabled:opacity-40"
        >
          {running ? (
            <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
          ) : (
            <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.8} />
          )}
          {running ? t("Midiendo…") : t("Test de velocidad")}
        </button>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
        <NetTile
          label={t("Descarga")}
          icon={ArrowDown}
          value={fmtNum(network?.rxMbps, 2, "--")}
          unit="Mbps"
          sub={network?.rxMbps == null ? missing : t("Tráfico entrante")}
        />
        <NetTile
          label={t("Subida")}
          icon={ArrowUp}
          value={fmtNum(network?.txMbps, 2, "--")}
          unit="Mbps"
          sub={network?.txMbps == null ? missing : t("Tráfico saliente")}
        />
        <NetTile
          label={t("Latencia")}
          icon={Activity}
          value={fmtNum(network?.latencyMs, 1, "--")}
          unit="ms"
          sub={network?.latencyMs == null ? missing : t("Sondeo TCP cada segundo")}
        />
        <NetTile
          label={t("Jitter")}
          icon={Waves}
          value={fmtNum(network?.jitterMs, 1, "--")}
          unit="ms"
          sub={network?.jitterMs == null ? missing : t("Variación entre sondeos")}
        />
        <NetTile
          label={t("Pérdida")}
          icon={Gauge}
          value={fmtNum(network?.lossPct, 1, "--")}
          unit="%"
          sub={network?.lossPct == null ? missing : t("Últimos {n} sondeos", { n: 20 })}
        />
      </div>

      <div className="mt-2 space-y-1 text-[11px]" aria-live="polite" aria-atomic="true">
        {running ? (
          <p className="flex items-center gap-1.5 text-muted">
            <LoaderCircle className="h-3 w-3 animate-spin text-faint" />
            {t("Midiendo velocidad contra Cloudflare…")}
          </p>
        ) : null}
        {failed ? (
          <p role="alert" className="flex items-center gap-1.5 text-critical">
            <TriangleAlert className="h-3 w-3 shrink-0" />
            {t("No se pudo completar el test de velocidad. Revisa tu conexión e inténtalo de nuevo.")}
          </p>
        ) : null}
        {!running && lastResult ? (
          <p className="num flex flex-wrap items-center gap-x-2 text-faint">
            <span>{t("Último test: {time}", { time: smartTime(lastResult.ts) })}</span>
            <span className="text-muted">
              {t("↓ {down} Mbps · ↑ {up} Mbps · Latencia {latency} ms", {
                down: lastResult.downMbps.toFixed(2),
                up: lastResult.upMbps.toFixed(2),
                latency: fmtNum(lastResult.latencyMs, 1, "--"),
              })}
            </span>
          </p>
        ) : null}
        {!running && !failed && !lastResult ? (
          <p className="text-faint">
            {t("Aún no hay un test de velocidad guardado. Usa el botón Test de velocidad para medir tu conexión.")}
          </p>
        ) : null}
      </div>
    </section>
  );
}
