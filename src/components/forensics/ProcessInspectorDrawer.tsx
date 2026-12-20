import { useEffect, useState } from "react";
import {
  Check,
  Copy,
  FileCode2,
  GitBranch,
  Globe,
  LoaderCircle,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  X,
} from "lucide-react";

import { Badge } from "../ui/Badge";
import { humanDurationMs } from "../../lib/format";
import { useI18n } from "../../lib/i18n";
import { api, errorMessage } from "../../lib/ipc";
import type {
  ProcessInspectionMatch,
  ProcessInspectionResult,
  ProcessInspectionTarget,
} from "../../lib/types";

function formatBytes(bytes: number | undefined): string {
  if (bytes == null || !Number.isFinite(bytes)) return "--";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function SignatureBadge({ match }: { match: ProcessInspectionMatch }) {
  const { t } = useI18n();
  const sig = match.file?.signature;
  if (!sig) {
    return (
      <Badge tone="neutral">
        <ShieldQuestion className="h-3 w-3" />
        {t("Sin firma verificable")}
      </Badge>
    );
  }
  const valid = sig.valid === true || sig.status === "Valid";
  if (valid) {
    return (
      <Badge tone="healthy">
        <ShieldCheck className="h-3 w-3" />
        {t("Firmado")}
      </Badge>
    );
  }
  return (
    <Badge tone="warning">
      <ShieldAlert className="h-3 w-3" />
      {sig.status ?? t("Sin firmar")}
    </Badge>
  );
}

export function ProcessInspectorDrawer({
  target,
  onClose,
}: {
  target: ProcessInspectionTarget | null;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ProcessInspectionResult | null>(null);
  const [copiedSha, setCopiedSha] = useState(false);

  useEffect(() => {
    if (!target) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    setResult(null);
    setCopiedSha(false);

    api
      .inspectProcess(target.pid ?? null, target.name)
      .then((data) => {
        if (!cancelled) setResult(data);
      })
      .catch((err) => {
        if (!cancelled) setError(errorMessage(err));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [target]);

  useEffect(() => {
    if (!target) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [target, onClose]);

  if (!target) return null;

  const match = result?.matches?.[0] ?? null;
  const tcp = match?.network?.tcp ?? [];
  const udp = match?.network?.udp ?? [];
  const indicators = match?.indicators ?? [];
  const parentChain = match?.parentChain ?? [];

  const copySha = (sha: string) => {
    void navigator.clipboard?.writeText(sha);
    setCopiedSha(true);
    window.setTimeout(() => setCopiedSha(false), 1800);
  };

  return (
    <div
      className="fixed inset-0 z-40 flex justify-end bg-black/55 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-label={t("Inspector forense de {name}", { name: target.name })}
      onClick={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div className="flex h-full w-full max-w-[460px] flex-col border-l border-line bg-[#0d0d10] shadow-2xl">
        <header className="flex items-start justify-between gap-3 border-b border-line px-5 py-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="truncate text-[15px] font-semibold tracking-tight text-ink">
                {match?.name ?? target.name}
              </h2>
              {match ? <SignatureBadge match={match} /> : null}
            </div>
            <div className="num mt-1 text-[11px] text-faint">
              {match?.pid != null
                ? t("PID {pid}", { pid: match.pid })
                : target.pid != null
                  ? t("PID {pid}", { pid: target.pid })
                  : t("Inspección por nombre")}
              {match?.file?.version?.company ? ` · ${match.file.version.company}` : ""}
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={t("Cerrar inspector forense")}
            className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-line bg-white/[0.02] text-muted transition-colors hover:bg-white/[0.06] hover:text-ink"
          >
            <X className="h-4 w-4" />
          </button>
        </header>

        <div className="flex-1 overflow-y-auto px-5 py-4">
          {loading ? (
            <div className="flex items-center justify-center gap-2.5 py-16 text-[12px] text-muted">
              <LoaderCircle className="h-4 w-4 animate-spin text-faint" />
              {t("Analizando binario, firma y red...")}
            </div>
          ) : error ? (
            <div className="panel border-critical/30 px-4 py-3 text-[12px] text-critical">
              {t("No se pudo inspeccionar el proceso: {error}", { error })}
            </div>
          ) : !match ? (
            <div className="panel px-4 py-4 text-[12px] text-muted">
              {t("El proceso ya no está activo en memoria.")}
              {result?.prevalence ? (
                <div className="num mt-2 text-[11px] text-faint">
                  {t("Visto en {samples} muestras (24 h) · {anomalies} anomalías (7 d)", {
                    samples: result.prevalence.samples24h ?? 0,
                    anomalies: result.prevalence.anomalies7d ?? 0,
                  })}
                </div>
              ) : null}
            </div>
          ) : (
            <div className="flex flex-col gap-4">
              {indicators.length > 0 ? (
                <section className="rounded-lg border border-warning/30 bg-warning/[0.06] px-3.5 py-2.5">
                  <div className="label text-warning">{t("Señales heurísticas")}</div>
                  <ul className="mt-1.5 flex flex-col gap-1 text-[11.5px] text-zinc-200">
                    {indicators.map((item, idx) => (
                      <li key={idx}>• {item}</li>
                    ))}
                  </ul>
                </section>
              ) : null}

              <section className="panel px-4 py-3">
                <div className="label mb-2 flex items-center gap-1.5">
                  <FileCode2 className="h-3.5 w-3.5 text-faint" />
                  {t("Binario y firma")}
                </div>
                <dl className="flex flex-col gap-2 text-[11.5px]">
                  <div>
                    <dt className="text-[10.5px] text-faint">{t("Ruta ejecutable")}</dt>
                    <dd className="num mt-0.5 break-all text-zinc-200 select-all">
                      {match.exePath ?? t("No accesible (proceso protegido)")}
                    </dd>
                  </div>
                  {match.file?.signature?.signer ? (
                    <div>
                      <dt className="text-[10.5px] text-faint">{t("Firmante Authenticode")}</dt>
                      <dd className="mt-0.5 text-zinc-200">{match.file.signature.signer}</dd>
                    </div>
                  ) : null}
                  {match.file?.sha256 ? (
                    <div>
                      <dt className="text-[10.5px] text-faint">{t("SHA-256")}</dt>
                      <dd className="mt-0.5 flex items-center gap-2">
                        <span className="num min-w-0 flex-1 truncate text-[10.5px] text-zinc-300">
                          {match.file.sha256}
                        </span>
                        <button
                          type="button"
                          onClick={() => copySha(match.file!.sha256!)}
                          className="inline-flex h-6 shrink-0 items-center gap-1 rounded border border-line bg-white/[0.02] px-2 text-[10.5px] text-muted hover:bg-white/[0.06] hover:text-ink"
                        >
                          {copiedSha ? (
                            <>
                              <Check className="h-3 w-3 text-healthy" />
                              {t("Copiado")}
                            </>
                          ) : (
                            <>
                              <Copy className="h-3 w-3" />
                              {t("Copiar")}
                            </>
                          )}
                        </button>
                      </dd>
                    </div>
                  ) : null}
                  <div className="grid grid-cols-2 gap-3 pt-1">
                    <div>
                      <dt className="text-[10.5px] text-faint">{t("Tamaño")}</dt>
                      <dd className="num mt-0.5 text-zinc-200">
                        {formatBytes(match.file?.sizeBytes)}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-[10.5px] text-faint">{t("Tiempo activo")}</dt>
                      <dd className="num mt-0.5 text-zinc-200">
                        {match.uptimeSeconds != null
                          ? humanDurationMs(match.uptimeSeconds * 1000)
                          : "--"}
                      </dd>
                    </div>
                  </div>
                  {match.cmdLine ? (
                    <div className="pt-1">
                      <dt className="text-[10.5px] text-faint">{t("Línea de comandos")}</dt>
                      <dd className="num mt-0.5 break-all rounded bg-bg/70 px-2 py-1.5 text-[10.5px] text-muted select-all">
                        {match.cmdLine}
                      </dd>
                    </div>
                  ) : null}
                </dl>
              </section>

              {parentChain.length > 0 ? (
                <section className="panel px-4 py-3">
                  <div className="label mb-2 flex items-center gap-1.5">
                    <GitBranch className="h-3.5 w-3.5 text-faint" />
                    {t("Cadena de procesos padre")}
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                    {parentChain.map((node, i) => (
                      <span key={`${node.pid}-${i}`} className="inline-flex items-center gap-1.5">
                        {i > 0 ? <span className="text-faint">→</span> : null}
                        <span className="num rounded border border-line-soft bg-white/[0.02] px-2 py-0.5 text-zinc-200">
                          {node.name}{" "}
                          <span className="text-[10px] text-faint">({node.pid})</span>
                        </span>
                      </span>
                    ))}
                  </div>
                </section>
              ) : null}

              <section className="panel px-4 py-3">
                <div className="label mb-2 flex items-center justify-between">
                  <span className="flex items-center gap-1.5">
                    <Globe className="h-3.5 w-3.5 text-faint" />
                    {t("Conexiones de red")}
                  </span>
                  <span className="num text-[10.5px] text-faint">
                    {t("{tcp} TCP · {udp} UDP", { tcp: tcp.length, udp: udp.length })}
                  </span>
                </div>
                {tcp.length === 0 && udp.length === 0 ? (
                  <div className="text-[11.5px] text-faint">{t("Sin sockets abiertos ahora.")}</div>
                ) : (
                  <div className="flex max-h-40 flex-col gap-1 overflow-y-auto text-[11px]">
                    {tcp.slice(0, 12).map((conn, idx) => (
                      <div
                        key={`tcp-${idx}`}
                        className="num flex items-center justify-between gap-2 border-b border-line-soft/50 py-1 last:border-b-0"
                      >
                        <span className="truncate text-zinc-200">
                          {conn.remote ?? conn.local ?? "--"}
                        </span>
                        <span className="shrink-0 text-[10px] text-faint">{conn.state ?? "TCP"}</span>
                      </div>
                    ))}
                    {udp.slice(0, 6).map((conn, idx) => (
                      <div
                        key={`udp-${idx}`}
                        className="num flex items-center justify-between gap-2 border-b border-line-soft/50 py-1 last:border-b-0"
                      >
                        <span className="truncate text-zinc-300">{conn.local ?? "--"}</span>
                        <span className="shrink-0 text-[10px] text-faint">UDP</span>
                      </div>
                    ))}
                  </div>
                )}
              </section>

              {match.prevalence ? (
                <section className="panel px-4 py-3">
                  <div className="label mb-1.5">{t("Historial en BlackBox")}</div>
                  <div className="num flex flex-wrap gap-x-4 gap-y-1 text-[11.5px] text-muted">
                    <span>
                      {t("24 h:")}{" "}
                      <strong className="text-zinc-200">
                        {match.prevalence.samples24h ?? 0}
                      </strong>{" "}
                      {t("muestras")}
                    </span>
                    <span>
                      {t("7 d:")}{" "}
                      <strong className="text-zinc-200">
                        {match.prevalence.anomalies7d ?? 0}
                      </strong>{" "}
                      {t("anomalías")}
                    </span>
                  </div>
                </section>
              ) : null}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
