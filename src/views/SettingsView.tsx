import { useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { Check, Copy, LoaderCircle, RotateCcw, Save, Send, Trash2 } from "lucide-react";

import { ViewHeader } from "../components/layout/ViewHeader";
import { Badge, type BadgeTone } from "../components/ui/Badge";
import { HermesIcon } from "../components/ui/BrandLogos";
import { FieldRow, NumberField } from "../components/ui/NumberField";
import { Toast, useToast } from "../components/ui/Toast";
import { Toggle } from "../components/ui/Toggle";
import { dateTime, fmtNum, kindLabel, smartTime } from "../lib/format";
import { api, errorMessage } from "../lib/ipc";
import type {
  AlertStatus,
  AlertSuppression,
  LearnedRule,
  McpStatus,
  RuntimeInfo,
  Settings,
} from "../lib/types";

type SettingsTab = "thresholds" | "integrations" | "learning" | "system";

const TABS: { id: SettingsTab; label: string }[] = [
  { id: "thresholds", label: "Umbrales" },
  { id: "integrations", label: "MCP y Hermes" },
  { id: "learning", label: "Aprendizaje" },
  { id: "system", label: "Sistema y datos" },
];

const VERDICT_META: Record<string, { label: string; tone: BadgeTone }> = {
  benign: { label: "Normal", tone: "healthy" },
  expected: { label: "Esperada", tone: "healthy" },
  suspicious: { label: "Sospechosa", tone: "warning" },
  malicious: { label: "Maliciosa", tone: "critical" },
};

function verdictMeta(verdict: string): { label: string; tone: BadgeTone } {
  return VERDICT_META[verdict] ?? { label: verdict, tone: "neutral" };
}

function sourceLabel(source: string): string {
  return source === "user" ? "Vos" : source === "hermes" ? "Hermes" : source;
}

function SettingsSection({
  title,
  icon,
  description,
  children,
}: {
  title: string;
  icon?: ReactNode;
  description?: string;
  children: ReactNode;
}) {
  return (
    <section className="panel px-5 py-4">
      <div>
        <h2 className="flex items-center gap-2 text-[13.5px] font-semibold tracking-tight text-ink">
          {icon}
          <span>{title}</span>
        </h2>
        {description ? (
          <p className="mt-0.5 text-[11.5px] leading-snug text-faint">{description}</p>
        ) : null}
      </div>
      <div className="mt-3.5">{children}</div>
    </section>
  );
}

type McpClient = "hermes" | "claude" | "codex" | "gemini" | "cursor" | "grok" | "http";

function McpSnippets({ port }: { port: number }) {
  const [client, setClient] = useState<McpClient>("hermes");
  const [copied, setCopied] = useState(false);

  const url = `http://127.0.0.1:${port}/mcp`;
  const snippets: Record<McpClient, { hint: string; code: string }> = {
    hermes: {
      hint: "Pegar en ~/.hermes/config.yaml bajo mcp_servers:",
      code: `mcp_servers:\n  blackbox:\n    url: ${url}\n    timeout: 30\n    connect_timeout: 5`,
    },
    claude: {
      hint: "Claude Code CLI (o claude_desktop_config.json):",
      code: `claude mcp add --transport http blackbox ${url}`,
    },
    codex: {
      hint: "Pegar en ~/.codex/config.toml:",
      code: `[mcp_servers.blackbox]\nurl = "${url}"\nstartup_timeout_sec = 5\ntool_timeout_sec = 30`,
    },
    gemini: {
      hint: "Pegar en ~/.gemini/settings.json:",
      code: JSON.stringify({ mcpServers: { blackbox: { httpUrl: url } } }, null, 2),
    },
    cursor: {
      hint: "Pegar en ~/.cursor/mcp.json:",
      code: JSON.stringify({ mcpServers: { blackbox: { url, type: "http" } } }, null, 2),
    },
    grok: {
      hint: "Cliente MCP compatible (Grok / OpenAI / custom):",
      code: JSON.stringify(
        {
          type: "mcp",
          server_label: "blackbox",
          server_url: url,
          require_approval: "never",
        },
        null,
        2,
      ),
    },
    http: {
      hint: "Endpoint Streamable HTTP (solo loopback):",
      code: url,
    },
  };

  const labels: { id: McpClient; label: string }[] = [
    { id: "hermes", label: "Hermes" },
    { id: "claude", label: "Claude" },
    { id: "codex", label: "Codex" },
    { id: "gemini", label: "Gemini" },
    { id: "cursor", label: "Cursor" },
    { id: "grok", label: "Grok" },
    { id: "http", label: "HTTP" },
  ];

  const handleCopy = () => {
    void navigator.clipboard?.writeText(snippets[client].code);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1600);
  };

  return (
    <div className="mt-3.5 border-t border-line-soft pt-3">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-0.5 rounded-md border border-line p-0.5 text-[11px]">
          {labels.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                setClient(item.id);
                setCopied(false);
              }}
              className={`h-6 rounded px-2 transition-colors ${
                client === item.id
                  ? "bg-white/[0.08] font-medium text-ink"
                  : "text-muted hover:text-ink"
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex h-7 items-center gap-1.5 rounded-md border border-line bg-white/[0.02] px-2.5 text-[11px] text-zinc-200 transition-colors hover:bg-white/[0.06]"
        >
          {copied ? (
            <>
              <Check className="h-3 w-3 text-healthy" />
              Copiado
            </>
          ) : (
            <>
              <Copy className="h-3 w-3 text-faint" />
              Copiar
            </>
          )}
        </button>
      </div>
      <div className="mb-1.5 text-[10.5px] text-faint">{snippets[client].hint}</div>
      <pre className="num overflow-x-auto rounded-md border border-line-soft bg-bg/70 px-3 py-2.5 text-[11px] leading-relaxed text-zinc-300">
        {snippets[client].code}
      </pre>
    </div>
  );
}

export function SettingsView({
  settings,
  runtime,
  onSaved,
}: {
  settings: Settings;
  runtime: RuntimeInfo;
  onSaved: (settings: Settings) => void;
}) {
  const [tab, setTab] = useState<SettingsTab>("thresholds");
  const [draft, setDraft] = useState<Settings>(settings);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [autostart, setAutostart] = useState<boolean | null>(null);
  const [autostartBusy, setAutostartBusy] = useState(false);
  const [mcpStatus, setMcpStatus] = useState<McpStatus | null>(null);
  const [alertStatus, setAlertStatus] = useState<AlertStatus | null>(null);
  const [testingAlert, setTestingAlert] = useState(false);
  const [rules, setRules] = useState<LearnedRule[]>([]);
  const [suppressions, setSuppressions] = useState<AlertSuppression[]>([]);
  const [ruleBusyId, setRuleBusyId] = useState<number | null>(null);
  const { toast, showToast, dismiss } = useToast();

  useEffect(() => {
    setDraft(settings);
  }, [settings]);

  const refreshLearning = () => {
    api
      .listLearnedRules()
      .then((list) => setRules(list))
      .catch(() => {
        /* learning panel falls back to empty state */
      });
    api
      .listSuppressions(10)
      .then((list) => setSuppressions(list))
      .catch(() => {
        /* recent suppressions list stays hidden */
      });
  };

  useEffect(() => {
    let cancelled = false;
    api
      .getAutostart()
      .then((value) => {
        if (!cancelled) setAutostart(value);
      })
      .catch((err) => {
        if (!cancelled) {
          showToast(`No se pudo consultar el inicio con Windows: ${errorMessage(err)}`, "error");
        }
      });

    const refreshMcpStatus = () => {
      api
        .mcpStatus()
        .then((status) => {
          if (!cancelled) setMcpStatus(status);
        })
        .catch(() => {
          /* keep previous status */
        });
    };
    const refreshAlertStatus = () => {
      api
        .alertStatus()
        .then((status) => {
          if (!cancelled) setAlertStatus(status);
        })
        .catch(() => {
          /* keep previous status */
        });
    };

    refreshMcpStatus();
    refreshAlertStatus();
    refreshLearning();
    const onFocus = () => {
      refreshMcpStatus();
      refreshAlertStatus();
      refreshLearning();
    };
    window.addEventListener("focus", onFocus);
    return () => {
      cancelled = true;
      window.removeEventListener("focus", onFocus);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const dirty = useMemo(() => JSON.stringify(draft) !== JSON.stringify(settings), [draft, settings]);

  const update = (patch: Partial<Settings>) => {
    setDraft((previous) => ({ ...previous, ...patch }));
    setSaveError(null);
  };

  const handleSave = async () => {
    setSaving(true);
    setSaveError(null);
    try {
      const saved = await api.updateSettings(draft);
      setDraft(saved);
      onSaved(saved);
      try {
        setMcpStatus(await api.mcpStatus());
      } catch {
        /* keep previous status */
      }
      try {
        setAlertStatus(await api.alertStatus());
      } catch {
        /* keep previous status */
      }
      refreshLearning();
      showToast("Ajustes guardados", "success");
    } catch (err) {
      const message = errorMessage(err);
      setSaveError(message);
      showToast(`No se pudieron guardar los ajustes: ${message}`, "error");
    } finally {
      setSaving(false);
    }
  };

  const handleAutostart = async (next: boolean) => {
    setAutostartBusy(true);
    try {
      const value = await api.setAutostart(next);
      setAutostart(value);
      showToast(value ? "Inicio con Windows activado" : "Inicio con Windows desactivado", "success");
    } catch (err) {
      showToast(`No se pudo cambiar el inicio con Windows: ${errorMessage(err)}`, "error");
    } finally {
      setAutostartBusy(false);
    }
  };

  const handleTestAlert = async () => {
    setTestingAlert(true);
    try {
      const result = await api.sendTestAlert(draft);
      if (result.ok) {
        showToast(`Alerta de prueba aceptada por Hermes (HTTP ${result.statusCode ?? 200})`, "success");
      } else {
        showToast(`La alerta de prueba falló: ${result.error ?? "error desconocido"}`, "error");
      }
      try {
        setAlertStatus(await api.alertStatus());
      } catch {
        /* keep previous status */
      }
    } catch (err) {
      showToast(`No se pudo probar la alerta: ${errorMessage(err)}`, "error");
    } finally {
      setTestingAlert(false);
    }
  };

  const handleToggleRule = async (rule: LearnedRule) => {
    setRuleBusyId(rule.id);
    try {
      const next = !rule.enabled;
      await api.setLearnedRuleEnabled(rule.id, next);
      refreshLearning();
      showToast(
        next
          ? `Regla reactivada: ${kindLabel(rule.kind)} · ${rule.processName}`
          : `Regla pausada: ${kindLabel(rule.kind)} · ${rule.processName}`,
        "success",
      );
    } catch (err) {
      showToast(`No se pudo cambiar la regla: ${errorMessage(err)}`, "error");
    } finally {
      setRuleBusyId(null);
    }
  };

  const handleDeleteRule = async (rule: LearnedRule) => {
    setRuleBusyId(rule.id);
    try {
      await api.deleteLearnedRule(rule.id);
      refreshLearning();
      showToast(`Regla eliminada: ${kindLabel(rule.kind)} · ${rule.processName}`, "success");
    } catch (err) {
      showToast(`No se pudo eliminar la regla: ${errorMessage(err)}`, "error");
    } finally {
      setRuleBusyId(null);
    }
  };

  return (
    <div>
      <ViewHeader title="Ajustes" />

      <div
        role="tablist"
        aria-label="Secciones de ajustes"
        className="mb-4 flex flex-wrap items-center gap-1 border-b border-line pb-2"
      >
        {TABS.map((item) => {
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setTab(item.id)}
              className={`inline-flex h-8 items-center gap-2 rounded-md px-3 text-[12px] transition-colors ${
                active
                  ? "bg-white/[0.07] font-medium text-ink"
                  : "text-muted hover:bg-white/[0.03] hover:text-ink"
              }`}
            >
              <span>{item.label}</span>
              {item.id === "learning" && rules.length > 0 ? (
                <span className="num rounded bg-white/[0.06] px-1.5 text-[10px] leading-[16px] text-muted">
                  {rules.length}
                </span>
              ) : null}
            </button>
          );
        })}
      </div>

      <div className="flex flex-col gap-4">
        {tab === "thresholds" ? (
          <>
            <SettingsSection
              title="Anomalías principales"
              description="Reglas evaluadas cada segundo (1 Hz)."
            >
              <div className="grid grid-cols-1 gap-x-6 gap-y-5 sm:grid-cols-2 lg:grid-cols-4">
                <div>
                  <div className="label mb-2">SSD</div>
                  <div className="flex flex-col gap-2.5">
                    <NumberField
                      label="Latencia aviso"
                      unit="ms"
                      value={draft.ssdLatencyMs}
                      step={10}
                      min={1}
                      onChange={(value) => update({ ssdLatencyMs: value })}
                      hint="Dispara con latencia alta y transferencia por debajo del techo."
                    />
                    <NumberField
                      label="Latencia crítica"
                      unit="ms"
                      value={draft.ssdLatencyCriticalMs}
                      step={50}
                      min={1}
                      onChange={(value) => update({ ssdLatencyCriticalMs: value })}
                    />
                    <NumberField
                      label="Techo transferencia"
                      unit="MB/s"
                      value={draft.ssdThroughputCeilingMbS}
                      step={1}
                      min={0}
                      onChange={(value) => update({ ssdThroughputCeilingMbS: value })}
                      hint="Solo dispara si lectura + escritura está debajo de este valor."
                    />
                  </div>
                </div>
                <div>
                  <div className="label mb-2">CPU</div>
                  <div className="flex flex-col gap-2.5">
                    <NumberField
                      label="CPU sostenida"
                      unit="%"
                      value={draft.cpuSustainedPct}
                      step={1}
                      min={1}
                      max={100}
                      onChange={(value) => update({ cpuSustainedPct: value })}
                    />
                    <NumberField
                      label="Duración mínima"
                      unit="s"
                      value={draft.cpuSustainedSeconds}
                      step={1}
                      min={1}
                      max={600}
                      onChange={(value) => update({ cpuSustainedSeconds: Math.round(value) })}
                      hint="Segundos consecutivos por encima del umbral."
                    />
                    <NumberField
                      label="CPU crítica"
                      unit="%"
                      value={draft.cpuCriticalPct}
                      step={1}
                      min={1}
                      max={100}
                      onChange={(value) => update({ cpuCriticalPct: value })}
                    />
                  </div>
                </div>
                <div>
                  <div className="label mb-2">RAM</div>
                  <div className="flex flex-col gap-2.5">
                    <NumberField
                      label="Presión"
                      unit="%"
                      value={draft.ramPressurePct}
                      step={1}
                      min={1}
                      max={100}
                      onChange={(value) => update({ ramPressurePct: value })}
                    />
                    <NumberField
                      label="Crítica"
                      unit="%"
                      value={draft.ramCriticalPct}
                      step={1}
                      min={1}
                      max={100}
                      onChange={(value) => update({ ramCriticalPct: value })}
                    />
                  </div>
                </div>
                <div>
                  <div className="label mb-2">Térmica</div>
                  <div className="flex flex-col gap-2.5">
                    <NumberField
                      label="Límite"
                      unit="°C"
                      value={draft.thermalLimitC}
                      step={1}
                      min={20}
                      max={150}
                      onChange={(value) => update({ thermalLimitC: value })}
                      hint="Aplica cuando hay sensor térmico activo."
                    />
                    <NumberField
                      label="Crítico"
                      unit="°C"
                      value={draft.thermalCriticalC}
                      step={1}
                      min={20}
                      max={150}
                      onChange={(value) => update({ thermalCriticalC: value })}
                    />
                  </div>
                </div>
              </div>
            </SettingsSection>

            <SettingsSection
              title="Ventilador y throttling"
              description="Episodios informativos de carga sostenida y caída de frecuencia bajo carga."
            >
              <div className="grid grid-cols-1 gap-x-6 gap-y-5 lg:grid-cols-2">
                <div>
                  <div className="label mb-2">Ventilador (proxy por carga)</div>
                  <div className="grid grid-cols-2 gap-4">
                    <NumberField
                      label="CPU promedio"
                      unit="%"
                      value={draft.fanLoadCpuPct}
                      step={5}
                      min={0.5}
                      max={100}
                      onChange={(value) => update({ fanLoadCpuPct: value })}
                    />
                    <NumberField
                      label="Ventana"
                      unit="s"
                      value={draft.fanLoadWindowSeconds}
                      step={10}
                      min={10}
                      max={600}
                      onChange={(value) => update({ fanLoadWindowSeconds: Math.round(value) })}
                    />
                  </div>
                </div>
                <div>
                  <div className="label mb-2">CPU limitada (throttling)</div>
                  <div className="grid grid-cols-3 gap-4">
                    <NumberField
                      label="Carga mín."
                      unit="%"
                      value={draft.cpuThrottleLoadPct}
                      step={5}
                      min={1}
                      max={100}
                      onChange={(value) => update({ cpuThrottleLoadPct: value })}
                    />
                    <NumberField
                      label="Clock máx."
                      unit="MHz"
                      value={draft.cpuThrottleMaxMhz}
                      step={100}
                      min={200}
                      max={6000}
                      onChange={(value) => update({ cpuThrottleMaxMhz: value })}
                    />
                    <NumberField
                      label="Duración"
                      unit="s"
                      value={draft.cpuThrottleSeconds}
                      step={1}
                      min={1}
                      max={600}
                      onChange={(value) => update({ cpuThrottleSeconds: Math.round(value) })}
                    />
                  </div>
                </div>
              </div>
            </SettingsSection>
          </>
        ) : null}

        {tab === "integrations" ? (
          <>
            <SettingsSection
              title="Servidor MCP local"
              description="Conecta cualquier agente IA (Hermes, Claude, Codex, Gemini, Cursor o Grok) por loopback."
            >
              <div className="grid grid-cols-1 items-start gap-5 sm:grid-cols-[minmax(0,1fr)_180px]">
                <FieldRow
                  label="Activar servidor MCP"
                  description="Expone telemetría, sensores, forense de procesos y reportes a Hermes."
                >
                  <Toggle
                    checked={draft.mcpEnabled}
                    onChange={(value) => update({ mcpEnabled: value })}
                    label="Activar servidor MCP"
                  />
                </FieldRow>
                <NumberField
                  label="Puerto loopback"
                  unit="TCP"
                  value={draft.mcpPort}
                  step={1}
                  min={1024}
                  max={65535}
                  onChange={(value) => update({ mcpPort: Math.round(value) })}
                />
              </div>
              <div className="mt-3 flex items-center gap-2 rounded-md border border-line-soft bg-white/[0.015] px-3 py-2 text-[11.5px] text-muted">
                <span
                  className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                    mcpStatus?.running
                      ? "live-dot bg-healthy"
                      : mcpStatus?.lastError
                        ? "bg-critical"
                        : "bg-faint"
                  }`}
                />
                <span className="min-w-0 truncate">
                  {mcpStatus == null ? (
                    "Consultando estado..."
                  ) : mcpStatus.running ? (
                    <>
                      Activo en <span className="num text-healthy">{mcpStatus.address}</span>
                    </>
                  ) : mcpStatus.enabled ? (
                    <>
                      No iniciado{mcpStatus.lastError ? `: ${mcpStatus.lastError}` : ""}. Guardá
                      para reintentar en 127.0.0.1:{mcpStatus.port}.
                    </>
                  ) : (
                    <>Desactivado (127.0.0.1:{draft.mcpPort}/mcp).</>
                  )}
                </span>
              </div>
              <McpSnippets port={draft.mcpPort} />
            </SettingsSection>

            <SettingsSection
              title="Alertas Hermes (Telegram)"
              icon={<HermesIcon size={18} />}
              description="Envía webhooks firmados en anomalías nuevas o incidentes post-mortem."
            >
              <FieldRow
                label="Activar alertas vía Hermes"
                description="Respeta severidad mínima, cooldown y tope horario."
              >
                <Toggle
                  checked={draft.hermesAlertsEnabled}
                  onChange={(value) => update({ hermesAlertsEnabled: value })}
                  label="Activar alertas vía Hermes"
                />
              </FieldRow>

              <div className="mt-3 grid grid-cols-1 gap-4 sm:grid-cols-2">
                <label className="block min-w-0">
                  <span className="text-[11.5px] text-muted">URL del webhook (loopback)</span>
                  <input
                    type="url"
                    spellCheck={false}
                    autoComplete="off"
                    value={draft.hermesAlertsUrl}
                    onChange={(event) => update({ hermesAlertsUrl: event.target.value })}
                    placeholder="http://127.0.0.1:8644/webhooks/blackbox"
                    className="num mt-1.5 h-8 w-full rounded-md border border-line bg-bg/60 px-2.5 text-[11.5px] text-zinc-200 outline-none transition-colors focus:border-healthy/50"
                  />
                </label>
                <label className="block min-w-0">
                  <span className="text-[11.5px] text-muted">Secreto HMAC compartido</span>
                  <input
                    type="password"
                    spellCheck={false}
                    autoComplete="new-password"
                    value={draft.hermesAlertsSecret}
                    onChange={(event) => update({ hermesAlertsSecret: event.target.value })}
                    placeholder="Mínimo 16 caracteres (WEBHOOK_SECRET)"
                    className="num mt-1.5 h-8 w-full rounded-md border border-line bg-bg/60 px-2.5 text-[11.5px] text-zinc-200 outline-none transition-colors focus:border-healthy/50"
                  />
                </label>
              </div>

              <div className="mt-3 grid grid-cols-1 items-start gap-4 sm:grid-cols-3">
                <label className="block min-w-0">
                  <span className="text-[11.5px] text-muted">Severidad mínima</span>
                  <select
                    aria-label="Severidad mínima de alertas"
                    value={draft.hermesAlertsMinSeverity}
                    onChange={(event) =>
                      update({
                        hermesAlertsMinSeverity:
                          event.target.value === "critical" ? "critical" : "warning",
                      })
                    }
                    className="mt-1.5 h-8 w-full rounded-md border border-line bg-bg/60 px-2 text-[12px] text-zinc-200 outline-none focus:border-healthy/50"
                  >
                    <option value="warning">Advertencia</option>
                    <option value="critical">Crítica</option>
                  </select>
                </label>
                <NumberField
                  label="Cooldown"
                  unit="s"
                  value={draft.hermesAlertsCooldownSeconds}
                  step={60}
                  min={60}
                  max={86400}
                  onChange={(value) => update({ hermesAlertsCooldownSeconds: Math.round(value) })}
                  hint="Tiempo mínimo entre alertas del mismo tipo y proceso."
                />
                <NumberField
                  label="Tope por hora"
                  unit="/h"
                  value={draft.hermesAlertsMaxPerHour}
                  step={1}
                  min={1}
                  max={120}
                  onChange={(value) => update({ hermesAlertsMaxPerHour: Math.round(value) })}
                />
              </div>

              <div className="mt-3.5 flex flex-wrap items-center justify-between gap-3 rounded-md border border-line-soft bg-white/[0.015] px-3 py-2 text-[11.5px] text-muted">
                <div className="flex min-w-0 items-center gap-2">
                  <span
                    className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                      alertStatus == null
                        ? "bg-faint"
                        : alertStatus.failed > 0
                          ? "bg-critical"
                          : alertStatus.enabled
                            ? alertStatus.pending > 0
                              ? "bg-warning"
                              : "bg-healthy"
                            : "bg-faint"
                    }`}
                  />
                  <span className="truncate">
                    {alertStatus == null ? (
                      "Consultando estado..."
                    ) : !alertStatus.enabled ? (
                      "Alertas desactivadas"
                    ) : (
                      <>
                        Activo · <span className="num">{alertStatus.pending}</span> pendientes ·{" "}
                        <span className="num">{alertStatus.failed}</span> fallidas
                        {alertStatus.lastSentAt != null
                          ? ` · última ${smartTime(alertStatus.lastSentAt)}`
                          : ""}
                        {alertStatus.lastError ? ` · error: ${alertStatus.lastError}` : ""}
                      </>
                    )}
                  </span>
                </div>
                <button
                  type="button"
                  disabled={testingAlert}
                  onClick={() => void handleTestAlert()}
                  className="inline-flex h-7 shrink-0 items-center gap-1.5 rounded-md border border-line bg-white/[0.02] px-2.5 text-[11.5px] text-zinc-200 transition-colors hover:bg-white/[0.06] disabled:opacity-40"
                >
                  {testingAlert ? (
                    <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Send className="h-3.5 w-3.5 text-faint" />
                  )}
                  Probar alerta
                </button>
              </div>
            </SettingsSection>
          </>
        ) : null}

        {tab === "learning" ? (
          <SettingsSection
            title="Reglas aprendidas"
            description="Veredictos que silencian falsas alarmas repetidas. Las alertas críticas siempre avisan."
          >
            {rules.length === 0 ? (
              <div className="py-4 text-[12px] text-faint">
                Todavía no hay reglas aprendidas. Podés marcar anomalías como normales o sospechosas
                desde la vista Anomalías.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[11.5px]">
                  <thead>
                    <tr className="border-b border-line-soft text-[10px] uppercase tracking-wider text-faint">
                      <th className="py-1.5 pr-3 font-medium">Activa</th>
                      <th className="py-1.5 pr-3 font-medium">Tipo</th>
                      <th className="py-1.5 pr-3 font-medium">Proceso</th>
                      <th className="py-1.5 pr-3 font-medium">Veredicto</th>
                      <th className="py-1.5 pr-3 font-medium">Origen</th>
                      <th className="py-1.5 pr-3 font-medium">Conf.</th>
                      <th className="py-1.5 pr-3 font-medium">Suprimidas</th>
                      <th className="py-1.5 pr-3 font-medium">Máx. normal</th>
                      <th className="py-1.5 pr-3 font-medium">Vence</th>
                      <th className="py-1.5 font-medium" />
                    </tr>
                  </thead>
                  <tbody>
                    {rules.map((rule) => {
                      const meta = verdictMeta(rule.verdict);
                      const busy = ruleBusyId === rule.id;
                      return (
                        <tr key={rule.id} className="border-b border-line-soft/60 last:border-b-0">
                          <td className="py-2 pr-3">
                            <Toggle
                              checked={rule.enabled}
                              onChange={() => void handleToggleRule(rule)}
                              disabled={busy}
                              label={`Regla ${rule.id} activa`}
                            />
                          </td>
                          <td className="py-2 pr-3 text-zinc-200">{kindLabel(rule.kind)}</td>
                          <td className="num py-2 pr-3 text-zinc-200" title={rule.note ?? undefined}>
                            {rule.processName}
                          </td>
                          <td className="py-2 pr-3">
                            <Badge tone={meta.tone}>{meta.label}</Badge>
                            {rule.autoSuppress ? (
                              <span className="ml-1.5 text-[10px] text-faint">auto</span>
                            ) : null}
                          </td>
                          <td className="py-2 pr-3 text-muted">{sourceLabel(rule.source)}</td>
                          <td className="num py-2 pr-3 text-muted">
                            {rule.confidence != null ? `${Math.round(rule.confidence * 100)}%` : "—"}
                            {rule.source === "hermes" ? ` · ${rule.corroborations}/2` : ""}
                          </td>
                          <td className="num py-2 pr-3 text-muted">{rule.hits}</td>
                          <td className="num py-2 pr-3 text-muted">
                            {rule.maxBenignValue != null ? fmtNum(rule.maxBenignValue, 1) : "—"}
                          </td>
                          <td className="num py-2 pr-3 text-muted">
                            {rule.expiresAt != null ? smartTime(rule.expiresAt) : "—"}
                          </td>
                          <td className="py-2 text-right">
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => void handleDeleteRule(rule)}
                              title="Eliminar regla"
                              aria-label={`Eliminar regla de ${rule.processName}`}
                              className="inline-flex h-7 w-7 items-center justify-center rounded-md border border-line bg-white/[0.02] text-muted transition-colors hover:bg-critical/10 hover:text-critical disabled:opacity-40"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}

            {suppressions.length > 0 ? (
              <div className="mt-4 border-t border-line-soft pt-3">
                <div className="label mb-1.5">Suprimidas recientemente</div>
                <div className="flex flex-col gap-1 text-[11px] text-muted">
                  {suppressions.map((item) => (
                    <div key={item.id} className="flex flex-wrap items-center gap-x-2.5">
                      <span className="num text-faint">{smartTime(item.createdAt)}</span>
                      <span className="text-zinc-200">
                        {kindLabel(item.kind)} · {item.processName ?? "—"}
                      </span>
                      <span className="num">
                        {fmtNum(item.value, item.unit === "ms" ? 0 : 1)} {item.unit}
                      </span>
                      <span className="text-faint">{item.reason}</span>
                    </div>
                  ))}
                </div>
              </div>
            ) : null}
          </SettingsSection>
        ) : null}

        {tab === "system" ? (
          <>
            <SettingsSection
              title="Inicio con Windows"
              description="Cerrar la ventana mantiene la grabación activa en la bandeja."
            >
              <div className="divide-y divide-line-soft">
                <FieldRow label="Iniciar con Windows">
                  <Toggle
                    checked={autostart ?? false}
                    onChange={(value) => void handleAutostart(value)}
                    disabled={autostart == null || autostartBusy}
                    label="Iniciar con Windows"
                  />
                </FieldRow>
                <FieldRow label="Arrancar minimizada en la bandeja">
                  <Toggle
                    checked={draft.autostartStartMinimized}
                    onChange={(value) => update({ autostartStartMinimized: value })}
                    label="Arrancar minimizada en la bandeja"
                  />
                </FieldRow>
              </div>
            </SettingsSection>

            <SettingsSection
              title="Retención y post-mortem"
              description="0 días conserva el historial indefinidamente."
            >
              <div className="grid grid-cols-2 gap-x-5 gap-y-3 sm:grid-cols-3 lg:grid-cols-5">
                <NumberField
                  label="Telemetría"
                  unit="h"
                  value={draft.retentionTelemetryHours}
                  step={1}
                  min={1}
                  max={720}
                  onChange={(value) => update({ retentionTelemetryHours: Math.round(value) })}
                />
                <NumberField
                  label="Anomalías"
                  unit="días"
                  value={draft.retentionAnomaliesDays}
                  step={1}
                  min={0}
                  onChange={(value) => update({ retentionAnomaliesDays: Math.round(value) })}
                />
                <NumberField
                  label="Incidentes"
                  unit="días"
                  value={draft.retentionIncidentsDays}
                  step={1}
                  min={0}
                  onChange={(value) => update({ retentionIncidentsDays: Math.round(value) })}
                />
                <NumberField
                  label="Ventana PM"
                  unit="s"
                  value={draft.postmortemWindowSeconds}
                  step={10}
                  min={30}
                  max={3600}
                  onChange={(value) => update({ postmortemWindowSeconds: Math.round(value) })}
                  hint="Segundos previos al último latido congelados en cada incidente."
                />
                <NumberField
                  label="Event Log"
                  unit="s"
                  value={draft.postmortemEventWindowSeconds}
                  step={10}
                  min={10}
                  max={600}
                  onChange={(value) => update({ postmortemEventWindowSeconds: Math.round(value) })}
                  hint="Ventana alrededor del último latido para correlacionar eventos."
                />
              </div>
            </SettingsSection>

            <SettingsSection title="Diagnóstico">
              <dl className="grid grid-cols-1 gap-x-6 gap-y-2.5 text-[11.5px] sm:grid-cols-2">
                <div>
                  <dt className="label">Versión</dt>
                  <dd className="num mt-0.5 text-zinc-200">{runtime.appVersion}</dd>
                </div>
                <div>
                  <dt className="label">Sesión actual</dt>
                  <dd className="num mt-0.5 text-zinc-200">
                    #{runtime.sessionId} · iniciada {dateTime(runtime.startedAt)}
                  </dd>
                </div>
                <div className="sm:col-span-2">
                  <dt className="label">Base de datos SQLite (WAL)</dt>
                  <dd className="num mt-0.5 text-[11px] break-all text-zinc-300 select-all">
                    {runtime.dbPath}
                  </dd>
                </div>
              </dl>
            </SettingsSection>
          </>
        ) : null}

        {dirty || saveError ? (
          <div className="sticky bottom-0 z-10 flex items-center justify-between gap-3 rounded-lg border border-line bg-[#0d0d10]/95 px-3.5 py-2.5 shadow-[0_-8px_24px_rgba(0,0,0,0.35)] backdrop-blur">
            <div className="min-w-0 truncate text-[11.5px]">
              {saveError ? (
                <span className="text-critical">{saveError}</span>
              ) : (
                <span className="text-warning">Tenés cambios sin guardar</span>
              )}
            </div>
            <div className="flex shrink-0 items-center gap-2">
              <button
                type="button"
                disabled={!dirty || saving}
                onClick={() => {
                  setDraft(settings);
                  setSaveError(null);
                }}
                className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line bg-white/[0.02] px-2.5 text-[11.5px] text-zinc-200 transition-colors hover:bg-white/[0.05] disabled:opacity-40"
              >
                <RotateCcw className="h-3.5 w-3.5 text-faint" />
                Descartar
              </button>
              <button
                type="button"
                disabled={!dirty || saving}
                onClick={() => void handleSave()}
                className="inline-flex h-8 items-center gap-1.5 rounded-md border border-healthy/40 bg-healthy/15 px-3 text-[11.5px] font-medium text-healthy transition-colors hover:bg-healthy/20 disabled:opacity-40"
              >
                {saving ? (
                  <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Save className="h-3.5 w-3.5" />
                )}
                Guardar cambios
              </button>
            </div>
          </div>
        ) : null}
      </div>

      <Toast toast={toast} onDismiss={dismiss} />
    </div>
  );
}
