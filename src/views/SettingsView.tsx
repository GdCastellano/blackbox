import { useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import {
  ArrowDown,
  ArrowUp,
  Check,
  Copy,
  LoaderCircle,
  Monitor,
  RotateCcw,
  Save,
  Send,
  SlidersHorizontal,
  Trash2,
} from "lucide-react";

import { ViewHeader } from "../components/layout/ViewHeader";
import { Badge, type BadgeTone } from "../components/ui/Badge";
import { HermesIcon } from "../components/ui/BrandLogos";
import { FieldRow, NumberField } from "../components/ui/NumberField";
import { Toast, useToast } from "../components/ui/Toast";
import { Toggle } from "../components/ui/Toggle";
import { dateTime, fmtNum, kindLabel, smartTime } from "../lib/format";
import { translate, useI18n, type Lang } from "../lib/i18n";
import { api, errorMessage } from "../lib/ipc";
import {
  DEFAULT_HUD_ITEMS,
  DEFAULT_LIVE_MONITOR_BLOCKS,
  HUD_ITEM_IDS,
  LIVE_MONITOR_BLOCK_IDS,
  LIVE_MONITOR_EXTRA_KEYS,
  type HudItemId,
  type LiveMonitorBlockId,
  type LiveMonitorExtraKey,
} from "../lib/personalization";
import type {
  AlertStatus,
  AlertSuppression,
  LearnedRule,
  McpStatus,
  RuntimeInfo,
  SensorHelperStatus,
  Settings,
} from "../lib/types";

export type SettingsTab = "thresholds" | "integrations" | "learning" | "interface" | "system";

const TABS: SettingsTab[] = [
  "thresholds",
  "integrations",
  "learning",
  "interface",
  "system",
];

function verdictMeta(verdict: string, lang: Lang): { label: string; tone: BadgeTone } {
  switch (verdict) {
    case "benign":
      return { label: translate(lang, "Normal"), tone: "healthy" };
    case "expected":
      return { label: translate(lang, "Esperada"), tone: "healthy" };
    case "suspicious":
      return { label: translate(lang, "Sospechosa"), tone: "warning" };
    case "malicious":
      return { label: translate(lang, "Maliciosa"), tone: "critical" };
    default:
      return { label: verdict, tone: "neutral" };
  }
}

function sourceLabel(source: string, lang: Lang): string {
  return source === "user"
    ? translate(lang, "Tú")
    : source === "hermes"
      ? translate(lang, "Hermes")
      : source;
}

function hudItemLabel(id: HudItemId, t: (text: string) => string): string {
  switch (id) {
    case "temp":
      return t("Temperatura CPU");
    case "cpu":
      return t("CPU");
    case "gpu":
      return t("GPU");
    case "ram":
      return t("Memoria RAM");
    case "ssd":
      return t("Latencia SSD");
    case "battery":
      return t("Carga de batería");
    case "netDown":
      return t("Descarga de red");
    case "netUp":
      return t("Subida de red");
    case "netLatency":
      return t("Latencia de red");
  }
}

function liveBlockLabel(id: LiveMonitorBlockId, t: (text: string) => string): string {
  switch (id) {
    case "cpu":
      return t("CPU");
    case "ram":
      return t("Memoria RAM");
    case "disk":
      return t("Latencia de disco");
    case "io":
      return t("Actividad I/O");
    case "storage":
      return t("Almacenamiento");
    case "temperature":
      return t("Temperatura CPU");
    case "internet":
      return t("Internet");
    case "sensors":
      return t("Sensores");
    case "processes":
      return t("Top procesos");
  }
}

function extraSensorLabel(key: LiveMonitorExtraKey, t: (text: string) => string): string {
  switch (key) {
    case "cpu_package_power_w":
      return t("Potencia CPU");
    case "gpu_power_w":
      return t("Potencia GPU");
    case "gpu_load_pct":
      return t("Carga GPU");
    case "cpu_package_temp_c":
      return t("Empaquetado CPU");
    case "battery_charge_pct":
      return t("Carga de batería");
    case "cpu_core_clock_mhz":
      return t("Reloj del núcleo");
  }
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
  const { t } = useI18n();
  const [client, setClient] = useState<McpClient>("hermes");
  const [copied, setCopied] = useState(false);

  const url = `http://127.0.0.1:${port}/mcp`;
  const snippets: Record<McpClient, { hint: string; code: string }> = {
    hermes: {
      hint: t("Pegar en ~/.hermes/config.yaml bajo mcp_servers:"),
      code: `mcp_servers:\n  blackbox:\n    url: ${url}\n    timeout: 30\n    connect_timeout: 5`,
    },
    claude: {
      hint: t("Claude Code CLI (o claude_desktop_config.json):"),
      code: `claude mcp add --transport http blackbox ${url}`,
    },
    codex: {
      hint: t("Pegar en ~/.codex/config.toml:"),
      code: `[mcp_servers.blackbox]\nurl = "${url}"\nstartup_timeout_sec = 5\ntool_timeout_sec = 30`,
    },
    gemini: {
      hint: t("Pegar en ~/.gemini/settings.json:"),
      code: JSON.stringify({ mcpServers: { blackbox: { httpUrl: url } } }, null, 2),
    },
    cursor: {
      hint: t("Pegar en ~/.cursor/mcp.json:"),
      code: JSON.stringify({ mcpServers: { blackbox: { url, type: "http" } } }, null, 2),
    },
    grok: {
      hint: t("Cliente MCP compatible (Grok / OpenAI / custom):"),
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
      hint: t("Endpoint Streamable HTTP (solo loopback):"),
      code: url,
    },
  };

  const labels: { id: McpClient; label: string }[] = [
    { id: "hermes", label: t("Hermes") },
    { id: "claude", label: t("Claude") },
    { id: "codex", label: t("Codex") },
    { id: "gemini", label: t("Gemini") },
    { id: "cursor", label: t("Cursor") },
    { id: "grok", label: t("Grok") },
    { id: "http", label: t("HTTP") },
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
              {t("Copiado")}
            </>
          ) : (
            <>
              <Copy className="h-3 w-3 text-faint" />
              {t("Copiar")}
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
  initialTab,
}: {
  settings: Settings;
  runtime: RuntimeInfo;
  onSaved: (settings: Settings) => void;
  initialTab?: SettingsTab;
}) {
  const [tab, setTab] = useState<SettingsTab>(initialTab ?? "thresholds");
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
  const [helperStatus, setHelperStatus] = useState<SensorHelperStatus | null>(null);
  const [helperBusy, setHelperBusy] = useState(false);
  const { toast, showToast, dismiss } = useToast();
  const { t, lang, setLang } = useI18n();

  useEffect(() => {
    setDraft(settings);
  }, [settings]);

  const refreshHelperStatus = () => {
    api
      .getSensorHelperStatus()
      .then((status) => setHelperStatus(status))
      .catch(() => {
        /* keep previous status */
      });
  };

  useEffect(() => {
    refreshHelperStatus();
    const onFocus = () => refreshHelperStatus();
    window.addEventListener("focus", onFocus);
    return () => window.removeEventListener("focus", onFocus);
  }, []);

  const handleInstallHelper = async () => {
    setHelperBusy(true);
    try {
      const status = await api.installSensorHelper();
      setHelperStatus(status);
      if (status.running && status.driverReady) {
        showToast(t("Sensores integrados instalados"), "success");
      } else {
        showToast(t("Helper instalado; revisá el estado"), "info");
      }
    } catch (err) {
      showToast(
        t("No se pudo instalar el helper de sensores: {error}", { error: errorMessage(err) }),
        "error",
      );
    } finally {
      setHelperBusy(false);
    }
  };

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
          showToast(
            t("No se pudo consultar el inicio con Windows: {error}", { error: errorMessage(err) }),
            "error",
          );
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
      showToast(t("Ajustes guardados"), "success");
    } catch (err) {
      const message = errorMessage(err);
      setSaveError(message);
      showToast(t("No se pudieron guardar los ajustes: {error}", { error: message }), "error");
    } finally {
      setSaving(false);
    }
  };

  const handleAutostart = async (next: boolean) => {
    setAutostartBusy(true);
    try {
      const value = await api.setAutostart(next);
      setAutostart(value);
      showToast(
        value ? t("Inicio con Windows activado") : t("Inicio con Windows desactivado"),
        "success",
      );
    } catch (err) {
      showToast(
        t("No se pudo cambiar el inicio con Windows: {error}", { error: errorMessage(err) }),
        "error",
      );
    } finally {
      setAutostartBusy(false);
    }
  };

  const handleTestAlert = async () => {
    setTestingAlert(true);
    try {
      const result = await api.sendTestAlert(draft);
      if (result.ok) {
        showToast(
          t("Alerta de prueba aceptada por Hermes (HTTP {status})", {
            status: result.statusCode ?? 200,
          }),
          "success",
        );
      } else {
        showToast(
          t("La alerta de prueba falló: {error}", { error: result.error ?? t("error desconocido") }),
          "error",
        );
      }
      try {
        setAlertStatus(await api.alertStatus());
      } catch {
        /* keep previous status */
      }
    } catch (err) {
      showToast(t("No se pudo probar la alerta: {error}", { error: errorMessage(err) }), "error");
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
      const kind = kindLabel(rule.kind, lang);
      showToast(
        next
          ? t("Regla reactivada: {kind} · {process}", { kind, process: rule.processName })
          : t("Regla pausada: {kind} · {process}", { kind, process: rule.processName }),
        "success",
      );
    } catch (err) {
      showToast(t("No se pudo cambiar la regla: {error}", { error: errorMessage(err) }), "error");
    } finally {
      setRuleBusyId(null);
    }
  };

  const handleDeleteRule = async (rule: LearnedRule) => {
    setRuleBusyId(rule.id);
    try {
      await api.deleteLearnedRule(rule.id);
      refreshLearning();
      showToast(
        t("Regla eliminada: {kind} · {process}", {
          kind: kindLabel(rule.kind, lang),
          process: rule.processName,
        }),
        "success",
      );
    } catch (err) {
      showToast(t("No se pudo eliminar la regla: {error}", { error: errorMessage(err) }), "error");
    } finally {
      setRuleBusyId(null);
    }
  };

  const tabLabels: Record<SettingsTab, string> = {
    thresholds: t("Umbrales"),
    integrations: t("MCP y Hermes"),
    learning: t("Aprendizaje"),
    interface: t("Interfaz"),
    system: t("Sistema y datos"),
  };

  const hudItems = (draft.hudItems ?? DEFAULT_HUD_ITEMS).filter((id): id is HudItemId =>
    (HUD_ITEM_IDS as readonly string[]).includes(id),
  );
  const liveBlocks = (draft.liveMonitorItems ?? DEFAULT_LIVE_MONITOR_BLOCKS).filter(
    (id): id is LiveMonitorBlockId =>
      (LIVE_MONITOR_BLOCK_IDS as readonly string[]).includes(id),
  );
  const liveExtras = (draft.liveMonitorExtras ?? []).filter((key): key is LiveMonitorExtraKey =>
    (LIVE_MONITOR_EXTRA_KEYS as readonly string[]).includes(key),
  );
  const toggleLiveBlock = (id: LiveMonitorBlockId, enabled: boolean) => {
    const enabledSet = new Set(liveBlocks);
    if (enabled) enabledSet.add(id);
    else enabledSet.delete(id);
    update({
      liveMonitorItems: LIVE_MONITOR_BLOCK_IDS.filter((item) => enabledSet.has(item)),
    });
  };
  const toggleLiveExtra = (key: LiveMonitorExtraKey, enabled: boolean) => {
    const enabledSet = new Set(liveExtras);
    if (enabled) enabledSet.add(key);
    else enabledSet.delete(key);
    update({
      liveMonitorExtras: LIVE_MONITOR_EXTRA_KEYS.filter((item) => enabledSet.has(item)),
    });
  };
  const toggleHudItem = (id: HudItemId, enabled: boolean) => {
    const without = hudItems.filter((item) => item !== id);
    update({ hudItems: enabled ? [...without, id] : without });
  };
  const moveHudItem = (id: HudItemId, direction: -1 | 1) => {
    const index = hudItems.indexOf(id);
    const target = index + direction;
    if (index < 0 || target < 0 || target >= hudItems.length) return;
    const next = [...hudItems];
    [next[index], next[target]] = [next[target], next[index]];
    update({ hudItems: next });
  };
  const orderedHudIds: HudItemId[] = [
    ...hudItems,
    ...HUD_ITEM_IDS.filter((id) => !hudItems.includes(id)),
  ];

  return (
    <div>
      <ViewHeader title={t("Ajustes")} />

      <div className="mb-4">
        <SettingsSection
          title={t("Idioma de la interfaz")}
          description={t(
            "Se aplica al instante y se recuerda en este equipo. Los diagnósticos grabados y los mensajes de Hermes no se traducen.",
          )}
        >
          <div
            role="group"
            aria-label={t("Idioma de la interfaz")}
            className="inline-flex items-center gap-0.5 rounded-md border border-line p-0.5 text-[11.5px]"
          >
            <button
              type="button"
              aria-pressed={lang === "es"}
              onClick={() => setLang("es")}
              className={`h-7 rounded px-3 transition-colors ${
                lang === "es"
                  ? "bg-white/[0.08] font-medium text-ink"
                  : "text-muted hover:text-ink"
              }`}
            >
              {t("Español")}
            </button>
            <button
              type="button"
              aria-pressed={lang === "en"}
              onClick={() => setLang("en")}
              className={`h-7 rounded px-3 transition-colors ${
                lang === "en"
                  ? "bg-white/[0.08] font-medium text-ink"
                  : "text-muted hover:text-ink"
              }`}
            >
              {t("English")}
            </button>
          </div>
        </SettingsSection>
      </div>

      <div
        role="tablist"
        aria-label={t("Secciones de ajustes")}
        className="mb-4 flex flex-wrap items-center gap-1 border-b border-line pb-2"
      >
        {TABS.map((id) => {
          const active = tab === id;
          return (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => setTab(id)}
              className={`inline-flex h-8 items-center gap-2 rounded-md px-3 text-[12px] transition-colors ${
                active
                  ? "bg-white/[0.07] font-medium text-ink"
                  : "text-muted hover:bg-white/[0.03] hover:text-ink"
              }`}
            >
              <span>{tabLabels[id]}</span>
              {id === "learning" && rules.length > 0 ? (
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
              title={t("Anomalías principales")}
              description={t("Reglas evaluadas cada segundo (1 Hz).")}
            >
              <div className="grid grid-cols-1 gap-x-6 gap-y-5 sm:grid-cols-2 lg:grid-cols-4">
                <div>
                  <div className="label mb-2">{t("SSD")}</div>
                  <div className="flex flex-col gap-2.5">
                    <NumberField
                      label={t("Latencia aviso")}
                      unit="ms"
                      value={draft.ssdLatencyMs}
                      step={10}
                      min={1}
                      onChange={(value) => update({ ssdLatencyMs: value })}
                      hint={t("Dispara con latencia alta y transferencia por debajo del techo.")}
                    />
                    <NumberField
                      label={t("Latencia crítica")}
                      unit="ms"
                      value={draft.ssdLatencyCriticalMs}
                      step={50}
                      min={1}
                      onChange={(value) => update({ ssdLatencyCriticalMs: value })}
                    />
                    <NumberField
                      label={t("Techo transferencia")}
                      unit="MB/s"
                      value={draft.ssdThroughputCeilingMbS}
                      step={1}
                      min={0}
                      onChange={(value) => update({ ssdThroughputCeilingMbS: value })}
                      hint={t("Solo dispara si lectura + escritura está debajo de este valor.")}
                    />
                    <NumberField
                      label={t("Duración sostenida")}
                      unit="s"
                      value={draft.ssdSustainedSeconds}
                      step={1}
                      min={1}
                      max={600}
                      onChange={(value) => update({ ssdSustainedSeconds: Math.round(value) })}
                      hint={t("Los picos más cortos que este tiempo se ignoran.")}
                    />
                  </div>
                </div>
                <div>
                  <div className="label mb-2">{t("CPU")}</div>
                  <div className="flex flex-col gap-2.5">
                    <NumberField
                      label={t("CPU sostenida")}
                      unit="%"
                      value={draft.cpuSustainedPct}
                      step={1}
                      min={1}
                      max={100}
                      onChange={(value) => update({ cpuSustainedPct: value })}
                    />
                    <NumberField
                      label={t("Duración mínima")}
                      unit="s"
                      value={draft.cpuSustainedSeconds}
                      step={1}
                      min={1}
                      max={600}
                      onChange={(value) => update({ cpuSustainedSeconds: Math.round(value) })}
                      hint={t("Segundos consecutivos por encima del umbral.")}
                    />
                    <NumberField
                      label={t("CPU crítica")}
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
                  <div className="label mb-2">{t("RAM")}</div>
                  <div className="flex flex-col gap-2.5">
                    <NumberField
                      label={t("Presión")}
                      unit="%"
                      value={draft.ramPressurePct}
                      step={1}
                      min={1}
                      max={100}
                      onChange={(value) => update({ ramPressurePct: value })}
                    />
                    <NumberField
                      label={t("Crítica")}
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
                  <div className="label mb-2">{t("Térmica")}</div>
                  <div className="flex flex-col gap-2.5">
                    <NumberField
                      label={t("Límite")}
                      unit="°C"
                      value={draft.thermalLimitC}
                      step={1}
                      min={20}
                      max={150}
                      onChange={(value) => update({ thermalLimitC: value })}
                      hint={t("Aplica cuando hay sensor térmico activo.")}
                    />
                    <NumberField
                      label={t("Crítico")}
                      unit="°C"
                      value={draft.thermalCriticalC}
                      step={1}
                      min={20}
                      max={150}
                      onChange={(value) => update({ thermalCriticalC: value })}
                    />
                    <NumberField
                      label={t("Duración sostenida")}
                      unit="s"
                      value={draft.thermalSustainedSeconds}
                      step={1}
                      min={1}
                      max={600}
                      onChange={(value) => update({ thermalSustainedSeconds: Math.round(value) })}
                      hint={t("Un pico más corto que este tiempo no dispara alerta.")}
                    />
                  </div>
                </div>
              </div>
            </SettingsSection>

            <SettingsSection
              title={t("Ventilador y throttling")}
              description={t(
                "Episodios informativos de carga sostenida y caída de frecuencia bajo carga.",
              )}
            >
              <div className="grid grid-cols-1 gap-x-6 gap-y-5 lg:grid-cols-2">
                <div>
                  <div className="label mb-2">{t("Ventilador (proxy por carga)")}</div>
                  <div className="grid grid-cols-2 gap-4">
                    <NumberField
                      label={t("CPU promedio")}
                      unit="%"
                      value={draft.fanLoadCpuPct}
                      step={5}
                      min={0.5}
                      max={100}
                      onChange={(value) => update({ fanLoadCpuPct: value })}
                    />
                    <NumberField
                      label={t("Ventana")}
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
                  <div className="label mb-2">{t("CPU limitada (throttling)")}</div>
                  <div className="grid grid-cols-3 gap-4">
                    <NumberField
                      label={t("Carga mín.")}
                      unit="%"
                      value={draft.cpuThrottleLoadPct}
                      step={5}
                      min={1}
                      max={100}
                      onChange={(value) => update({ cpuThrottleLoadPct: value })}
                    />
                    <NumberField
                      label={t("Clock máx.")}
                      unit="MHz"
                      value={draft.cpuThrottleMaxMhz}
                      step={100}
                      min={200}
                      max={6000}
                      onChange={(value) => update({ cpuThrottleMaxMhz: value })}
                    />
                    <NumberField
                      label={t("Duración")}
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

            <SettingsSection
              title={t("Detección de minería")}
              description={t(
                "Busca procesos con señales de minero (binario conocido o línea de comandos con Stratum/pool) y consumo sostenido de CPU; alerta a Hermes para investigar.",
              )}
            >
              <div className="grid grid-cols-1 gap-x-6 gap-y-5 lg:grid-cols-2">
                <NumberField
                  label={t("CPU mínima")}
                  unit="%"
                  value={draft.cryptoMiningCpuPct}
                  step={1}
                  min={0.1}
                  max={100}
                  onChange={(value) => update({ cryptoMiningCpuPct: value })}
                  hint={t("Consumo mínimo del proceso para considerarlo activo.")}
                />
                <NumberField
                  label={t("Duración mínima")}
                  unit="s"
                  value={draft.cryptoMiningSeconds}
                  step={1}
                  min={1}
                  max={600}
                  onChange={(value) => update({ cryptoMiningSeconds: Math.round(value) })}
                  hint={t("Segundos consecutivos por encima del mínimo antes de registrar el episodio.")}
                />
              </div>
            </SettingsSection>
          </>
        ) : null}

        {tab === "integrations" ? (
          <>
            <SettingsSection
              title={t("Servidor MCP local")}
              description={t(
                "Conecta cualquier agente IA (Hermes, Claude, Codex, Gemini, Cursor o Grok) por loopback.",
              )}
            >
              <div className="grid grid-cols-1 items-start gap-5 sm:grid-cols-[minmax(0,1fr)_180px]">
                <FieldRow
                  label={t("Activar servidor MCP")}
                  description={t(
                    "Expone telemetría, sensores, forense de procesos y reportes a Hermes.",
                  )}
                >
                  <Toggle
                    checked={draft.mcpEnabled}
                    onChange={(value) => update({ mcpEnabled: value })}
                    label={t("Activar servidor MCP")}
                  />
                </FieldRow>
                <NumberField
                  label={t("Puerto loopback")}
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
                    t("Consultando estado...")
                  ) : mcpStatus.running ? (
                    <>
                      {t("Activo en")}{" "}
                      <span className="num text-healthy">{mcpStatus.address}</span>
                    </>
                  ) : mcpStatus.enabled ? (
                    <>
                      {t("No iniciado{error}. Guarda para reintentar en 127.0.0.1:{port}.", {
                        error: mcpStatus.lastError ? `: ${mcpStatus.lastError}` : "",
                        port: mcpStatus.port,
                      })}
                    </>
                  ) : (
                    <>{t("Desactivado (127.0.0.1:{port}/mcp).", { port: draft.mcpPort })}</>
                  )}
                </span>
              </div>
              <McpSnippets port={draft.mcpPort} />
            </SettingsSection>

            <SettingsSection
              title={t("Alertas Hermes (Telegram)")}
              icon={<HermesIcon size={18} />}
              description={t(
                "Envía webhooks firmados en anomalías nuevas o incidentes post-mortem.",
              )}
            >
              <FieldRow
                label={t("Activar alertas vía Hermes")}
                description={t("Respeta severidad mínima, cooldown y tope horario.")}
              >
                <Toggle
                  checked={draft.hermesAlertsEnabled}
                  onChange={(value) => update({ hermesAlertsEnabled: value })}
                  label={t("Activar alertas vía Hermes")}
                />
              </FieldRow>

              <div className="mt-3 grid grid-cols-1 gap-4 sm:grid-cols-2">
                <label className="block min-w-0">
                  <span className="text-[11.5px] text-muted">
                    {t("URL del webhook (loopback)")}
                  </span>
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
                  <span className="text-[11.5px] text-muted">{t("Secreto HMAC compartido")}</span>
                  <input
                    type="password"
                    spellCheck={false}
                    autoComplete="new-password"
                    value={draft.hermesAlertsSecret}
                    onChange={(event) => update({ hermesAlertsSecret: event.target.value })}
                    placeholder={t("Mínimo 16 caracteres (WEBHOOK_SECRET)")}
                    className="num mt-1.5 h-8 w-full rounded-md border border-line bg-bg/60 px-2.5 text-[11.5px] text-zinc-200 outline-none transition-colors focus:border-healthy/50"
                  />
                </label>
              </div>

              <div className="mt-3 grid grid-cols-1 items-start gap-4 sm:grid-cols-3">
                <label className="block min-w-0">
                  <span className="text-[11.5px] text-muted">{t("Severidad mínima")}</span>
                  <select
                    aria-label={t("Severidad mínima de alertas")}
                    value={draft.hermesAlertsMinSeverity}
                    onChange={(event) =>
                      update({
                        hermesAlertsMinSeverity:
                          event.target.value === "critical" ? "critical" : "warning",
                      })
                    }
                    className="mt-1.5 h-8 w-full rounded-md border border-line bg-bg/60 px-2 text-[12px] text-zinc-200 outline-none focus:border-healthy/50"
                  >
                    <option value="warning">{t("Advertencia")}</option>
                    <option value="critical">{t("Crítica")}</option>
                  </select>
                </label>
                <NumberField
                  label={t("Cooldown")}
                  unit="s"
                  value={draft.hermesAlertsCooldownSeconds}
                  step={60}
                  min={60}
                  max={86400}
                  onChange={(value) => update({ hermesAlertsCooldownSeconds: Math.round(value) })}
                  hint={t("Tiempo mínimo entre alertas del mismo tipo y proceso.")}
                />
                <NumberField
                  label={t("Tope por hora")}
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
                      t("Consultando estado...")
                    ) : !alertStatus.enabled ? (
                      t("Alertas desactivadas")
                    ) : (
                      <>
                        {t("Activo")} · <span className="num">{alertStatus.pending}</span>{" "}
                        {t("pendientes")} ·{" "}
                        <span className="num">{alertStatus.failed}</span> {t("fallidas")}
                        {alertStatus.lastSentAt != null
                          ? t(" · última {time}", { time: smartTime(alertStatus.lastSentAt) })
                          : ""}
                        {alertStatus.lastError
                          ? t(" · error: {error}", { error: alertStatus.lastError })
                          : ""}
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
                  {t("Probar alerta")}
                </button>
              </div>
            </SettingsSection>
          </>
        ) : null}

        {tab === "learning" ? (
          <SettingsSection
            title={t("Reglas aprendidas")}
            description={t(
              "Veredictos que silencian falsas alarmas repetidas. Las alertas críticas siempre avisan.",
            )}
          >
            {rules.length === 0 ? (
              <div className="py-4 text-[12px] text-faint">
                {t(
                  "Todavía no hay reglas aprendidas. Puedes marcar anomalías como normales o sospechosas desde la vista Anomalías.",
                )}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[11.5px]">
                  <thead>
                    <tr className="border-b border-line-soft text-[10px] uppercase tracking-wider text-faint">
                      <th className="py-1.5 pr-3 font-medium">{t("Activa")}</th>
                      <th className="py-1.5 pr-3 font-medium">{t("Tipo")}</th>
                      <th className="py-1.5 pr-3 font-medium">{t("Proceso")}</th>
                      <th className="py-1.5 pr-3 font-medium">{t("Veredicto")}</th>
                      <th className="py-1.5 pr-3 font-medium">{t("Origen")}</th>
                      <th className="py-1.5 pr-3 font-medium">{t("Conf.")}</th>
                      <th className="py-1.5 pr-3 font-medium">{t("Suprimidas")}</th>
                      <th className="py-1.5 pr-3 font-medium">{t("Máx. normal")}</th>
                      <th className="py-1.5 pr-3 font-medium">{t("Vence")}</th>
                      <th className="py-1.5 font-medium" />
                    </tr>
                  </thead>
                  <tbody>
                    {rules.map((rule) => {
                      const meta = verdictMeta(rule.verdict, lang);
                      const busy = ruleBusyId === rule.id;
                      return (
                        <tr key={rule.id} className="border-b border-line-soft/60 last:border-b-0">
                          <td className="py-2 pr-3">
                            <Toggle
                              checked={rule.enabled}
                              onChange={() => void handleToggleRule(rule)}
                              disabled={busy}
                              label={t("Regla {id} activa", { id: rule.id })}
                            />
                          </td>
                          <td className="py-2 pr-3 text-zinc-200">
                            {kindLabel(rule.kind, lang)}
                          </td>
                          <td className="num py-2 pr-3 text-zinc-200" title={rule.note ?? undefined}>
                            {rule.processName}
                          </td>
                          <td className="py-2 pr-3">
                            <Badge tone={meta.tone}>{meta.label}</Badge>
                            {rule.autoSuppress ? (
                              <span className="ml-1.5 text-[10px] text-faint">{t("auto")}</span>
                            ) : null}
                          </td>
                          <td className="py-2 pr-3 text-muted">{sourceLabel(rule.source, lang)}</td>
                          <td className="num py-2 pr-3 text-muted">
                            {rule.confidence != null ? `${Math.round(rule.confidence * 100)}%` : "--"}
                            {rule.source === "hermes" ? ` · ${rule.corroborations}/2` : ""}
                          </td>
                          <td className="num py-2 pr-3 text-muted">{rule.hits}</td>
                          <td className="num py-2 pr-3 text-muted">
                            {rule.maxBenignValue != null ? fmtNum(rule.maxBenignValue, 1) : "--"}
                          </td>
                          <td className="num py-2 pr-3 text-muted">
                            {rule.expiresAt != null ? smartTime(rule.expiresAt) : "--"}
                          </td>
                          <td className="py-2 text-right">
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => void handleDeleteRule(rule)}
                              title={t("Eliminar regla")}
                              aria-label={t("Eliminar regla de {process}", {
                                process: rule.processName,
                              })}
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
                <div className="label mb-1.5">{t("Suprimidas recientemente")}</div>
                <div className="flex flex-col gap-1 text-[11px] text-muted">
                  {suppressions.map((item) => (
                    <div key={item.id} className="flex flex-wrap items-center gap-x-2.5">
                      <span className="num text-faint">{smartTime(item.createdAt)}</span>
                      <span className="text-zinc-200">
                        {kindLabel(item.kind, lang)} · {item.processName ?? "--"}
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

        {tab === "interface" ? (
          <>
            <SettingsSection
              title={t("Live Monitor")}
              icon={<SlidersHorizontal className="h-3.5 w-3.5 text-faint" aria-hidden="true" />}
              description={t(
                "Elige qué tarjetas y bloques se muestran. Los cambios se aplican al guardar.",
              )}
            >
              <div className="divide-y divide-line-soft">
                {LIVE_MONITOR_BLOCK_IDS.map((id) => (
                  <FieldRow key={id} label={liveBlockLabel(id, t)}>
                    <Toggle
                      checked={liveBlocks.includes(id)}
                      onChange={(value) => toggleLiveBlock(id, value)}
                      label={liveBlockLabel(id, t)}
                    />
                  </FieldRow>
                ))}
              </div>
              <div className="mt-4 border-t border-line-soft pt-3.5">
                <div className="text-[12.5px] font-medium text-zinc-100">
                  {t("Tarjetas extra")}
                </div>
                <p className="mt-0.5 text-[11px] text-faint">
                  {t("Suma sensores como tarjetas propias en la grilla principal.")}
                </p>
                <div className="mt-2 divide-y divide-line-soft">
                  {LIVE_MONITOR_EXTRA_KEYS.map((key) => (
                    <FieldRow key={key} label={extraSensorLabel(key, t)}>
                      <Toggle
                        checked={liveExtras.includes(key)}
                        onChange={(value) => toggleLiveExtra(key, value)}
                        label={extraSensorLabel(key, t)}
                      />
                    </FieldRow>
                  ))}
                </div>
              </div>
              <div className="mt-3 flex justify-end">
                <button
                  type="button"
                  onClick={() =>
                    update({
                      liveMonitorItems: [...DEFAULT_LIVE_MONITOR_BLOCKS],
                      liveMonitorExtras: [],
                    })
                  }
                  className="inline-flex h-7 items-center gap-1.5 rounded-md border border-line bg-white/[0.02] px-2.5 text-[11px] text-muted transition-colors hover:bg-white/[0.05] hover:text-ink"
                >
                  <RotateCcw className="h-3 w-3" aria-hidden="true" />
                  {t("Restablecer Live Monitor")}
                </button>
              </div>
            </SettingsSection>

            <SettingsSection
              title={t("Widget HUD")}
              icon={<Monitor className="h-3.5 w-3.5 text-faint" aria-hidden="true" />}
              description={t(
                "Elige qué métricas muestra el HUD y en qué orden. Las activas se ordenan primero.",
              )}
            >
              <div className="divide-y divide-line-soft">
                {orderedHudIds.map((id) => {
                  const enabled = hudItems.includes(id);
                  const index = hudItems.indexOf(id);
                  const label = hudItemLabel(id, t);
                  return (
                    <FieldRow key={id} label={label}>
                      <div className="flex items-center gap-1.5">
                        {enabled ? (
                          <>
                            <button
                              type="button"
                              aria-label={t("Subir {label}", { label })}
                              title={t("Subir")}
                              disabled={index === 0}
                              onClick={() => moveHudItem(id, -1)}
                              className="inline-flex h-6 w-6 items-center justify-center rounded-md border border-line bg-white/[0.02] text-muted transition-colors hover:bg-white/[0.05] hover:text-ink disabled:opacity-30"
                            >
                              <ArrowUp className="h-3 w-3" aria-hidden="true" />
                            </button>
                            <button
                              type="button"
                              aria-label={t("Bajar {label}", { label })}
                              title={t("Bajar")}
                              disabled={index === hudItems.length - 1}
                              onClick={() => moveHudItem(id, 1)}
                              className="inline-flex h-6 w-6 items-center justify-center rounded-md border border-line bg-white/[0.02] text-muted transition-colors hover:bg-white/[0.05] hover:text-ink disabled:opacity-30"
                            >
                              <ArrowDown className="h-3 w-3" aria-hidden="true" />
                            </button>
                          </>
                        ) : (
                          <span className="inline-block w-[54px]" aria-hidden="true" />
                        )}
                        <Toggle
                          checked={enabled}
                          onChange={(value) => toggleHudItem(id, value)}
                          label={label}
                        />
                      </div>
                    </FieldRow>
                  );
                })}
              </div>
              <div className="mt-3 flex items-center justify-between gap-3">
                <p className="text-[11px] text-faint">
                  {t("El HUD ajusta su ancho automáticamente según las métricas activas.")}
                </p>
                <button
                  type="button"
                  onClick={() => update({ hudItems: [...DEFAULT_HUD_ITEMS] })}
                  className="inline-flex h-7 shrink-0 items-center gap-1.5 rounded-md border border-line bg-white/[0.02] px-2.5 text-[11px] text-muted transition-colors hover:bg-white/[0.05] hover:text-ink"
                >
                  <RotateCcw className="h-3 w-3" aria-hidden="true" />
                  {t("Restablecer HUD")}
                </button>
              </div>
            </SettingsSection>
          </>
        ) : null}

        {tab === "system" ? (
          <>
            <SettingsSection
              title={t("Inicio con Windows")}
              description={t("Cerrar la ventana mantiene la grabación activa en la bandeja.")}
            >
              <div className="divide-y divide-line-soft">
                <FieldRow label={t("Iniciar con Windows")}>
                  <Toggle
                    checked={autostart ?? false}
                    onChange={(value) => void handleAutostart(value)}
                    disabled={autostart == null || autostartBusy}
                    label={t("Iniciar con Windows")}
                  />
                </FieldRow>
                <FieldRow label={t("Arrancar minimizada en la bandeja")}>
                  <Toggle
                    checked={draft.autostartStartMinimized}
                    onChange={(value) => update({ autostartStartMinimized: value })}
                    label={t("Arrancar minimizada en la bandeja")}
                  />
                </FieldRow>
              </div>
            </SettingsSection>

            <SettingsSection
              title={t("Retención y post-mortem")}
              description={t("0 días conserva el historial indefinidamente.")}
            >
              <div className="grid grid-cols-2 gap-x-5 gap-y-3 sm:grid-cols-3 lg:grid-cols-5">
                <NumberField
                  label={t("Telemetría")}
                  unit="h"
                  value={draft.retentionTelemetryHours}
                  step={1}
                  min={1}
                  max={720}
                  onChange={(value) => update({ retentionTelemetryHours: Math.round(value) })}
                />
                <NumberField
                  label={t("Anomalías")}
                  unit={t("días")}
                  value={draft.retentionAnomaliesDays}
                  step={1}
                  min={0}
                  onChange={(value) => update({ retentionAnomaliesDays: Math.round(value) })}
                />
                <NumberField
                  label={t("Incidentes")}
                  unit={t("días")}
                  value={draft.retentionIncidentsDays}
                  step={1}
                  min={0}
                  onChange={(value) => update({ retentionIncidentsDays: Math.round(value) })}
                />
                <NumberField
                  label={t("Ventana PM")}
                  unit="s"
                  value={draft.postmortemWindowSeconds}
                  step={10}
                  min={30}
                  max={3600}
                  onChange={(value) => update({ postmortemWindowSeconds: Math.round(value) })}
                  hint={t("Segundos previos al último latido congelados en cada incidente.")}
                />
                <NumberField
                  label={t("Event Log")}
                  unit="s"
                  value={draft.postmortemEventWindowSeconds}
                  step={10}
                  min={10}
                  max={600}
                  onChange={(value) => update({ postmortemEventWindowSeconds: Math.round(value) })}
                  hint={t("Ventana alrededor del último latido para correlacionar eventos.")}
                />
              </div>
            </SettingsSection>

            <SettingsSection
              title={t("Sensores integrados")}
              description={t(
                "Helper propio de BlackBox (LibreHardwareMonitor 0.9.6 + PawnIO) para leer temperatura, potencia, batería y SSD sin instalar otro programa. Requiere un UAC una sola vez.",
              )}
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0 max-w-[620px] text-[11.5px] leading-relaxed text-muted">
                  {helperStatus
                    ? helperStatus.running && helperStatus.driverReady
                      ? t("Activo · helper v{version} · PawnIO {pawnio}", {
                          version: helperStatus.version ?? "—",
                          pawnio: helperStatus.pawnioVersion ?? "—",
                        })
                      : helperStatus.running
                        ? t("Helper activo pero PawnIO no está listo; se usa el fallback WMI/ACPI.")
                        : helperStatus.installed
                          ? t("Instalado pero no responde; probá reinstalar.")
                          : t("No instalado. Usá el instalador o el botón de abajo (requiere UAC).")
                    : t("Consultando estado…")}
                  {helperStatus && !helperStatus.available ? (
                    <div className="mt-1 text-warning">
                      {t("Los archivos del helper no están en esta compilación.")}
                    </div>
                  ) : null}
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <button
                    type="button"
                    onClick={refreshHelperStatus}
                    className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line bg-white/[0.02] px-2.5 text-[11.5px] text-zinc-200 transition-colors hover:bg-white/[0.05]"
                  >
                    {t("Actualizar")}
                  </button>
                  <button
                    type="button"
                    disabled={helperBusy || !helperStatus?.available}
                    onClick={() => void handleInstallHelper()}
                    className="inline-flex h-8 items-center gap-1.5 rounded-md border border-healthy/40 bg-healthy/15 px-3 text-[11.5px] font-medium text-healthy transition-colors hover:bg-healthy/25 disabled:opacity-50"
                  >
                    {helperBusy ? (
                      <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
                    ) : null}
                    {helperStatus?.installed
                      ? t("Reinstalar sensores (UAC)")
                      : t("Instalar sensores (UAC)")}
                  </button>
                </div>
              </div>
            </SettingsSection>

            <SettingsSection title={t("Diagnóstico")}>
              <dl className="grid grid-cols-1 gap-x-6 gap-y-2.5 text-[11.5px] sm:grid-cols-2">
                <div>
                  <dt className="label">{t("Versión")}</dt>
                  <dd className="num mt-0.5 text-zinc-200">{runtime.appVersion}</dd>
                </div>
                <div>
                  <dt className="label">{t("Sesión actual")}</dt>
                  <dd className="num mt-0.5 text-zinc-200">
                    #{runtime.sessionId} ·{" "}
                    {t("iniciada {time}", { time: dateTime(runtime.startedAt) })}
                  </dd>
                </div>
                <div className="sm:col-span-2">
                  <dt className="label">{t("Base de datos SQLite (WAL)")}</dt>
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
                <span className="text-warning">{t("Tienes cambios sin guardar")}</span>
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
                {t("Descartar")}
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
                {t("Guardar cambios")}
              </button>
            </div>
          </div>
        ) : null}
      </div>

      <Toast toast={toast} onDismiss={dismiss} />
    </div>
  );
}
