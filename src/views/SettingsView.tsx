import { useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { FileJson, FileText, LoaderCircle, RotateCcw, Save, Send, Trash2 } from "lucide-react";

import { ViewHeader } from "../components/layout/ViewHeader";
import { Badge, type BadgeTone } from "../components/ui/Badge";
import { FieldRow, NumberField } from "../components/ui/NumberField";
import { Toast, useToast } from "../components/ui/Toast";
import { Toggle } from "../components/ui/Toggle";
import { dateTime, fmtNum, incidentKindLabel, kindLabel, smartTime } from "../lib/format";
import { api, errorMessage } from "../lib/ipc";
import type {
  AlertStatus,
  AlertSuppression,
  Incident,
  LearnedRule,
  McpStatus,
  RuntimeInfo,
  Settings,
} from "../lib/types";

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
  description,
  children,
}: {
  title: string;
  description?: string;
  children: ReactNode;
}) {
  return (
    <section className="panel px-5 py-4">
      <div>
        <h2 className="text-[13.5px] font-semibold tracking-tight text-ink">{title}</h2>
        {description ? (
          <p className="mt-0.5 text-[11.5px] leading-snug text-faint">{description}</p>
        ) : null}
      </div>
      <div className="mt-3.5">{children}</div>
    </section>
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
  const [draft, setDraft] = useState<Settings>(settings);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [autostart, setAutostart] = useState<boolean | null>(null);
  const [autostartBusy, setAutostartBusy] = useState(false);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [incidentId, setIncidentId] = useState<number | null>(null);
  const [mcpStatus, setMcpStatus] = useState<McpStatus | null>(null);
  const [alertStatus, setAlertStatus] = useState<AlertStatus | null>(null);
  const [testingAlert, setTestingAlert] = useState(false);
  const [rules, setRules] = useState<LearnedRule[]>([]);
  const [suppressions, setSuppressions] = useState<AlertSuppression[]>([]);
  const [ruleBusyId, setRuleBusyId] = useState<number | null>(null);
  const [exporting, setExporting] = useState<"json" | "markdown" | null>(null);
  const { toast, showToast, dismiss } = useToast();

  useEffect(() => {
    setDraft(settings);
  }, [settings]);

  const refreshLearning = () => {
    api
      .listLearnedRules()
      .then((list) => setRules(list))
      .catch(() => {
        /* the learning panel simply shows its empty state */
      });
    api
      .listSuppressions(10)
      .then((list) => setSuppressions(list))
      .catch(() => {
        /* the recent-suppressions list stays hidden */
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
    api
      .listIncidents()
      .then((list) => {
        if (cancelled) return;
        setIncidents(list);
        setIncidentId((current) => current ?? (list.length > 0 ? list[0].id : null));
      })
      .catch(() => {
        /* the export section simply offers no incidents */
      });
    const refreshMcpStatus = () => {
      api
        .mcpStatus()
        .then((status) => {
          if (!cancelled) setMcpStatus(status);
        })
        .catch(() => {
          /* status stays "consultando…" */
        });
    };
    const refreshAlertStatus = () => {
      api
        .alertStatus()
        .then((status) => {
          if (!cancelled) setAlertStatus(status);
        })
        .catch(() => {
          /* status stays "consultando…" */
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
        /* keep the previous status pill */
      }
      try {
        setAlertStatus(await api.alertStatus());
      } catch {
        /* keep the previous alert status */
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
        /* keep the previous alert status */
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
      showToast(
        `Regla eliminada: ${kindLabel(rule.kind)} · ${rule.processName} (el historial de supresiones se conserva)`,
        "success",
      );
    } catch (err) {
      showToast(`No se pudo eliminar la regla: ${errorMessage(err)}`, "error");
    } finally {
      setRuleBusyId(null);
    }
  };

  const handleExport = async (format: "json" | "markdown") => {
    if (incidentId == null) return;
    setExporting(format);
    try {
      const path = await api.exportIncident(incidentId, format);
      showToast(`Reporte exportado: ${path}`, "success");
    } catch (err) {
      showToast(`No se pudo exportar el reporte: ${errorMessage(err)}`, "error");
    } finally {
      setExporting(null);
    }
  };

  return (
    <div>
      <ViewHeader
        title="Ajustes"
        subtitle="Umbrales, retención, integración con Windows y diagnóstico"
      />

      <div className="flex flex-col gap-4">
        <SettingsSection
          title="Umbrales de anomalías"
          description="Las reglas se evalúan sobre cada muestra de 1 Hz. El umbral crítico define cuándo un episodio se marca como crítico."
        >
          <div className="grid grid-cols-4 gap-x-6 gap-y-4">
            <div>
              <div className="label mb-2">SSD</div>
              <div className="flex flex-col gap-2.5">
                <NumberField
                  label="Latencia de aviso"
                  unit="ms"
                  value={draft.ssdLatencyMs}
                  step={10}
                  min={1}
                  onChange={(value) => update({ ssdLatencyMs: value })}
                  hint="Latencia promedio por transferencia (> umbral) con transferencia baja."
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
                  label="Techo de transferencia"
                  unit="MB/s"
                  value={draft.ssdThroughputCeilingMbS}
                  step={1}
                  min={0}
                  onChange={(value) => update({ ssdThroughputCeilingMbS: value })}
                  hint="La regla SSD solo se dispara si lectura + escritura está por debajo de este valor."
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
                  hint="Segundos consecutivos por encima del umbral antes de registrar la anomalía."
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
                  label="Presión de RAM"
                  unit="%"
                  value={draft.ramPressurePct}
                  step={1}
                  min={1}
                  max={100}
                  onChange={(value) => update({ ramPressurePct: value })}
                />
                <NumberField
                  label="RAM crítica"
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
                  hint="Solo aplica cuando hay un sensor de temperatura disponible."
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
          <div className="mt-4 border-t border-line-soft pt-3.5">
            <div className="label mb-2">Ventilador (carga sostenida)</div>
            <div className="grid grid-cols-4 items-start gap-x-6 gap-y-3">
              <NumberField
                label="CPU promedio"
                unit="%"
                value={draft.fanLoadCpuPct}
                step={5}
                min={0.5}
                max={100}
                onChange={(value) => update({ fanLoadCpuPct: value })}
                hint="Si el promedio de CPU supera este valor, se registra un episodio de ventilador con el proceso dominante."
              />
              <NumberField
                label="Ventana"
                unit="s"
                value={draft.fanLoadWindowSeconds}
                step={10}
                min={10}
                max={600}
                onChange={(value) => update({ fanLoadWindowSeconds: Math.round(value) })}
                hint="Segundos de promedio móvil. Es un proxy: en laptops sin sensor de RPM se usa la carga sostenida."
              />
            </div>
          </div>
          <div className="mt-4 border-t border-line-soft pt-3.5">
            <div className="label mb-2">CPU limitada (throttling)</div>
            <div className="grid grid-cols-4 items-start gap-x-6 gap-y-3">
              <NumberField
                label="Carga mínima"
                unit="%"
                value={draft.cpuThrottleLoadPct}
                step={5}
                min={1}
                max={100}
                onChange={(value) => update({ cpuThrottleLoadPct: value })}
                hint="Carga de CPU a partir de la cual se evalúa la frecuencia (con el clock de LHM)."
              />
              <NumberField
                label="Frecuencia máxima"
                unit="MHz"
                value={draft.cpuThrottleMaxMhz}
                step={100}
                min={200}
                max={6000}
                onChange={(value) => update({ cpuThrottleMaxMhz: value })}
                hint="Si el clock es igual o menor a este valor con carga alta, se registra un episodio de CPU limitada."
              />
              <NumberField
                label="Duración"
                unit="s"
                value={draft.cpuThrottleSeconds}
                step={1}
                min={1}
                max={600}
                onChange={(value) => update({ cpuThrottleSeconds: Math.round(value) })}
                hint="Segundos consecutivos antes de registrar el episodio."
              />
            </div>
          </div>
        </SettingsSection>

        <SettingsSection
          title="Retención y post-mortem"
          description="La telemetría cruda es un buffer rodante de 24 h por defecto; los incidentes congelados no se borran con esa retención."
        >
          <div className="grid grid-cols-5 gap-x-5 gap-y-3">
            <NumberField
              label="Telemetría"
              unit="horas"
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
              hint="0 = conservar siempre."
            />
            <NumberField
              label="Incidentes"
              unit="días"
              value={draft.retentionIncidentsDays}
              step={1}
              min={0}
              onChange={(value) => update({ retentionIncidentsDays: Math.round(value) })}
              hint="0 = conservar siempre (recomendado)."
            />
            <NumberField
              label="Ventana post-mortem"
              unit="s"
              value={draft.postmortemWindowSeconds}
              step={10}
              min={30}
              max={3600}
              onChange={(value) => update({ postmortemWindowSeconds: Math.round(value) })}
              hint="Segundos previos al último latido que se congelan en cada incidente."
            />
            <NumberField
              label="Ventana Event Log"
              unit="s"
              value={draft.postmortemEventWindowSeconds}
              step={10}
              min={10}
              max={600}
              onChange={(value) => update({ postmortemEventWindowSeconds: Math.round(value) })}
              hint="Ventana alrededor del último latido para correlacionar eventos críticos."
            />
          </div>
        </SettingsSection>

        <SettingsSection
          title="Sistema e inicio con Windows"
          description="BlackBox vive en la bandeja del sistema: cerrar la ventana con la X no detiene la grabación."
        >
          <div className="divide-y divide-line-soft">
            <FieldRow
              label="Iniciar con Windows"
              description="Registra la app para que arranque automáticamente al iniciar sesión."
            >
              <Toggle
                checked={autostart ?? false}
                onChange={(value) => void handleAutostart(value)}
                disabled={autostart == null || autostartBusy}
                label="Iniciar con Windows"
              />
            </FieldRow>
            <FieldRow
              label="Arrancar minimizada en la bandeja"
              description="Si la inicia Windows, la ventana no se muestra y el colector graba directo en segundo plano."
            >
              <Toggle
                checked={draft.autostartStartMinimized}
                onChange={(value) => update({ autostartStartMinimized: value })}
                label="Arrancar minimizada en la bandeja"
              />
            </FieldRow>
          </div>
        </SettingsSection>

        <SettingsSection
          title="Servidor MCP local"
          description="Endpoint HTTP en loopback para Hermes Agent: 7 herramientas de solo lectura sobre telemetría y 1 herramienta de feedback que solo escribe la tabla local de reglas aprendidas."
        >
          <div className="grid grid-cols-[minmax(0,1fr)_190px] items-start gap-6">
            <FieldRow
              label="Activar servidor MCP"
              description="get_today_anomalies, get_latest_postmortem, get_current_health, get_top_offenders, get_anomaly_detail, inspect_process y get_process_activity leen SQLite en modo read-only; record_alert_feedback solo registra veredictos de aprendizaje (nunca modifica telemetría ni el sistema)."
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
          <div className="mt-3 flex items-start gap-2 rounded-md border border-line-soft bg-white/[0.015] px-3 py-2 text-[11.5px] leading-relaxed text-muted">
            <span
              className={`mt-[6px] h-1.5 w-1.5 shrink-0 rounded-full ${
                mcpStatus?.running
                  ? "live-dot bg-healthy"
                  : mcpStatus?.lastError
                    ? "bg-critical"
                    : "bg-faint"
              }`}
            />
            <span>
              {mcpStatus == null ? (
                "Consultando estado del servidor MCP…"
              ) : mcpStatus.running ? (
                <>
                  Estado: <span className="text-zinc-200">activo</span> en{" "}
                  <span className="num text-healthy">{mcpStatus.address}</span> — solo loopback,
                  7 herramientas de lectura + feedback de aprendizaje. Reiniciá Hermes o recargá su
                  configuración MCP si lo agregaste recién.
                </>
              ) : mcpStatus.enabled ? (
                <>
                  Estado: <span className="text-warning">no iniciado</span>
                  {mcpStatus.lastError ? ` — ${mcpStatus.lastError}` : ""}. Guardá los ajustes para
                  reintentar el bind en 127.0.0.1:{mcpStatus.port}.
                </>
              ) : (
                <>
                  Estado: <span className="text-zinc-300">desactivado</span>. Activá el servidor y
                  guardá los ajustes para exponerlo en 127.0.0.1:{draft.mcpPort}/mcp.
                </>
              )}
            </span>
          </div>
        </SettingsSection>

        <SettingsSection
          title="Alertas Hermes (Telegram)"
          description="Cuando aparece una anomalía nueva o un incidente post-mortem, BlackBox envía un webhook firmado a Hermes por loopback; Hermes investiga con las herramientas MCP y responde por Telegram."
        >
          <div className="divide-y divide-line-soft">
            <FieldRow
              label="Activar alertas vía Hermes"
              description="Solo eventos nuevos (no cada segundo): severidad mínima, cooldown por tipo y proceso, y tope por hora."
            >
              <Toggle
                checked={draft.hermesAlertsEnabled}
                onChange={(value) => update({ hermesAlertsEnabled: value })}
                label="Activar alertas vía Hermes"
              />
            </FieldRow>
          </div>
          <div className="mt-3 grid grid-cols-2 gap-x-4 gap-y-3">
            <label className="block min-w-0">
              <span className="text-[11.5px] text-muted">URL del webhook de Hermes</span>
              <input
                type="url"
                spellCheck={false}
                autoComplete="off"
                value={draft.hermesAlertsUrl}
                onChange={(event) => update({ hermesAlertsUrl: event.target.value })}
                placeholder="http://127.0.0.1:8644/webhooks/blackbox"
                className="num mt-1.5 h-8 w-full rounded-md border border-line bg-bg/60 px-2.5 text-[11.5px] text-zinc-200 outline-none transition-colors focus:border-healthy/50"
              />
              <span className="mt-1 block text-[10.5px] text-faint">
                Solo loopback (127.0.0.1 o localhost) por http.
              </span>
            </label>
            <label className="block min-w-0">
              <span className="text-[11.5px] text-muted">Secreto HMAC compartido</span>
              <input
                type="password"
                spellCheck={false}
                autoComplete="new-password"
                value={draft.hermesAlertsSecret}
                onChange={(event) => update({ hermesAlertsSecret: event.target.value })}
                placeholder="Mínimo 16 caracteres"
                className="num mt-1.5 h-8 w-full rounded-md border border-line bg-bg/60 px-2.5 text-[11.5px] text-zinc-200 outline-none transition-colors focus:border-healthy/50"
              />
              <span className="mt-1 block text-[10.5px] text-faint">
                El mismo valor que WEBHOOK_SECRET en ~/.hermes/.env. Nunca se registra en logs.
              </span>
            </label>
          </div>
          <div className="mt-3 grid grid-cols-3 items-start gap-x-5 gap-y-3">
            <label className="block min-w-0">
              <span className="text-[11.5px] text-muted">Severidad mínima</span>
              <select
                aria-label="Severidad mínima de alertas"
                value={draft.hermesAlertsMinSeverity}
                onChange={(event) =>
                  update({
                    hermesAlertsMinSeverity: event.target.value === "critical" ? "critical" : "warning",
                  })
                }
                className="mt-1.5 h-8 w-full rounded-md border border-line bg-bg/60 px-2 text-[12px] text-zinc-200 outline-none focus:border-healthy/50"
              >
                <option value="warning">Advertencia (warning)</option>
                <option value="critical">Crítica (critical)</option>
              </select>
              <span className="mt-1 block text-[10.5px] text-faint">
                Los incidentes post-mortem se avisan siempre.
              </span>
            </label>
            <NumberField
              label="Cooldown"
              unit="s"
              value={draft.hermesAlertsCooldownSeconds}
              step={60}
              min={60}
              max={86400}
              onChange={(value) => update({ hermesAlertsCooldownSeconds: Math.round(value) })}
              hint="Tiempo mínimo entre alertas del mismo tipo de anomalía y proceso top."
            />
            <NumberField
              label="Tope por hora"
              unit="/h"
              value={draft.hermesAlertsMaxPerHour}
              step={1}
              min={1}
              max={120}
              onChange={(value) => update({ hermesAlertsMaxPerHour: Math.round(value) })}
              hint="Máximo de alertas encoladas en una hora (anomalías + incidentes)."
            />
          </div>
          <div className="mt-3.5 flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              disabled={testingAlert}
              onClick={() => void handleTestAlert()}
              className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line bg-white/[0.02] px-2.5 text-[11.5px] text-zinc-200 transition-colors hover:bg-white/[0.05] disabled:opacity-40"
            >
              {testingAlert ? (
                <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Send className="h-3.5 w-3.5 text-faint" />
              )}
              Probar alerta
            </button>
            <span className="text-[10.5px] text-faint">
              Envía un evento blackbox.test firmado con los valores del formulario (aunque no hayas guardado).
            </span>
          </div>
          <div className="mt-3 flex items-start gap-2 rounded-md border border-line-soft bg-white/[0.015] px-3 py-2 text-[11.5px] leading-relaxed text-muted">
            <span
              className={`mt-[6px] h-1.5 w-1.5 shrink-0 rounded-full ${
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
            <span>
              {alertStatus == null ? (
                "Consultando estado de alertas…"
              ) : !alertStatus.enabled ? (
                <>
                  Estado: <span className="text-zinc-300">desactivado</span>. Configurá URL y secreto, activá
                  las alertas y guardá los ajustes.
                </>
              ) : (
                <>
                  Estado: <span className="text-zinc-200">activo</span> ·{" "}
                  <span className="num">{alertStatus.pending}</span> pendientes ·{" "}
                  <span className="num">{alertStatus.failed}</span> fallidas
                  {alertStatus.lastSentAt != null ? ` · última entrega ${dateTime(alertStatus.lastSentAt)}` : ""}
                  {alertStatus.lastError ? ` · último error: ${alertStatus.lastError}` : ""}.
                </>
              )}
            </span>
          </div>
        </SettingsSection>

        <SettingsSection
          title="Aprendizaje y reglas aprendidas"
          description="Hermes (al investigar cada alerta) o vos (desde Anomalías o respondiendo en Telegram) marcan qué es normal. Una regla benigna confirmada silencia las alertas repetidas del mismo tipo y proceso; las críticas y las que empeoran más de 2× el máximo benigno siempre avisan."
        >
          {rules.length === 0 ? (
            <div className="text-[12px] leading-relaxed text-faint">
              Todavía no hay reglas aprendidas. Expandí una anomalía en la vista Anomalías y marcá
              “Es normal” o “Sospechosa”; Hermes también registra su veredicto con
              record_alert_feedback después de investigar cada alerta.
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
                    <th className="py-1.5 pr-3 font-medium">Máx. benigno</th>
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
                        <td className="num py-2 pr-3 text-zinc-200">{rule.processName}</td>
                        <td className="py-2 pr-3">
                          <Badge tone={meta.tone}>{meta.label}</Badge>
                          {rule.autoSuppress ? (
                            <span className="ml-1.5 text-[10px] text-faint">auto</span>
                          ) : null}
                        </td>
                        <td className="py-2 pr-3 text-muted">{sourceLabel(rule.source)}</td>
                        <td className="num py-2 pr-3 text-muted">
                          {rule.confidence != null ? `${Math.round(rule.confidence * 100)} %` : "—"}
                          {rule.source === "hermes" ? ` · ${rule.corroborations}/2` : ""}
                        </td>
                        <td className="num py-2 pr-3 text-muted">{rule.hits}</td>
                        <td className="num py-2 pr-3 text-muted">
                          {rule.maxBenignValue != null ? fmtNum(rule.maxBenignValue, 1) : "—"}
                        </td>
                        <td className="num py-2 pr-3 text-muted">
                          {rule.expiresAt != null ? smartTime(rule.expiresAt) : "—"}
                        </td>
                        <td className="py-2">
                          <div className="flex items-center justify-end gap-1.5">
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => void handleToggleRule(rule)}
                              className="h-7 rounded-md border border-line bg-white/[0.02] px-2 text-[11px] text-zinc-200 transition-colors hover:bg-white/[0.05] disabled:opacity-40"
                            >
                              {rule.enabled ? "Pausar" : "Activar"}
                            </button>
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
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              {rules.some((rule) => rule.note) ? (
                <div className="mt-2.5 flex flex-col gap-1 text-[10.5px] text-faint">
                  {rules
                    .filter((rule) => rule.note)
                    .slice(0, 4)
                    .map((rule) => (
                      <div key={`note-${rule.id}`} className="truncate">
                        #{rule.id} · {rule.processName}: {rule.note}
                      </div>
                    ))}
                </div>
              ) : null}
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

        <SettingsSection
          title="Exportar reporte de incidente"
          description="Genera un reporte post-mortem en JSON o Markdown dentro de Documentos\BlackBox."
        >
          {incidents.length === 0 ? (
            <div className="text-[12px] text-faint">
              Todavía no hay incidentes post-mortem para exportar.
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-2.5">
              <select
                aria-label="Incidente a exportar"
                value={incidentId ?? ""}
                onChange={(event) => setIncidentId(Number(event.target.value))}
                className="num h-8 min-w-[280px] flex-1 rounded-md border border-line bg-bg/60 px-2.5 text-[12px] text-zinc-200 outline-none focus:border-healthy/50"
              >
                {incidents.map((incident) => (
                  <option key={incident.id} value={incident.id}>
                    #{incident.id} · {incidentKindLabel(incident.kind)} ·{" "}
                    {smartTime(incident.detectedAt)}
                  </option>
                ))}
              </select>
              <button
                type="button"
                disabled={incidentId == null || exporting != null}
                onClick={() => void handleExport("json")}
                className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line bg-white/[0.02] px-2.5 text-[11.5px] text-zinc-200 transition-colors hover:bg-white/[0.05] disabled:opacity-40"
              >
                {exporting === "json" ? (
                  <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <FileJson className="h-3.5 w-3.5 text-faint" />
                )}
                Exportar JSON
              </button>
              <button
                type="button"
                disabled={incidentId == null || exporting != null}
                onClick={() => void handleExport("markdown")}
                className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line bg-white/[0.02] px-2.5 text-[11.5px] text-zinc-200 transition-colors hover:bg-white/[0.05] disabled:opacity-40"
              >
                {exporting === "markdown" ? (
                  <LoaderCircle className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <FileText className="h-3.5 w-3.5 text-faint" />
                )}
                Exportar Markdown
              </button>
            </div>
          )}
        </SettingsSection>

        <SettingsSection title="Datos y diagnóstico">
          <dl className="grid grid-cols-2 gap-x-6 gap-y-2.5 text-[11.5px]">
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
            <div className="col-span-2">
              <dt className="label">Base de datos SQLite (WAL + synchronous=FULL)</dt>
              <dd className="num mt-0.5 text-[11px] break-all text-zinc-300 select-all">
                {runtime.dbPath}
              </dd>
            </div>
          </dl>
        </SettingsSection>

        <div className="sticky bottom-0 z-10 flex items-center justify-between gap-3 rounded-lg border border-line bg-[#0d0d10]/95 px-3.5 py-2.5 shadow-[0_-8px_24px_rgba(0,0,0,0.35)] backdrop-blur">
          <div className="min-w-0 truncate text-[11.5px]">
            {saveError ? (
              <span className="text-critical">{saveError}</span>
            ) : dirty ? (
              <span className="text-warning">Cambios sin guardar</span>
            ) : (
              <span className="text-faint">Sin cambios pendientes</span>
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
      </div>

      <Toast toast={toast} onDismiss={dismiss} />
    </div>
  );
}
