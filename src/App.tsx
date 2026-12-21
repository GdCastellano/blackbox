import { useCallback, useEffect, useState } from "react";
import type { UnlistenFn } from "@tauri-apps/api/event";
import { CircleAlert, LoaderCircle } from "lucide-react";

import { ProcessInspectorDrawer } from "./components/forensics/ProcessInspectorDrawer";
import { Sidebar, type ViewId } from "./components/layout/Sidebar";
import { WidgetHud } from "./components/layout/WidgetHud";
import { Toast, useToast } from "./components/ui/Toast";
import { AnomaliesView } from "./views/AnomaliesView";
import { HardwareView } from "./views/HardwareView";
import { HealthView } from "./views/HealthView";
import { LiveMonitorView } from "./views/LiveMonitorView";
import { PostMortemView } from "./views/PostMortemView";
import { SensorsView } from "./views/SensorsView";
import { SettingsView, type SettingsTab } from "./views/SettingsView";
import { startOfTodayMs } from "./lib/format";
import { api, errorMessage, onAnomaly, onTick } from "./lib/ipc";
import type { LiveSnapshot, ProcessInspectionTarget, RuntimeInfo, Settings } from "./lib/types";
import { useI18n } from "./lib/i18n";

const HISTORY_SECONDS = 120;

export default function App() {
  const isWidget =
    typeof window !== "undefined" &&
    new URLSearchParams(window.location.search).get("mode") === "widget";
  if (isWidget) {
    return <WidgetHud />;
  }

  const { t } = useI18n();
  const [view, setView] = useState<ViewId>("live");
  const [settingsTab, setSettingsTab] = useState<SettingsTab | undefined>(undefined);
  const [runtime, setRuntime] = useState<RuntimeInfo | null>(null);
  const [settings, setSettings] = useState<Settings | null>(null);
  const [live, setLive] = useState<LiveSnapshot | null>(null);
  const [bootstrapError, setBootstrapError] = useState<string | null>(null);
  const [incidentCount, setIncidentCount] = useState(0);
  const [todayAnomalyCount, setTodayAnomalyCount] = useState(0);
  const [inspectTarget, setInspectTarget] = useState<ProcessInspectionTarget | null>(null);
  const [jumpTs, setJumpTs] = useState<number | null>(null);
  const [bookmarkBusy, setBookmarkBusy] = useState(false);
  const { toast, showToast, dismiss } = useToast();

  const refreshCounts = useCallback(async () => {
    try {
      const [incidents, anomaliesToday] = await Promise.all([
        api.listIncidents(),
        api.listAnomalies({ sinceMs: startOfTodayMs(), limit: 1000 }),
      ]);
      setIncidentCount(incidents.length);
      setTodayAnomalyCount(anomaliesToday.length);
    } catch {
      // Counters are cosmetic; the views surface their own errors.
    }
  }, []);

  const refreshLive = useCallback(async () => {
    try {
      const snapshot = await api.liveSnapshot(HISTORY_SECONDS);
      setLive(snapshot);
    } catch (err) {
      console.error("no se pudo refrescar el snapshot en vivo", err);
    }
  }, []);

  // Bootstrap: runtime info, settings and the first live snapshot.
  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const [info, loadedSettings] = await Promise.all([
          api.runtimeInfo(),
          api.getSettings(),
        ]);
        if (cancelled) return;
        setRuntime(info);
        setSettings(loadedSettings);
        await refreshLive();
        if (cancelled) return;
        setBootstrapError(null);
        void refreshCounts();
      } catch (err) {
        if (!cancelled) setBootstrapError(errorMessage(err));
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [refreshLive, refreshCounts]);

  // Live events + catch-up when the window becomes visible again. While hidden
  // in the tray the backend does not emit ticks, so focus triggers a snapshot.
  useEffect(() => {
    let disposed = false;
    const unlisteners: UnlistenFn[] = [];

    void onTick((payload) => {
      setLive((previous) => {
        if (!previous) return previous;
        if (previous.latest && payload.sample.ts <= previous.latest.sample.ts) return previous;
        const history = [...previous.history, payload.sample].slice(-HISTORY_SECONDS);
        return { ...previous, latest: payload, history };
      });
    }).then((fn) => {
      if (disposed) fn();
      else unlisteners.push(fn);
    });

    void onAnomaly((change) => {
      if (change.action === "created" && change.anomaly.startedAt >= startOfTodayMs()) {
        setTodayAnomalyCount((count) => count + 1);
      }
      setIncidentCount((count) => count);
    }).then((fn) => {
      if (disposed) fn();
      else unlisteners.push(fn);
    });

    const onFocus = () => {
      void refreshLive();
      void refreshCounts();
    };
    const onVisibility = () => {
      if (document.visibilityState === "visible") onFocus();
    };
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      disposed = true;
      unlisteners.forEach((fn) => fn());
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [refreshLive, refreshCounts]);

  // Refresh counters when navigating (e.g. after a new incident appeared).
  useEffect(() => {
    if (runtime && settings) void refreshCounts();
  }, [view, runtime, settings, refreshCounts]);

  const handleCreateBookmark = useCallback(async () => {
    if (bookmarkBusy) return;
    setBookmarkBusy(true);
    try {
      const incident = await api.createBookmark(null, 120);
      showToast(t("Marcador #{id} guardado (últimos 2 min congelados en Post-Mortem)", { id: incident.id }), "success");
      void refreshCounts();
    } catch (err) {
      showToast(t("No se pudo crear el marcador: {error}", { error: errorMessage(err) }), "error");
    } finally {
      setBookmarkBusy(false);
    }
  }, [bookmarkBusy, refreshCounts, showToast, t]);

  // Global Ctrl+Shift+B shortcut to drop a BlackBox bookmark anytime.
  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.ctrlKey && event.shiftKey && event.key.toLowerCase() === "b") {
        event.preventDefault();
        void handleCreateBookmark();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [handleCreateBookmark]);

  const handleJumpToTimeline = useCallback((ts: number) => {
    setJumpTs(ts);
    setView("live");
  }, []);

  const openSettings = useCallback((tab?: SettingsTab) => {
    setSettingsTab(tab);
    setView("settings");
  }, []);

  const navigateTo = useCallback((next: ViewId) => {
    if (next === "settings") setSettingsTab(undefined);
    setView(next);
  }, []);

  if (bootstrapError) {
    return (
      <div className="flex h-full items-center justify-center p-10">
        <div className="panel max-w-md px-6 py-5">
          <div className="flex items-center gap-2 text-[13px] font-medium text-critical">
            <CircleAlert className="h-4 w-4" />
            {t("No se pudo iniciar la interfaz")}
          </div>
          <p className="mt-2 text-[12px] leading-relaxed break-words text-muted">
            {bootstrapError}
          </p>
          <button
            type="button"
            onClick={() => window.location.reload()}
            className="mt-4 inline-flex h-8 items-center rounded-md border border-line bg-white/[0.03] px-3 text-[11.5px] text-zinc-200 transition-colors hover:bg-white/[0.06]"
          >
            {t("Reintentar")}
          </button>
        </div>
      </div>
    );
  }

  if (!runtime || !settings) {
    return (
      <div className="flex h-full items-center justify-center gap-2.5 text-[12.5px] text-muted">
        <LoaderCircle className="h-4 w-4 animate-spin text-faint" />
        {t("Iniciando BlackBox…")}
      </div>
    );
  }

  return (
    <div className="flex h-full overflow-hidden bg-bg text-ink">
      <Sidebar
        view={view}
        onNavigate={navigateTo}
        onBookmark={() => void handleCreateBookmark()}
        bookmarkBusy={bookmarkBusy}
        incidentCount={incidentCount}
        todayAnomalyCount={todayAnomalyCount}
        sessionId={runtime.sessionId}
        version={runtime.appVersion}
      />
      <main className="min-w-0 flex-1 overflow-y-auto">
        <div className="mx-auto w-full max-w-[1120px] px-7 py-6">
          {view === "live" ? (
            <LiveMonitorView
              live={live}
              settings={settings}
              fallbackMessage={runtime.sensorUnavailableMessage}
              onInspectProcess={setInspectTarget}
              onOpenSensors={() => setView("sensors")}
              onOpenSettings={() => openSettings("interface")}
              jumpTs={jumpTs}
              onClearJump={() => setJumpTs(null)}
            />
          ) : null}
          {view === "sensors" ? (
            <SensorsView
              live={live}
              settings={settings}
              onOpenSettings={() => openSettings()}
            />
          ) : null}
          {view === "hardware" ? (
            <HardwareView
              live={live}
              settings={settings}
              onInspectProcess={setInspectTarget}
            />
          ) : null}
          {view === "postmortem" ? <PostMortemView onInspectProcess={setInspectTarget} /> : null}
          {view === "anomalies" ? (
            <AnomaliesView
              settings={settings}
              onInspectProcess={setInspectTarget}
              onJumpToTimeline={handleJumpToTimeline}
            />
          ) : null}
          {view === "health" ? <HealthView onInspectProcess={setInspectTarget} /> : null}
          {view === "settings" ? (
            <SettingsView
              settings={settings}
              runtime={runtime}
              onSaved={setSettings}
              initialTab={settingsTab}
            />
          ) : null}
        </div>
      </main>
      <ProcessInspectorDrawer target={inspectTarget} onClose={() => setInspectTarget(null)} />
      <Toast toast={toast} onDismiss={dismiss} />
    </div>
  );
}
