import {
  Activity,
  BatteryCharging,
  Bookmark,
  CircleAlert,
  Cpu,
  History,
  LoaderCircle,
  Radar,
  Settings as SettingsIcon,
  type LucideIcon,
} from "lucide-react";

import { humanDurationMs } from "../../lib/format";
import { useI18n } from "../../lib/i18n";
import type { Incident } from "../../lib/types";

export type ViewId = "live" | "hardware" | "postmortem" | "anomalies" | "health" | "settings";

const NAV: { id: ViewId; icon: LucideIcon }[] = [
  { id: "live", icon: Activity },
  { id: "hardware", icon: Cpu },
  { id: "postmortem", icon: History },
  { id: "anomalies", icon: Radar },
  { id: "health", icon: BatteryCharging },
  { id: "settings", icon: SettingsIcon },
];

function navLabel(id: ViewId, t: (text: string) => string): string {
  switch (id) {
    case "live":
      return t("Live Monitor");
    case "hardware":
      return t("Hardware");
    case "postmortem":
      return t("Post-Mortem");
    case "anomalies":
      return t("Anomalías");
    case "health":
      return t("Batería y térmica");
    case "settings":
      return t("Ajustes");
  }
}

function BrandMark() {
  return (
    <svg width="26" height="26" viewBox="0 0 32 32" aria-hidden="true" className="shrink-0">
      <rect x="1" y="1" width="30" height="30" rx="8" fill="#0A0A0D" stroke="#2E2E33" strokeWidth="1.2" />
      <path
        d="M6.4 18h4.2l2.2-4.6 2 8.6 2.3-12.6 2.2 10.2 1.8-1.6h4.5"
        fill="none"
        stroke="#10B981"
        strokeWidth="2.2"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function Sidebar({
  view,
  onNavigate,
  onBookmark,
  bookmarkBusy,
  incidentCount,
  todayAnomalyCount,
  sessionId,
  version,
  bootTimeMs,
  sessionStartedAt,
  unexpectedIncident,
}: {
  view: ViewId;
  onNavigate: (view: ViewId) => void;
  onBookmark: () => void;
  bookmarkBusy: boolean;
  incidentCount: number;
  todayAnomalyCount: number;
  sessionId: number | null;
  version: string | null;
  bootTimeMs: number | null;
  sessionStartedAt: number | null;
  unexpectedIncident: Incident | null;
}) {
  const { t } = useI18n();
  return (
    <aside className="flex h-full w-[216px] shrink-0 flex-col border-r border-line bg-[#0b0b0d] px-3 py-4">
      <div className="mb-6 flex items-center gap-2.5 px-1.5">
        <BrandMark />
        <div className="min-w-0">
          <div className="text-[13.5px] leading-none font-semibold tracking-tight text-ink">
            BlackBox
          </div>
          <div className="num mt-1 text-[8.5px] leading-none tracking-[0.2em] text-faint uppercase">
            Flight Recorder
          </div>
        </div>
      </div>

      <nav className="flex flex-col gap-0.5" aria-label={t("Vistas")}>
        {NAV.map(({ id, icon: Icon }) => {
          const active = view === id;
          const badge =
            id === "postmortem" ? incidentCount : id === "anomalies" ? todayAnomalyCount : 0;
          return (
            <button
              key={id}
              type="button"
              onClick={() => onNavigate(id)}
              aria-current={active ? "page" : undefined}
              className={`flex h-8 items-center gap-2.5 rounded-md px-2.5 text-left text-[12.5px] transition-colors ${
                active
                  ? "bg-white/[0.06] font-medium text-ink"
                  : "text-muted hover:bg-white/[0.03] hover:text-ink"
              }`}
            >
              <Icon
                className={`h-[15px] w-[15px] shrink-0 ${active ? "text-healthy" : "text-faint"}`}
                strokeWidth={1.8}
              />
              <span className="truncate">{navLabel(id, t)}</span>
              {badge > 0 ? (
                <span
                  className={`num ml-auto rounded px-1.5 text-[10px] leading-[17px] ${
                    id === "postmortem"
                      ? "bg-warning/10 text-warning"
                      : "bg-white/[0.05] text-muted"
                  }`}
                >
                  {badge > 999 ? "999+" : badge}
                </span>
              ) : null}
            </button>
          );
        })}
      </nav>

      <div className="mt-auto flex flex-col gap-3">
        <button
          type="button"
          disabled={bookmarkBusy}
          onClick={onBookmark}
          title={t("Congelar últimos 2 minutos como marcador manual (Ctrl+Shift+B)")}
          className="flex h-8 w-full items-center justify-between rounded-md border border-line bg-white/[0.025] px-2.5 text-[11.5px] text-zinc-200 transition-colors hover:border-healthy/40 hover:bg-healthy/10 hover:text-healthy disabled:opacity-50"
        >
          <span className="flex items-center gap-2">
            {bookmarkBusy ? (
              <LoaderCircle className="h-3.5 w-3.5 animate-spin text-healthy" />
            ) : (
              <Bookmark className="h-3.5 w-3.5 text-healthy" />
            )}
            <span>{t("Marcar momento")}</span>
          </span>
          <span className="num text-[9.5px] text-faint">⌃⇧B</span>
        </button>

        <div className="border-t border-line pt-3.5">
          <div className="flex items-center gap-2 text-[11.5px] text-muted">
            <span className="live-dot h-1.5 w-1.5 shrink-0 rounded-full bg-healthy" />
            <span>{t("Muestreando · 1 Hz")}</span>
          </div>
          <div className="num mt-1.5 text-[10.5px] text-faint">
            {sessionId != null ? t("Sesión #{id}", { id: sessionId }) : t("Sesión —")}
            {version ? ` · v${version}` : ""}
          </div>
          {bootTimeMs != null ? (
            <div
              className="num mt-1 text-[10.5px] text-faint"
              title={t("Tiempo encendido del sistema")}
            >
              {t("Sistema encendido hace {duration}", {
                duration: humanDurationMs(Date.now() - bootTimeMs),
              })}
            </div>
          ) : null}
          {sessionStartedAt != null ? (
            <div className="num text-[10.5px] text-faint">
              {t("Sesión iniciada hace {duration}", {
                duration: humanDurationMs(Date.now() - sessionStartedAt),
              })}
            </div>
          ) : null}
          {unexpectedIncident ? (
            <div
              className="mt-1.5 flex items-start gap-1.5 text-[10.5px] leading-snug text-warning"
              title={unexpectedIncident.headline}
            >
              <CircleAlert className="mt-px h-3 w-3 shrink-0" />
              <span>{t("Arranque tras cierre inesperado")}</span>
            </div>
          ) : null}
        </div>
      </div>
    </aside>
  );
}
