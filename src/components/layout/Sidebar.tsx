import { useEffect, useState } from "react";
import {
  Activity,
  ArrowUpCircle,
  BatteryCharging,
  Bookmark,
  Cpu,
  Gauge,
  History,
  LoaderCircle,
  PictureInPicture2,
  Radar,
  Settings as SettingsIcon,
  type LucideIcon,
} from "lucide-react";

import { api } from "../../lib/ipc";
import { useI18n } from "../../lib/i18n";
import { checkForUpdate, type UpdateInfo } from "../../lib/updateCheck";

export type ViewId =
  | "live"
  | "sensors"
  | "hardware"
  | "postmortem"
  | "anomalies"
  | "health"
  | "settings";

const NAV: { id: ViewId; icon: LucideIcon }[] = [
  { id: "live", icon: Activity },
  { id: "sensors", icon: Gauge },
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
    case "sensors":
      return t("Sensores");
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
}: {
  view: ViewId;
  onNavigate: (view: ViewId) => void;
  onBookmark: () => void;
  bookmarkBusy: boolean;
  incidentCount: number;
  todayAnomalyCount: number;
  sessionId: number | null;
  version: string | null;
}) {
  const { t } = useI18n();
  const [update, setUpdate] = useState<UpdateInfo | null>(null);

  useEffect(() => {
    let cancelled = false;
    void checkForUpdate(version).then((info) => {
      if (!cancelled && info) setUpdate(info);
    });
    return () => {
      cancelled = true;
    };
  }, [version]);
  return (
    <aside className="flex h-full w-[224px] shrink-0 flex-col border-r border-line bg-[#090a0d] px-3.5 py-4">
      <div className="mb-6 flex items-center gap-2.5 px-1.5">
        <BrandMark />
        <div className="min-w-0">
          <div className="flex items-center gap-1.5 text-[14px] leading-none font-semibold tracking-tight text-ink">
            <span>BlackBox</span>
            <span className="live-dot h-1.5 w-1.5 rounded-full bg-healthy" />
          </div>
          <div className="num mt-1 text-[8.5px] leading-none tracking-[0.22em] text-faint uppercase">
            Flight Recorder
          </div>
        </div>
      </div>

      <nav className="flex flex-col gap-1" aria-label={t("Vistas")}>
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
              className={`relative flex h-8.5 items-center gap-2.5 rounded-lg px-2.5 text-left text-[12.5px] transition-all ${
                active
                  ? "bg-white/[0.06] font-medium text-ink shadow-[inset_0_1px_0_rgba(255,255,255,0.05)]"
                  : "text-muted hover:bg-white/[0.03] hover:text-ink"
              }`}
            >
              {active ? (
                <span className="absolute left-0 top-1.5 bottom-1.5 w-[2.5px] rounded-r bg-healthy" />
              ) : null}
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

      <div className="mt-auto flex flex-col gap-2">
        {update ? (
          <a
            href={update.url}
            target="_blank"
            rel="noreferrer"
            className="flex items-center gap-2 rounded-md border border-healthy/35 bg-healthy/10 px-2.5 py-1.5 text-[11px] font-medium text-healthy transition-colors hover:bg-healthy/15"
          >
            <ArrowUpCircle className="h-3.5 w-3.5 shrink-0" />
            <span className="truncate">
              {t("Actualización")} {update.version}
            </span>
          </a>
        ) : null}

        <button
          type="button"
          onClick={() => void api.toggleWidget()}
          title={t("Abrir / cerrar widget HUD discreto (ideal para streaming)")}
          className="flex h-8 w-full items-center gap-2 rounded-md border border-line bg-white/[0.02] px-2.5 text-[11.5px] text-muted transition-colors hover:border-line hover:bg-white/[0.05] hover:text-ink"
        >
          <PictureInPicture2 className="h-3.5 w-3.5 text-faint" />
          <span>Widget HUD</span>
        </button>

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
            {sessionId != null ? t("Sesión #{id}", { id: sessionId }) : t("Sesión --")}
            {version ? ` · v${version}` : ""}
          </div>
        </div>
      </div>
    </aside>
  );
}
