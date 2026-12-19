import {
  Activity,
  BatteryCharging,
  Bookmark,
  Cpu,
  History,
  LoaderCircle,
  Radar,
  Settings as SettingsIcon,
  type LucideIcon,
} from "lucide-react";

export type ViewId = "live" | "hardware" | "postmortem" | "anomalies" | "health" | "settings";

const NAV: { id: ViewId; label: string; icon: LucideIcon }[] = [
  { id: "live", label: "Live Monitor", icon: Activity },
  { id: "hardware", label: "Hardware", icon: Cpu },
  { id: "postmortem", label: "Post-Mortem", icon: History },
  { id: "anomalies", label: "Anomalías", icon: Radar },
  { id: "health", label: "Batería y térmica", icon: BatteryCharging },
  { id: "settings", label: "Ajustes", icon: SettingsIcon },
];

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

      <nav className="flex flex-col gap-0.5" aria-label="Vistas">
        {NAV.map(({ id, label, icon: Icon }) => {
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
              <span className="truncate">{label}</span>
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
          title="Congelar últimos 2 minutos como marcador manual (Ctrl+Shift+B)"
          className="flex h-8 w-full items-center justify-between rounded-md border border-line bg-white/[0.025] px-2.5 text-[11.5px] text-zinc-200 transition-colors hover:border-healthy/40 hover:bg-healthy/10 hover:text-healthy disabled:opacity-50"
        >
          <span className="flex items-center gap-2">
            {bookmarkBusy ? (
              <LoaderCircle className="h-3.5 w-3.5 animate-spin text-healthy" />
            ) : (
              <Bookmark className="h-3.5 w-3.5 text-healthy" />
            )}
            <span>Marcar momento</span>
          </span>
          <span className="num text-[9.5px] text-faint">⌃⇧B</span>
        </button>

        <div className="border-t border-line pt-3.5">
          <div className="flex items-center gap-2 text-[11.5px] text-muted">
            <span className="live-dot h-1.5 w-1.5 shrink-0 rounded-full bg-healthy" />
            <span>Muestreando · 1 Hz</span>
          </div>
          <div className="num mt-1.5 text-[10.5px] text-faint">
            {sessionId != null ? `Sesión #${sessionId}` : "Sesión —"}
            {version ? ` · v${version}` : ""}
          </div>
        </div>
      </div>
    </aside>
  );
}
