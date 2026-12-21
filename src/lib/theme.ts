export const palette = {
  bg: "#07080a",
  panel: "#101115",
  line: "#23262f",
  ink: "#f8fafc",
  muted: "#94a3b8",
  faint: "#8792a5",
  healthy: "#10b981",
  warning: "#f59e0b",
  critical: "#ef4444",
  seriesNeutral: "#d4d4d8",
  seriesMuted: "#8792a5",
} as const;

export type Tone = "healthy" | "warning" | "critical" | "neutral";

export const toneColor: Record<Tone, string> = {
  healthy: palette.healthy,
  warning: palette.warning,
  critical: palette.critical,
  neutral: palette.seriesNeutral,
};

export const toneTextClass: Record<Tone, string> = {
  healthy: "text-healthy",
  warning: "text-warning",
  critical: "text-critical",
  neutral: "text-muted",
};

export const toneDotClass: Record<Tone, string> = {
  healthy: "bg-healthy",
  warning: "bg-warning",
  critical: "bg-critical",
  neutral: "bg-faint",
};

export const toneBorderClass: Record<Tone, string> = {
  healthy: "border-healthy/30",
  warning: "border-warning/30",
  critical: "border-critical/30",
  neutral: "border-line",
};

export const toneSoftBgClass: Record<Tone, string> = {
  healthy: "bg-healthy/10",
  warning: "bg-warning/10",
  critical: "bg-critical/10",
  neutral: "bg-white/[0.03]",
};
