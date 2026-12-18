export const palette = {
  bg: "#09090b",
  panel: "#111113",
  line: "#27272a",
  ink: "#fafafa",
  muted: "#a1a1aa",
  faint: "#71717a",
  healthy: "#10b981",
  warning: "#f59e0b",
  critical: "#ef4444",
  seriesNeutral: "#d4d4d8",
  seriesMuted: "#8a8a93",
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
