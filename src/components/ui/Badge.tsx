import type { ReactNode } from "react";

export type BadgeTone = "neutral" | "healthy" | "warning" | "critical" | "outline";

const TONE_CLASS: Record<BadgeTone, string> = {
  neutral: "border-line bg-white/[0.03] text-muted",
  healthy: "border-healthy/25 bg-healthy/10 text-healthy",
  warning: "border-warning/25 bg-warning/10 text-warning",
  critical: "border-critical/30 bg-critical/10 text-critical",
  outline: "border-line bg-transparent text-muted",
};

export function Badge({
  tone = "neutral",
  children,
  className = "",
  dot = false,
}: {
  tone?: BadgeTone;
  children: ReactNode;
  className?: string;
  dot?: boolean;
}) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border px-1.5 py-[1.5px] text-[10.5px] leading-[1.35] font-medium ${TONE_CLASS[tone]} ${className}`}
    >
      {dot ? <span className="h-1 w-1 rounded-full bg-current" /> : null}
      {children}
    </span>
  );
}
