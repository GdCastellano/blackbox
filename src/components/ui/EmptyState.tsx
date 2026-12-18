import type { LucideIcon } from "lucide-react";
import type { ReactNode } from "react";

export function EmptyState({
  icon: Icon,
  title,
  description,
  children,
}: {
  icon?: LucideIcon;
  title: string;
  description?: string;
  children?: ReactNode;
}) {
  return (
    <div className="panel flex flex-col items-center justify-center px-8 py-14 text-center">
      {Icon ? (
        <div className="mb-3.5 flex h-10 w-10 items-center justify-center rounded-xl border border-line bg-white/[0.02]">
          <Icon className="h-[18px] w-[18px] text-faint" />
        </div>
      ) : null}
      <div className="text-[14px] font-medium text-ink">{title}</div>
      {description ? (
        <p className="mt-1.5 max-w-[420px] text-[12px] leading-relaxed text-muted">
          {description}
        </p>
      ) : null}
      {children ? <div className="mt-5">{children}</div> : null}
    </div>
  );
}
