import type { ReactNode } from "react";

export function ViewHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: ReactNode;
}) {
  return (
    <header className="mb-5 flex items-end justify-between gap-4 border-b border-line-soft pb-3.5">
      <div className="min-w-0">
        <h1 className="whitespace-nowrap text-[19px] leading-tight font-semibold tracking-tight text-ink">{title}</h1>
        {subtitle ? <p className="mt-1 text-[12px] text-muted">{subtitle}</p> : null}
      </div>
      {actions ? <div className="flex shrink-0 items-center gap-2.5">{actions}</div> : null}
    </header>
  );
}
