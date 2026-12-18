import type { ReactNode } from "react";

export function NumberField({
  label,
  value,
  onChange,
  unit,
  step = 1,
  min,
  max,
  hint,
  disabled = false,
}: {
  label: string;
  value: number;
  onChange: (value: number) => void;
  unit?: string;
  step?: number;
  min?: number;
  max?: number;
  hint?: string;
  disabled?: boolean;
}) {
  return (
    <label className="block min-w-0" title={hint}>
      <span className="flex items-center justify-between gap-2">
        <span className="truncate text-[11.5px] text-muted">{label}</span>
        {unit ? <span className="num shrink-0 text-[10.5px] text-faint">{unit}</span> : null}
      </span>
      <input
        type="number"
        inputMode="decimal"
        className="num mt-1.5 h-8 w-full rounded-md border border-line bg-bg/60 px-2.5 text-[12.5px] text-ink outline-none transition-colors focus:border-healthy/50 disabled:opacity-50"
        value={Number.isFinite(value) ? value : 0}
        step={step}
        min={min}
        max={max}
        disabled={disabled}
        onChange={(event) => {
          const next = event.target.valueAsNumber;
          onChange(Number.isFinite(next) ? next : 0);
        }}
      />
    </label>
  );
}

export function FieldRow({
  label,
  description,
  children,
}: {
  label: string;
  description?: string;
  children: ReactNode;
}) {
  return (
    <div className="flex items-center justify-between gap-6 py-2.5">
      <div className="min-w-0">
        <div className="text-[12.5px] text-ink">{label}</div>
        {description ? <div className="mt-0.5 text-[11.5px] text-faint">{description}</div> : null}
      </div>
      <div className="shrink-0">{children}</div>
    </div>
  );
}
