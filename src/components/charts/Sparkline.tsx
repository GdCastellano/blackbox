import { useId } from "react";

import { useI18n } from "../../lib/i18n";

export function Sparkline({
  values,
  color,
  height = 34,
  min,
  max,
}: {
  values: (number | null)[];
  color: string;
  height?: number;
  min?: number;
  max?: number;
}) {
  const gradientId = `spark-${useId().replace(/:/g, "")}`;
  const { t } = useI18n();
  const W = 240;
  const H = 40;

  const finite = values.filter((v): v is number => v != null && Number.isFinite(v));
  if (finite.length < 2) {
    return (
      <div
        className="flex items-center text-[10.5px] text-faint"
        style={{ height }}
      >
        {t("Esperando más muestras…")}
      </div>
    );
  }

  const lo = min ?? Math.min(...finite);
  const hi = max ?? Math.max(...finite);
  const span = hi - lo || 1;
  const count = values.length;
  const xAt = (index: number) => (count <= 1 ? 0 : (index / (count - 1)) * W);
  const yAt = (value: number) => {
    const clamped = Math.min(hi, Math.max(lo, value));
    return H - 3 - ((clamped - lo) / span) * (H - 6);
  };

  // Line breaks on null gaps so missing seconds are visible.
  const segments: string[] = [];
  let current = "";
  let drawing = false;
  values.forEach((value, index) => {
    if (value == null || !Number.isFinite(value)) {
      if (current) {
        segments.push(current);
        current = "";
        drawing = false;
      }
      return;
    }
    const x = xAt(index);
    const y = yAt(value);
    current += `${drawing ? "L" : "M"}${x.toFixed(2)},${y.toFixed(2)}`;
    drawing = true;
  });
  if (current) segments.push(current);

  const points = values
    .map((value, index) => {
      if (value == null || !Number.isFinite(value)) return null;
      return [xAt(index), yAt(value)] as const;
    })
    .filter((point): point is readonly [number, number] => point != null);

  const areaPath =
    points.length >= 2
      ? `M${points[0][0].toFixed(2)},${H} ` +
        points.map(([x, y]) => `L${x.toFixed(2)},${y.toFixed(2)}`).join(" ") +
        ` L${points[points.length - 1][0].toFixed(2)},${H} Z`
      : "";

  return (
    <svg
      viewBox={`0 0 ${W} ${H}`}
      preserveAspectRatio="none"
      style={{ height }}
      className="block w-full overflow-visible"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={gradientId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.22" />
          <stop offset="100%" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      {areaPath ? <path d={areaPath} fill={`url(#${gradientId})`} /> : null}
      <path
        d={segments.join(" ")}
        fill="none"
        stroke={color}
        strokeWidth="1.6"
        strokeLinecap="round"
        strokeLinejoin="round"
        vectorEffect="non-scaling-stroke"
      />
    </svg>
  );
}
