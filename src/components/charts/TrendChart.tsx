import { useId } from "react";

import { useI18n } from "../../lib/i18n";

export interface TrendPoint {
  ts: number;
  value: number;
}

export interface TrendThreshold {
  value: number;
  color: string;
}

export function TrendChart({
  points,
  color,
  height = 48,
  fromTs,
  toTs,
  min,
  max,
  thresholds = [],
  ariaLabel,
  showArea = true,
}: {
  points: TrendPoint[];
  color: string;
  height?: number;
  fromTs?: number;
  toTs?: number;
  min?: number;
  max?: number;
  thresholds?: TrendThreshold[];
  ariaLabel?: string;
  showArea?: boolean;
}) {
  const { t } = useI18n();
  const gradientId = `trend-${useId().replace(/:/g, "")}`;
  const finite = points.filter(
    (point) => Number.isFinite(point.ts) && Number.isFinite(point.value),
  );
  if (finite.length < 2) {
    return (
      <div className="flex items-center text-[10.5px] text-faint" style={{ height }}>
        {t("Esperando más muestras…")}
      </div>
    );
  }

  const W = 600;
  const H = 100;
  const start = fromTs ?? finite[0].ts;
  const end = Math.max(toTs ?? finite[finite.length - 1].ts, start + 1);
  const xAt = (ts: number) =>
    Math.min(W, Math.max(0, ((ts - start) / (end - start)) * W));
  const values = finite.map((point) => point.value);
  const dataLo = Math.min(...values);
  const dataHi = Math.max(...values);
  const dataSpan = dataHi - dataLo;
  const pad = dataSpan > 0 ? dataSpan * 0.12 : Math.max(1, Math.abs(dataHi) * 0.02);
  const lo = min ?? dataLo - pad;
  const hi = max ?? dataHi + pad;
  const span = hi - lo || 1;
  const yAt = (value: number) =>
    H - 5 - ((Math.min(hi, Math.max(lo, value)) - lo) / span) * (H - 10);
  const coords = finite.map((point) => [xAt(point.ts), yAt(point.value)] as const);
  const line = coords
    .map(([x, y], index) => `${index === 0 ? "M" : "L"}${x.toFixed(2)},${y.toFixed(2)}`)
    .join(" ");
  const last = coords[coords.length - 1];
  const first = coords[0];
  const area = `${line} L${last[0].toFixed(2)},${H} L${first[0].toFixed(2)},${H} Z`;
  const visibleThresholds = thresholds.filter(
    (item) => Number.isFinite(item.value) && item.value >= lo && item.value <= hi,
  );

  return (
    <svg
      viewBox={`0 0 ${W} ${H}`}
      preserveAspectRatio="none"
      style={{ height }}
      className="block w-full overflow-visible"
      role="img"
      aria-label={ariaLabel ?? t("Tendencia del sensor")}
    >
      <defs>
        <linearGradient id={gradientId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.2" />
          <stop offset="100%" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      {[0.25, 0.5, 0.75].map((fraction) => (
        <line
          key={fraction}
          x1="0"
          y1={H * fraction}
          x2={W}
          y2={H * fraction}
          stroke="#ffffff"
          strokeOpacity="0.045"
          strokeWidth="1"
          vectorEffect="non-scaling-stroke"
        />
      ))}
      {showArea ? <path d={area} fill={`url(#${gradientId})`} /> : null}
      {visibleThresholds.map((item, index) => (
        <line
          key={index}
          x1="0"
          y1={yAt(item.value)}
          x2={W}
          y2={yAt(item.value)}
          stroke={item.color}
          strokeOpacity="0.55"
          strokeWidth="1"
          strokeDasharray="4 4"
          vectorEffect="non-scaling-stroke"
        />
      ))}
      <path
        d={line}
        fill="none"
        stroke={color}
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
        vectorEffect="non-scaling-stroke"
      />
    </svg>
  );
}
