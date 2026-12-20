import type { CSSProperties } from "react";

import { useI18n } from "../../lib/i18n";
import { toneColor, type Tone } from "../../lib/theme";

export type HardwareComponentId = "cpu" | "fan" | "ram" | "ssd" | "battery";

export interface ComponentVisualState {
  tone: Tone;
  primaryText: string;
  secondaryText?: string;
  loadRatio: number; // 0..1
}

export interface ChassisTelemetry {
  systemLabel?: string;
  cpuLabel?: string;
  cpuVendor?: string;
  ramLeftLabel?: string;
  ramRightLabel?: string;
  ssdLabel?: string;
  ssdSubLabel?: string;
  batteryLabel?: string;
  cpu: ComponentVisualState;
  fan: ComponentVisualState & { spinDurationSec: number };
  ram: ComponentVisualState;
  ssd: ComponentVisualState;
  battery: ComponentVisualState;
}

function toneFill(tone: Tone, selected: boolean): string {
  const alpha = selected ? 0.2 : 0.11;
  switch (tone) {
    case "critical":
      return `rgba(239, 68, 68, ${selected ? 0.28 : 0.18})`;
    case "warning":
      return `rgba(245, 158, 11, ${selected ? 0.24 : 0.14})`;
    case "healthy":
      return `rgba(16, 185, 129, ${alpha})`;
    default:
      return selected ? "rgba(161, 161, 170, 0.14)" : "rgba(39, 39, 42, 0.45)";
  }
}

function toneStroke(tone: Tone, selected: boolean): string {
  if (tone === "critical") return toneColor.critical;
  if (tone === "warning") return toneColor.warning;
  if (tone === "healthy") return selected ? "#34d399" : toneColor.healthy;
  return selected ? "#a1a1aa" : "#3f3f46";
}

function clamp01(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.max(0, Math.min(1, value));
}

/**
 * Interactive top-down internal blueprint modeled after the Dell Inspiron 15 3511:
 * - Top-left-center: Centrifugal blower fan + top exhaust fins
 * - Top-center-right: Curved copper/black heatpipe + CPU heatsink block
 * - Middle-right: Dual SO-DIMM RAM slots side-by-side
 * - Center: Wi-Fi M.2 card + Kingston NV2 500GB M.2 2280 SSD extending left
 * - Middle-left: I/O daughterboard + horizontal flat ribbon cable
 * - Bottom-left: 2.5" drive bay (empty caddy)
 * - Bottom-center-right: Dell 41Wh Type G91J0 battery
 */
export function LaptopBlueprint({
  data,
  selected,
  onSelect,
}: {
  data: ChassisTelemetry;
  selected: HardwareComponentId;
  onSelect: (id: HardwareComponentId) => void;
}) {
  const { t } = useI18n();
  const cpuStroke = toneStroke(data.cpu.tone, selected === "cpu");
  const fanStroke = toneStroke(data.fan.tone, selected === "fan");
  const ramStroke = toneStroke(data.ram.tone, selected === "ram");
  const ssdStroke = toneStroke(data.ssd.tone, selected === "ssd");
  const batStroke = toneStroke(data.battery.tone, selected === "battery");

  const ramFill = clamp01(data.ram.loadRatio);
  const batFill = clamp01(data.battery.loadRatio);

  const interactiveProps = (id: HardwareComponentId, label: string) => ({
    role: "button" as const,
    tabIndex: 0,
    "aria-label": label,
    "aria-pressed": selected === id,
    onClick: () => onSelect(id),
    onKeyDown: (event: React.KeyboardEvent) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        onSelect(id);
      }
    },
    className: "cursor-pointer outline-none focus-visible:opacity-100",
  });

  return (
    <div className="panel relative overflow-hidden p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <span className="label">{t("Mapa interno")}</span>
          <span className="num text-[11px] text-faint">
            {data.systemLabel ?? t("Sistema detectado")}
          </span>
        </div>
        <div className="flex items-center gap-3 text-[10.5px] text-muted">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-healthy" />
            {t("Normal")}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-warning" />
            {t("Exigido")}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-critical" />
            {t("Crítico")}
          </span>
        </div>
      </div>

      <svg
        viewBox="0 0 800 500"
        className="h-auto w-full select-none"
        role="img"
        aria-label={t("Diagrama interno interactivo de la laptop")}
      >
        <defs>
          <pattern id="pcb-grid" width="20" height="20" patternUnits="userSpaceOnUse">
            <path
              d="M 20 0 L 0 0 0 20"
              fill="none"
              stroke="rgba(255,255,255,0.025)"
              strokeWidth="1"
            />
          </pattern>
          <filter id="glow-critical" x="-30%" y="-30%" width="160%" height="160%">
            <feGaussianBlur stdDeviation="6" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
          <filter id="glow-warning" x="-25%" y="-25%" width="150%" height="150%">
            <feGaussianBlur stdDeviation="4" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
          <filter id="glow-healthy" x="-20%" y="-20%" width="140%" height="140%">
            <feGaussianBlur stdDeviation="3" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* Outer Laptop Chassis Shell */}
        <rect
          x="16"
          y="22"
          width="768"
          height="462"
          rx="18"
          fill="#0c0c0f"
          stroke="#27272a"
          strokeWidth="2"
        />
        <rect
          x="24"
          y="30"
          width="752"
          height="446"
          rx="13"
          fill="url(#pcb-grid)"
          stroke="#1b1b1f"
          strokeWidth="1"
        />

        {/* Top Hinges & Rear Exhaust Vents */}
        <rect x="44" y="16" width="88" height="14" rx="4" fill="#18181b" stroke="#27272a" />
        <rect x="668" y="16" width="88" height="14" rx="4" fill="#18181b" stroke="#27272a" />
        {/* Exhaust fins above fan */}
        <g opacity="0.7">
          {Array.from({ length: 18 }).map((_, i) => (
            <line
              key={i}
              x1={196 + i * 9}
              y1="32"
              x2={196 + i * 9}
              y2="46"
              stroke={data.cpu.tone === "critical" ? "#ef4444" : "#3f3f46"}
              strokeWidth="2"
            />
          ))}
        </g>

        {/* Left I/O Daughterboard (USB/Audio PCB) */}
        <rect
          x="34"
          y="64"
          width="58"
          height="164"
          rx="6"
          fill="#111622"
          stroke="#1f2937"
          strokeWidth="1.2"
        />
        <text x="63" y="150" textAnchor="middle" fill="#52525b" fontSize="9" fontFamily="monospace">
          {t("I/O")}
        </text>

        {/* Right Main Motherboard PCB outline */}
        <path
          d="M 354 50 L 758 50 Q 766 50 766 58 L 766 244 Q 766 252 758 252 L 354 252 Q 346 252 346 244 L 346 58 Q 346 50 354 50 Z"
          fill="#0f1521"
          stroke="#1e293b"
          strokeWidth="1.2"
        />

        {/* Horizontal Flat Ribbon Cable (Left I/O to Motherboard) */}
        <rect
          x="92"
          y="146"
          width="258"
          height="24"
          rx="2"
          fill="rgba(228, 228, 231, 0.08)"
          stroke="rgba(228, 228, 231, 0.16)"
          strokeWidth="1"
        />
        <line x1="96" y1="158" x2="346" y2="158" stroke="rgba(255,255,255,0.06)" strokeDasharray="4 4" />

        {/* Empty 2.5" SATA Drive Bay (bottom-left, faithful to photo) */}
        <g opacity="0.55">
          <rect
            x="48"
            y="302"
            width="232"
            height="148"
            rx="8"
            fill="#101013"
            stroke="#27272a"
            strokeWidth="1.2"
            strokeDasharray="4 3"
          />
          <rect x="64" y="324" width="200" height="22" rx="3" fill="rgba(16,185,129,0.06)" />
          <rect x="64" y="406" width="200" height="22" rx="3" fill="rgba(16,185,129,0.06)" />
          <text
            x="164"
            y="381"
            textAnchor="middle"
            fill="#52525b"
            fontSize="10"
            fontFamily="monospace"
          >
            {t("BAHÍA 2.5\" (VACÍA)")}
          </text>
        </g>

        {/* Wi-Fi / WLAN M.2 Card (center, left of RAM) */}
        <g opacity="0.75">
          <rect
            x="362"
            y="152"
            width="42"
            height="62"
            rx="4"
            fill="#141418"
            stroke="#2e2e36"
            strokeWidth="1.2"
          />
          <text
            x="383"
            y="186"
            textAnchor="middle"
            fill="#71717a"
            fontSize="8.5"
            fontFamily="monospace"
          >
            {t("WLAN")}
          </text>
        </g>

        {/* ============================================================ */}
        {/* 1. BLOWER FAN (Top-left-center)                              */}
        {/* ============================================================ */}
        <g
          {...interactiveProps(
            "fan",
            t("Ventilador: {value}", { value: data.fan.primaryText }),
          )}
          filter={
            data.fan.tone === "critical"
              ? "url(#glow-critical)"
              : data.fan.tone === "warning"
                ? "url(#glow-warning)"
                : undefined
          }
        >
          {/* Fan housing */}
          <path
            d="M 184 54 L 318 54 L 330 112 Q 332 162 282 174 L 222 174 Q 180 172 180 128 Z"
            fill={toneFill(data.fan.tone, selected === "fan")}
            stroke={fanStroke}
            strokeWidth={selected === "fan" ? 2.2 : 1.5}
          />
          {data.fan.tone === "critical" ? (
            <circle
              cx="256"
              cy="118"
              r="46"
              fill="none"
              stroke="#ef4444"
              strokeWidth="2"
              className="hw-alert-pulse"
            />
          ) : null}

          {/* Rotating Impeller */}
          <g
            className="fan-impeller"
            style={{ "--fan-dur": `${data.fan.spinDurationSec}s` } as CSSProperties}
          >
            <circle
              cx="256"
              cy="118"
              r="38"
              fill="#0b0b0e"
              stroke={fanStroke}
              strokeWidth="1.2"
              strokeOpacity="0.7"
            />
            {Array.from({ length: 12 }).map((_, i) => {
              const angle = (i * 30 * Math.PI) / 180;
              const x1 = 256 + Math.cos(angle) * 14;
              const y1 = 118 + Math.sin(angle) * 14;
              const x2 = 256 + Math.cos(angle + 0.35) * 35;
              const y2 = 118 + Math.sin(angle + 0.35) * 35;
              return (
                <line
                  key={i}
                  x1={x1}
                  y1={y1}
                  x2={x2}
                  y2={y2}
                  stroke={fanStroke}
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeOpacity="0.85"
                />
              );
            })}
            <circle cx="256" cy="118" r="14" fill="#18181b" stroke={fanStroke} strokeWidth="1.2" />
          </g>

          <text
            x="256"
            y="192"
            textAnchor="middle"
            fill={fanStroke}
            fontSize="10"
            fontFamily="monospace"
            fontWeight="600"
          >
            {t("FAN · {value}", { value: data.fan.primaryText })}
          </text>
        </g>

        {/* ============================================================ */}
        {/* 2. CPU + HEATPIPE (Top-center-right)                         */}
        {/* ============================================================ */}
        <g
          {...interactiveProps("cpu", t("CPU: {value}", { value: data.cpu.primaryText }))}
          filter={
            data.cpu.tone === "critical"
              ? "url(#glow-critical)"
              : data.cpu.tone === "warning"
                ? "url(#glow-warning)"
                : undefined
          }
        >
          {/* Heatpipe curving from exhaust fins to left edge of CPU block */}
          <path
            d="M 296 64 C 348 64, 378 72, 412 96 C 428 106, 442 106, 456 106"
            fill="none"
            stroke={cpuStroke}
            strokeWidth="12"
            strokeLinecap="round"
            strokeOpacity="0.2"
          />
          <path
            d="M 296 64 C 348 64, 378 72, 412 96 C 428 106, 442 106, 456 106"
            fill="none"
            stroke={cpuStroke}
            strokeWidth="2.5"
            strokeLinecap="round"
            strokeOpacity="0.85"
          />

          {/* CPU Heatsink Block */}
          <rect
            x="456"
            y="72"
            width="138"
            height="68"
            rx="8"
            fill={toneFill(data.cpu.tone, selected === "cpu")}
            stroke={cpuStroke}
            strokeWidth={selected === "cpu" ? 2.2 : 1.5}
          />
          {data.cpu.tone === "critical" ? (
            <rect
              x="452"
              y="68"
              width="146"
              height="76"
              rx="10"
              fill="none"
              stroke="#ef4444"
              strokeWidth="2"
              className="hw-alert-pulse"
            />
          ) : null}

          {/* 4 Heatsink mounting screws */}
          <circle cx="468" cy="84" r="3" fill="#27272a" stroke={cpuStroke} strokeWidth="1" />
          <circle cx="582" cy="84" r="3" fill="#27272a" stroke={cpuStroke} strokeWidth="1" />
          <circle cx="468" cy="128" r="3" fill="#27272a" stroke={cpuStroke} strokeWidth="1" />
          <circle cx="582" cy="128" r="3" fill="#27272a" stroke={cpuStroke} strokeWidth="1" />

          <text
            x="525"
            y="88"
            textAnchor="middle"
            fill={data.cpuVendor?.toUpperCase() === "AMD" ? "#f97316" : "#60a5fa"}
            fontSize="8.5"
            fontFamily="sans-serif"
            fontWeight="700"
            letterSpacing="0.08em"
          >
            {data.cpuLabel ?? t("CPU")}
          </text>
          <text
            x="525"
            y="108"
            textAnchor="middle"
            fill="#fafafa"
            fontSize="12.5"
            fontFamily="monospace"
            fontWeight="600"
          >
            {t("CPU {value}", { value: data.cpu.primaryText })}
          </text>
          <text
            x="525"
            y="124"
            textAnchor="middle"
            fill={cpuStroke}
            fontSize="9.5"
            fontFamily="monospace"
          >
            {data.cpu.secondaryText ?? ""}
          </text>
        </g>

        {/* ============================================================ */}
        {/* 3. DUAL SO-DIMM RAM SLOTS (Middle-right, below CPU)          */}
        {/* ============================================================ */}
        <g
          {...interactiveProps("ram", t("Memoria RAM: {value}", { value: data.ram.primaryText }))}
          filter={
            data.ram.tone === "critical"
              ? "url(#glow-critical)"
              : data.ram.tone === "warning"
                ? "url(#glow-warning)"
                : undefined
          }
        >
          {/* Left SO-DIMM Stick */}
          <rect
            x="418"
            y="156"
            width="146"
            height="62"
            rx="5"
            fill={toneFill(data.ram.tone, selected === "ram")}
            stroke={ramStroke}
            strokeWidth={selected === "ram" ? 2.2 : 1.5}
          />
          {/* Right SO-DIMM Stick */}
          <rect
            x="576"
            y="156"
            width="146"
            height="62"
            rx="5"
            fill={toneFill(data.ram.tone, selected === "ram")}
            stroke={ramStroke}
            strokeWidth={selected === "ram" ? 2.2 : 1.5}
          />

          {/* Live RAM fill bar across both sticks */}
          <rect
            x="424"
            y="204"
            width="134"
            height="6"
            rx="3"
            fill="rgba(255,255,255,0.06)"
          />
          <rect
            x="424"
            y="204"
            width={Math.max(4, Math.round(134 * ramFill))}
            height="6"
            rx="3"
            fill={ramStroke}
          />
          <rect
            x="582"
            y="204"
            width="134"
            height="6"
            rx="3"
            fill="rgba(255,255,255,0.06)"
          />
          <rect
            x="582"
            y="204"
            width={Math.max(4, Math.round(134 * ramFill))}
            height="6"
            rx="3"
            fill={ramStroke}
          />

          {/* RAM Chips visual detail */}
          {[432, 464, 496, 528].map((x) => (
            <rect
              key={`r1-${x}`}
              x={x}
              y="165"
              width="20"
              height="14"
              rx="2"
              fill="rgba(255,255,255,0.06)"
            />
          ))}
          {[590, 622, 654, 686].map((x) => (
            <rect
              key={`r2-${x}`}
              x={x}
              y="165"
              width="20"
              height="14"
              rx="2"
              fill="rgba(255,255,255,0.06)"
            />
          ))}

          <text
            x="491"
            y="196"
            textAnchor="middle"
            fill="#fafafa"
            fontSize="10"
            fontFamily="monospace"
            fontWeight="600"
          >
            {data.ramLeftLabel ?? t("RAM · {value}", { value: data.ram.primaryText })}
          </text>
          <text
            x="649"
            y="196"
            textAnchor="middle"
            fill={ramStroke}
            fontSize="10"
            fontFamily="monospace"
            fontWeight="600"
          >
            {data.ramRightLabel ?? t("SO-DIMM")}
          </text>
        </g>

        {/* ============================================================ */}
        {/* 4. KINGSTON NV2 500GB M.2 NVMe SSD (Center-left, horizontal) */}
        {/* ============================================================ */}
        <g
          {...interactiveProps("ssd", t("SSD NVMe: {value}", { value: data.ssd.primaryText }))}
          filter={
            data.ssd.tone === "critical"
              ? "url(#glow-critical)"
              : data.ssd.tone === "warning"
                ? "url(#glow-warning)"
                : undefined
          }
        >
          {/* M.2 Connector Socket */}
          <rect x="334" y="210" width="12" height="44" rx="2" fill="#27272a" />

          {/* SSD Stick Body (2280 horizontal extending left) */}
          <rect
            x="148"
            y="212"
            width="186"
            height="40"
            rx="5"
            fill={toneFill(data.ssd.tone, selected === "ssd")}
            stroke={ssdStroke}
            strokeWidth={selected === "ssd" ? 2.2 : 1.5}
          />
          {data.ssd.tone === "critical" ? (
            <rect
              x="144"
              y="208"
              width="194"
              height="48"
              rx="7"
              fill="none"
              stroke="#ef4444"
              strokeWidth="2"
              className="hw-alert-pulse"
            />
          ) : null}

          {/* Mounting notch on left end */}
          <circle cx="155" cy="232" r="3" fill="#09090b" stroke={ssdStroke} strokeWidth="1" />

          <text
            x="244"
            y="229"
            textAnchor="middle"
            fill="#fafafa"
            fontSize="10"
            fontFamily="monospace"
            fontWeight="600"
          >
            {data.ssdLabel ?? t("NVMe SSD")} · {data.ssd.primaryText}
          </text>
          <text
            x="244"
            y="244"
            textAnchor="middle"
            fill={ssdStroke}
            fontSize="9.5"
            fontFamily="monospace"
          >
            {data.ssdSubLabel ?? data.ssd.secondaryText ?? ""}
          </text>
        </g>

        {/* ============================================================ */}
        {/* 5. DELL 41Wh BATTERY (Bottom-center-right)                   */}
        {/* ============================================================ */}
        <g
          {...interactiveProps(
            "battery",
            t("Batería: {value}", { value: data.battery.primaryText }),
          )}
          filter={
            data.battery.tone === "critical"
              ? "url(#glow-critical)"
              : data.battery.tone === "warning"
                ? "url(#glow-warning)"
                : undefined
          }
        >
          <rect
            x="306"
            y="292"
            width="436"
            height="156"
            rx="10"
            fill={toneFill(data.battery.tone, selected === "battery")}
            stroke={batStroke}
            strokeWidth={selected === "battery" ? 2.2 : 1.5}
          />
          {/* 3-cell divider lines */}
          <line x1="452" y1="300" x2="452" y2="440" stroke="rgba(255,255,255,0.06)" />
          <line x1="598" y1="300" x2="598" y2="440" stroke="rgba(255,255,255,0.06)" />

          {/* Charge progress bar */}
          <rect
            x="326"
            y="416"
            width="396"
            height="10"
            rx="5"
            fill="rgba(255,255,255,0.06)"
          />
          <rect
            x="326"
            y="416"
            width={Math.max(8, Math.round(396 * batFill))}
            height="10"
            rx="5"
            fill={batStroke}
          />

          <text
            x="332"
            y="328"
            fill="#a1a1aa"
            fontSize="10"
            fontFamily="monospace"
            fontWeight="600"
          >
            {data.batteryLabel ?? t("BATERÍA")}
          </text>
          <text
            x="332"
            y="366"
            fill="#fafafa"
            fontSize="24"
            fontFamily="monospace"
            fontWeight="600"
          >
            {data.battery.primaryText}
          </text>
          <text x="332" y="388" fill={batStroke} fontSize="11" fontFamily="monospace">
            {data.battery.secondaryText ?? ""}
          </text>
        </g>

        {/* Bottom Speakers & Chassis Screws */}
        <circle cx="48" cy="462" r="4" fill="#18181b" stroke="#27272a" />
        <circle cx="752" cy="462" r="4" fill="#18181b" stroke="#27272a" />
      </svg>
    </div>
  );
}
