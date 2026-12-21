import type { Settings } from "./types";

export const HUD_ITEM_IDS = [
  "temp",
  "cpu",
  "gpu",
  "ram",
  "ssd",
  "battery",
  "netDown",
  "netUp",
  "netLatency",
] as const;
export type HudItemId = (typeof HUD_ITEM_IDS)[number];
export const DEFAULT_HUD_ITEMS: HudItemId[] = ["temp", "cpu", "gpu", "ram", "ssd"];

export const LIVE_MONITOR_BLOCK_IDS = [
  "cpu",
  "ram",
  "disk",
  "io",
  "storage",
  "temperature",
  "internet",
  "sensors",
  "processes",
] as const;
export type LiveMonitorBlockId = (typeof LIVE_MONITOR_BLOCK_IDS)[number];
export const DEFAULT_LIVE_MONITOR_BLOCKS: LiveMonitorBlockId[] = [
  ...LIVE_MONITOR_BLOCK_IDS,
];

export const LIVE_MONITOR_EXTRA_KEYS = [
  "cpu_package_power_w",
  "gpu_power_w",
  "gpu_load_pct",
  "cpu_package_temp_c",
  "battery_charge_pct",
  "cpu_core_clock_mhz",
] as const;
export type LiveMonitorExtraKey = (typeof LIVE_MONITOR_EXTRA_KEYS)[number];

function sanitizeIds<T extends string>(raw: string[] | null | undefined, allowed: readonly T[]): T[] {
  const out: T[] = [];
  for (const item of raw ?? []) {
    if ((allowed as readonly string[]).includes(item) && !out.includes(item as T)) {
      out.push(item as T);
    }
  }
  return out;
}

export function effectiveHudItems(settings: Settings | null | undefined): HudItemId[] {
  if (!settings || !Array.isArray(settings.hudItems)) return [...DEFAULT_HUD_ITEMS];
  return sanitizeIds(settings.hudItems, HUD_ITEM_IDS);
}

export function effectiveLiveMonitorBlocks(
  settings: Settings | null | undefined,
): LiveMonitorBlockId[] {
  if (!settings || !Array.isArray(settings.liveMonitorItems)) {
    return [...DEFAULT_LIVE_MONITOR_BLOCKS];
  }
  return sanitizeIds(settings.liveMonitorItems, LIVE_MONITOR_BLOCK_IDS);
}

export function effectiveLiveMonitorExtras(
  settings: Settings | null | undefined,
): LiveMonitorExtraKey[] {
  if (!settings || !Array.isArray(settings.liveMonitorExtras)) return [];
  return sanitizeIds(settings.liveMonitorExtras, LIVE_MONITOR_EXTRA_KEYS);
}
