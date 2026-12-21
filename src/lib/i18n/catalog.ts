import { sharedEn } from "./dict.shared";
import { liveEn } from "./dict.live";
import { hardwareEn } from "./dict.hardware";
import { postmortemEn } from "./dict.postmortem";
import { anomaliesEn } from "./dict.anomalies";
import { healthEn } from "./dict.health";
import { settingsEn } from "./dict.settings";
import { sensorsEn } from "./dict.sensors";

/**
 * Merged Spanish → English dictionary. Areas are split so each view module
 * keeps its own copy next to its translations.
 */
export const EN_CATALOG: Record<string, string> = {
  ...sharedEn,
  ...liveEn,
  ...hardwareEn,
  ...postmortemEn,
  ...anomaliesEn,
  ...healthEn,
  ...settingsEn,
  ...sensorsEn,
};
