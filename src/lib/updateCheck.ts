const REPO_LATEST_URL = "https://api.github.com/repos/GdCastellano/blackbox/releases/latest";
const CACHE_KEY = "blackbox.updateCheck.v1";
const CACHE_TTL_MS = 6 * 60 * 60 * 1000;

export interface UpdateInfo {
  version: string;
  url: string;
}

interface CachedResult {
  checkedAt: number;
  latestVersion: string;
  url: string;
}

export function parseSemver(raw: string): [number, number, number] | null {
  const cleaned = raw.trim().replace(/^v/i, "").split("-")[0];
  const parts = cleaned.split(".").map((n) => Number.parseInt(n, 10));
  if (parts.length < 2 || parts.some((n) => Number.isNaN(n))) return null;
  return [parts[0] ?? 0, parts[1] ?? 0, parts[2] ?? 0];
}

export function isNewerVersion(current: string, latest: string): boolean {
  const c = parseSemver(current);
  const l = parseSemver(latest);
  if (!c || !l) return false;
  if (l[0] !== c[0]) return l[0] > c[0];
  if (l[1] !== c[1]) return l[1] > c[1];
  return l[2] > c[2];
}

export async function checkForUpdate(currentVersion: string | null): Promise<UpdateInfo | null> {
  if (!currentVersion) return null;
  try {
    const rawCache = typeof localStorage !== "undefined" ? localStorage.getItem(CACHE_KEY) : null;
    if (rawCache) {
      const parsed = JSON.parse(rawCache) as CachedResult;
      if (Date.now() - parsed.checkedAt < CACHE_TTL_MS) {
        return isNewerVersion(currentVersion, parsed.latestVersion)
          ? { version: parsed.latestVersion, url: parsed.url }
          : null;
      }
    }

    const res = await fetch(REPO_LATEST_URL, {
      headers: { Accept: "application/vnd.github+json" },
    });
    if (!res.ok) return null;
    const data = (await res.json()) as { tag_name?: string; html_url?: string };
    const latestVersion = data.tag_name?.trim();
    const url = data.html_url || "https://github.com/GdCastellano/blackbox/releases/latest";
    if (!latestVersion) return null;

    if (typeof localStorage !== "undefined") {
      localStorage.setItem(
        CACHE_KEY,
        JSON.stringify({ checkedAt: Date.now(), latestVersion, url } satisfies CachedResult),
      );
    }

    return isNewerVersion(currentVersion, latestVersion) ? { version: latestVersion, url } : null;
  } catch {
    return null;
  }
}
