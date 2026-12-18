import { useCallback, useEffect, useRef, useState } from "react";
import type { UnlistenFn } from "@tauri-apps/api/event";

import { api, errorMessage, onAnomaly } from "../lib/ipc";
import type { Anomaly, AnomalyFilter } from "../lib/types";

export interface AnomaliesState {
  items: Anomaly[];
  loading: boolean;
  error: string | null;
  reload: () => void;
}

function matches(anomaly: Anomaly, kind: string, severity: string): boolean {
  return (
    (kind === "all" || anomaly.kind === kind) &&
    (severity === "all" || anomaly.severity === severity)
  );
}

function sortItems(items: Anomaly[]): Anomaly[] {
  return [...items].sort((a, b) => b.startedAt - a.startedAt || b.id - a.id);
}

/** Loads the anomaly feed for the active filters and keeps it live via events. */
export function useAnomalies(kind: string, severity: string): AnomaliesState {
  const [items, setItems] = useState<Anomaly[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const filtersRef = useRef({ kind, severity });
  filtersRef.current = { kind, severity };

  const load = useCallback(async () => {
    try {
      const filter: AnomalyFilter = {
        kind: kind === "all" ? null : kind,
        severity: severity === "all" ? null : severity,
        limit: 400,
      };
      const list = await api.listAnomalies(filter);
      setItems(sortItems(list));
      setError(null);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [kind, severity]);

  useEffect(() => {
    setLoading(true);
    void load();
  }, [load]);

  useEffect(() => {
    let disposed = false;
    let unlisten: UnlistenFn | undefined;

    void onAnomaly((change) => {
      const active = filtersRef.current;
      setItems((previous) => {
        const index = previous.findIndex((item) => item.id === change.anomaly.id);
        if (index >= 0) {
          if (change.action === "closed" && !matches(change.anomaly, active.kind, active.severity)) {
            const next = [...previous];
            next.splice(index, 1);
            return next;
          }
          const next = [...previous];
          next[index] = change.anomaly;
          return next;
        }
        if (change.action !== "closed" && matches(change.anomaly, active.kind, active.severity)) {
          return sortItems([change.anomaly, ...previous]).slice(0, 400);
        }
        return previous;
      });
    }).then((fn) => {
      if (disposed) fn();
      else unlisten = fn;
    });

    const onFocus = () => {
      void load();
    };
    window.addEventListener("focus", onFocus);
    return () => {
      disposed = true;
      unlisten?.();
      window.removeEventListener("focus", onFocus);
    };
  }, [load]);

  return {
    items,
    loading,
    error,
    reload: () => {
      void load();
    },
  };
}
