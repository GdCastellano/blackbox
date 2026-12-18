import { useCallback, useEffect, useState } from "react";

import { api, errorMessage } from "../lib/ipc";
import type { Incident, IncidentDetail } from "../lib/types";

export interface IncidentsState {
  incidents: Incident[];
  listLoading: boolean;
  listError: string | null;
  selectedId: number | null;
  select: (id: number) => void;
  detail: IncidentDetail | null;
  detailLoading: boolean;
  detailError: string | null;
  reload: () => void;
}

/** Loads the incident list + the frozen detail of the selected incident. */
export function useIncidents(): IncidentsState {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [listLoading, setListLoading] = useState(true);
  const [listError, setListError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [detail, setDetail] = useState<IncidentDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const loadList = useCallback(async (keepSelection: boolean) => {
    try {
      const list = await api.listIncidents();
      setIncidents(list);
      setListError(null);
      setSelectedId((current) => {
        if (keepSelection && current != null && list.some((item) => item.id === current)) {
          return current;
        }
        return list.length > 0 ? list[0].id : null;
      });
    } catch (err) {
      setListError(errorMessage(err));
    } finally {
      setListLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadList(false);
    const onFocus = () => {
      void loadList(true);
    };
    window.addEventListener("focus", onFocus);
    return () => window.removeEventListener("focus", onFocus);
  }, [loadList]);

  useEffect(() => {
    if (selectedId == null) {
      setDetail(null);
      setDetailError(null);
      return;
    }
    let cancelled = false;
    setDetail(null);
    setDetailError(null);
    setDetailLoading(true);
    api
      .incidentDetail(selectedId)
      .then((result) => {
        if (!cancelled) setDetail(result);
      })
      .catch((err) => {
        if (!cancelled) {
          setDetail(null);
          setDetailError(errorMessage(err));
        }
      })
      .finally(() => {
        if (!cancelled) setDetailLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedId]);

  return {
    incidents,
    listLoading,
    listError,
    selectedId,
    select: setSelectedId,
    detail,
    detailLoading,
    detailError,
    reload: () => {
      void loadList(true);
    },
  };
}
