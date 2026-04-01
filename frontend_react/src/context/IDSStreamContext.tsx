/**
 * IDSStreamContext — runs useIDSStream at the app root so the WebSocket
 * and alert state persist across page navigation and tab switches.
 */
import React, { createContext, useContext, useEffect, ReactNode } from 'react';
import { useIDSStream } from '../hooks/useIDSStream';
import type { CorrelatedIncident, TrafficPoint } from '../hooks/useIDSStream';

const IDS_CACHE_KEY = 'aegis_ids_alerts_cache';

// Mirror the full return type of useIDSStream
type IDSStreamContextType = ReturnType<typeof useIDSStream>;

const IDSStreamContext = createContext<IDSStreamContextType | undefined>(undefined);

export function IDSStreamProvider({ children }: { children: ReactNode }) {
  const stream = useIDSStream({ maxAlerts: 150 });

  // Cache alerts to sessionStorage so they survive tab switches
  useEffect(() => {
    if (stream.alerts.length > 0) {
      try {
        sessionStorage.setItem(IDS_CACHE_KEY, JSON.stringify(stream.alerts.slice(0, 100)));
      } catch {}
    }
  }, [stream.alerts]);

  return (
    <IDSStreamContext.Provider value={stream}>
      {children}
    </IDSStreamContext.Provider>
  );
}

export function useIDSStreamContext(): IDSStreamContextType {
  const ctx = useContext(IDSStreamContext);
  if (!ctx) throw new Error('useIDSStreamContext must be used within IDSStreamProvider');
  return ctx;
}
