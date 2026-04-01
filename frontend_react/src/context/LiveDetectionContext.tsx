/**
 * LiveDetectionContext — global live stream that persists across navigation.
 * - Tab changes: WebSocket stays alive (context lives at app root)
 * - Page refresh: auto-reconnects if user had streaming active (localStorage flag)
 */
import React, { createContext, useContext, useState, useCallback, useRef, useEffect, ReactNode } from 'react';
import { connectLiveDetectionWebSocket, fetchLiveDetections, fetchDetectionMetrics } from '../api/detectionClient';
import type { Detection, DetectionMetrics } from '../api/detectionClient';

const MAX_DETECTIONS = 500;
const STREAM_STATE_KEY = 'aegis_stream_active';
const DETECTIONS_CACHE_KEY = 'aegis_detections_cache';

interface LiveDetectionContextType {
  detections: Detection[];
  metrics: DetectionMetrics | null;
  isConnected: boolean;
  isLoading: boolean;
  error: string | null;
  connect: () => void;
  disconnect: () => void;
  clearDetections: () => void;
  fetchBatch: (count?: number) => Promise<void>;
  getById: (id: string) => Detection | undefined;
}

const LiveDetectionContext = createContext<LiveDetectionContextType | undefined>(undefined);

export function LiveDetectionProvider({ children }: { children: ReactNode }) {
  const [detections, setDetections] = useState<Detection[]>(() => {
    // Restore cached detections on load so table isn't empty after refresh
    try {
      const cached = sessionStorage.getItem(DETECTIONS_CACHE_KEY);
      return cached ? JSON.parse(cached) : [];
    } catch { return []; }
  });
  const [metrics, setMetrics] = useState<DetectionMetrics | null>(null);
  const [isConnected, setIsConnected] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const wsRef = useRef<WebSocket | null>(null);

  // Persist detections to sessionStorage (survives tab switch, not full refresh)
  const addDetection = useCallback((det: Detection) => {
    setDetections(prev => {
      const next = [...prev, det].slice(-MAX_DETECTIONS);
      try { sessionStorage.setItem(DETECTIONS_CACHE_KEY, JSON.stringify(next.slice(-100))); } catch {}
      return next;
    });
  }, []);

  const connect = useCallback(() => {
    if (wsRef.current?.readyState === WebSocket.OPEN) return;
    setError(null);
    // Remember that user wants streaming active
    localStorage.setItem(STREAM_STATE_KEY, 'true');
    const ws = connectLiveDetectionWebSocket(
      (det) => { addDetection(det); setIsConnected(true); },
      () => { setError('WebSocket error'); setIsConnected(false); },
      () => { setIsConnected(false); }
    );
    ws.onopen = () => { setIsConnected(true); setError(null); };
    wsRef.current = ws;
  }, [addDetection]);

  const disconnect = useCallback(() => {
    wsRef.current?.close();
    wsRef.current = null;
    setIsConnected(false);
    // Remember that user explicitly stopped streaming
    localStorage.removeItem(STREAM_STATE_KEY);
  }, []);

  const clearDetections = useCallback(() => {
    setDetections([]);
    try { sessionStorage.removeItem(DETECTIONS_CACHE_KEY); } catch {}
  }, []);

  const fetchBatch = useCallback(async (count = 20) => {
    setIsLoading(true);
    try {
      const res = await fetchLiveDetections(count);
      setDetections(prev => {
        const combined = [...prev, ...res.detections].slice(-MAX_DETECTIONS);
        try { sessionStorage.setItem(DETECTIONS_CACHE_KEY, JSON.stringify(combined.slice(-100))); } catch {}
        return combined;
      });
      if (res.metrics) setMetrics(res.metrics);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Fetch failed');
    } finally {
      setIsLoading(false);
    }
  }, []);

  const getById = useCallback((id: string) => {
    return detections.find(d => d.id === id);
  }, [detections]);

  // Auto-reconnect on mount if user had streaming active before refresh
  useEffect(() => {
    const wasActive = localStorage.getItem(STREAM_STATE_KEY) === 'true';
    if (wasActive) {
      // Small delay to let the app fully mount
      const t = setTimeout(() => connect(), 500);
      return () => clearTimeout(t);
    }
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // Refresh metrics every 5s when connected
  useEffect(() => {
    if (!isConnected) return;
    const t = setInterval(async () => {
      try { const m = await fetchDetectionMetrics(); setMetrics(m); } catch {}
    }, 5000);
    return () => clearInterval(t);
  }, [isConnected]);

  return (
    <LiveDetectionContext.Provider value={{
      detections, metrics, isConnected, isLoading, error,
      connect, disconnect, clearDetections, fetchBatch, getById,
    }}>
      {children}
    </LiveDetectionContext.Provider>
  );
}

export function useLiveDetectionContext() {
  const ctx = useContext(LiveDetectionContext);
  if (!ctx) throw new Error('useLiveDetectionContext must be used within LiveDetectionProvider');
  return ctx;
}
