// src/hooks/useWebSocketAlerts.ts

import { useEffect, useRef, useCallback, useState } from 'react';
import type { Alert } from '../api/aegisClient';

const WS_BASE_URL = import.meta.env.VITE_AEGIS_WS_BASE_URL || 'ws://localhost:8000';
const IS_DEV = import.meta.env.DEV === true;

interface UseWebSocketAlertsOptions {
  enabled?: boolean;
  onAlert?: (alert: Alert) => void;
  onError?: (error: Event) => void;
  reconnectInterval?: number;
  maxReconnectAttempts?: number;
}

interface UseWebSocketAlertsReturn {
  isConnected: boolean;
  lastAlert: Alert | null;
  error: string | null;
  reconnectAttempts: number;
  disconnect: () => void;
  connect: () => void;
}

/**
 * Custom hook for WebSocket connection to receive real-time alerts
 * from the Aegis IDS backend at ws://localhost:8000/ws/alerts
 */
export function useWebSocketAlerts(
  options: UseWebSocketAlertsOptions = {}
): UseWebSocketAlertsReturn {
  const {
    enabled = true,
    onAlert,
    onError,
    reconnectInterval = 3000,
    maxReconnectAttempts = 10,
  } = options;

  const [isConnected, setIsConnected] = useState(false);
  const [lastAlert, setLastAlert] = useState<Alert | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [reconnectAttemptsDisplay, setReconnectAttemptsDisplay] = useState(0);

  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimeoutRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const shouldReconnectRef = useRef(true);
  const reconnectAttemptCountRef = useRef(0);
  const onAlertRef = useRef(onAlert);
  const onErrorRef = useRef(onError);

  useEffect(() => {
    onAlertRef.current = onAlert;
  }, [onAlert]);

  useEffect(() => {
    onErrorRef.current = onError;
  }, [onError]);

  const connect = useCallback(() => {
    if (!shouldReconnectRef.current) return;
    if (
      wsRef.current &&
      (wsRef.current.readyState === WebSocket.OPEN ||
        wsRef.current.readyState === WebSocket.CONNECTING)
    ) {
      return;
    }

    try {
      // Use /ws/detection/live for real ML model predictions
      const wsUrl = `${WS_BASE_URL}/ws/detection/live`;
      if (IS_DEV) console.log('[WebSocket] Connecting to ML detection stream:', wsUrl);
      
      const ws = new WebSocket(wsUrl);
      wsRef.current = ws;

      ws.onopen = () => {
        if (IS_DEV) console.log('[WebSocket] Connected');
        setIsConnected(true);
        setError(null);
        reconnectAttemptCountRef.current = 0;
        setReconnectAttemptsDisplay(0);
      };

      ws.onmessage = (event) => {
        try {
          const alert = JSON.parse(event.data) as Alert;
          setLastAlert(alert);
          onAlertRef.current?.(alert);
        } catch (err) {
          if (IS_DEV) console.error('[WebSocket] Failed to parse alert:', err);
          setError('Failed to parse alert data');
        }
      };

      ws.onerror = (event) => {
        if (IS_DEV) console.error('[WebSocket] Error:', event);
        setError('WebSocket connection error');
        onErrorRef.current?.(event);
      };

      ws.onclose = (event) => {
        if (IS_DEV) console.log('[WebSocket] Closed:', event.code, event.reason);
        setIsConnected(false);
        wsRef.current = null;

        if (!shouldReconnectRef.current) return;

        const attempt = reconnectAttemptCountRef.current + 1;
        if (attempt > maxReconnectAttempts) {
          setError(`Failed to reconnect after ${maxReconnectAttempts} attempts`);
          return;
        }

        reconnectAttemptCountRef.current = attempt;
        setReconnectAttemptsDisplay(attempt);

        const delay = Math.min(
          reconnectInterval * 2 ** (attempt - 1),
          reconnectInterval * 5
        );
        if (IS_DEV) {
          console.log(
            `[WebSocket] Reconnecting in ${delay}ms (attempt ${attempt}/${maxReconnectAttempts})`
          );
        }

        reconnectTimeoutRef.current = setTimeout(connect, delay);
      };
    } catch (err) {
      if (IS_DEV) console.error('[WebSocket] Connection error:', err);
      setError(err instanceof Error ? err.message : 'Failed to connect');
    }
  }, [maxReconnectAttempts, reconnectInterval]);

  const disconnect = useCallback(() => {
    if (IS_DEV) console.log('[WebSocket] Disconnecting');
    shouldReconnectRef.current = false;
    
    if (reconnectTimeoutRef.current) {
      clearTimeout(reconnectTimeoutRef.current);
      reconnectTimeoutRef.current = null;
    }

    if (wsRef.current) {
      wsRef.current.close();
      wsRef.current = null;
    }

    setIsConnected(false);
  }, []);

  // Connect on mount if enabled
  useEffect(() => {
    if (!enabled) return;

    shouldReconnectRef.current = true;
    reconnectAttemptCountRef.current = 0;
    setReconnectAttemptsDisplay(0);
    connect();

    return () => {
      disconnect();
    };
  }, [enabled, connect, disconnect]);

  return {
    isConnected,
    lastAlert,
    error,
    reconnectAttempts: reconnectAttemptsDisplay,
    disconnect,
    connect,
  };
}
