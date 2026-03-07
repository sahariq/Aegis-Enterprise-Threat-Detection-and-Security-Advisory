/**
 * Alert Store - Single Source of Truth
 * Centralized state management for all alerts and statistics
 * Consumed by ALL pages, no duplication
 * Uses React Context for state management (no external dependencies)
 */

import React, { createContext, useContext, useState, useCallback } from 'react';

export interface Alert {
  id: string;
  timestamp: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  type: string;
  sourceIp: string;
  destinationIp?: string;
  description: string;
  protocol?: string;
  confidence?: number;
  modelUsed?: string;
  mitreTechniques?: string[];
  [key: string]: any;
}

export interface AlertStats {
  total: number;
  bySeverity: Record<string, number>;
  byAttackType: Record<string, number>;
  detectionRate: number;
  riskScore: number;
  responseTime: number;
}

export interface AlertState {
  // Data
  alerts: Alert[];
  stats: AlertStats;
  
  // State
  loading: boolean;
  error: string | null;
  lastUpdated: number;
  
  // Actions
  setAlerts: (alerts: Alert[]) => void;
  setStats: (stats: AlertStats) => void;
  addAlert: (alert: Alert) => void;
  removeAlert: (id: string) => void;
  clearAlerts: () => void;
  setLoading: (loading: boolean) => void;
  setError: (error: string | null) => void;
  reset: () => void;
}

const initialStats: AlertStats = {
  total: 0,
  bySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
  byAttackType: {},
  detectionRate: 0,
  riskScore: 0,
  responseTime: 0,
};

const AlertStoreContext = createContext<AlertState | undefined>(undefined);
let activeAlertStore: AlertState | null = null;

const emptyStoreState = {
  alerts: [] as Alert[],
  stats: initialStats,
  loading: false,
  error: null as string | null,
  lastUpdated: 0,
};

export const alertStore = {
  get alerts() {
    return activeAlertStore?.alerts ?? emptyStoreState.alerts;
  },
  get stats() {
    return activeAlertStore?.stats ?? emptyStoreState.stats;
  },
  get loading() {
    return activeAlertStore?.loading ?? emptyStoreState.loading;
  },
  get error() {
    return activeAlertStore?.error ?? emptyStoreState.error;
  },
  get lastUpdated() {
    return activeAlertStore?.lastUpdated ?? emptyStoreState.lastUpdated;
  },
  setAlerts(alerts: Alert[]) {
    activeAlertStore?.setAlerts(alerts);
  },
  setStats(stats: AlertStats) {
    activeAlertStore?.setStats(stats);
  },
  addAlert(alert: Alert) {
    activeAlertStore?.addAlert(alert);
  },
  removeAlert(id: string) {
    activeAlertStore?.removeAlert(id);
  },
  clearAlerts() {
    activeAlertStore?.clearAlerts();
  },
  setLoading(loading: boolean) {
    activeAlertStore?.setLoading(loading);
  },
  setError(error: string | null) {
    activeAlertStore?.setError(error);
  },
  reset() {
    activeAlertStore?.reset();
  },
};

/**
 * Calculate statistics from alerts
 */
function calculateStats(alerts: Alert[]): AlertStats {
  const stats: AlertStats = {
    total: alerts.length,
    bySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
    byAttackType: {},
    detectionRate: 0,
    riskScore: 0,
    responseTime: 0,
  };

  alerts.forEach((alert) => {
    // Count by severity
    if (alert.severity in stats.bySeverity) {
      stats.bySeverity[alert.severity]++;
    }

    // Count by attack type
    if (alert.type) {
      stats.byAttackType[alert.type] = (stats.byAttackType[alert.type] || 0) + 1;
    }
  });

  // Calculate risk score (0-100)
  stats.riskScore = Math.min(
    100,
    (stats.bySeverity.critical * 40 +
      stats.bySeverity.high * 20 +
      stats.bySeverity.medium * 10 +
      stats.bySeverity.low * 5) /
      Math.max(1, stats.total)
  );

  // Calculate detection rate (mock: 95%)
  stats.detectionRate = 95;

  // Calculate response time (mock: 150ms)
  stats.responseTime = 150;

  return stats;
}

/**
 * Alert Store Provider Component
 */
export const AlertStoreProvider = ({ children }: { children: React.ReactNode }) => {
  const [alerts, setAlertsState] = useState<Alert[]>([]);
  const [stats, setStatsState] = useState<AlertStats>(initialStats);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState(0);

  const setAlerts = useCallback((newAlerts: Alert[]) => {
    console.log('[AlertStore] setAlerts called with', newAlerts.length, 'alerts');
    console.log('[AlertStore] First alert:', newAlerts[0]);
    setAlertsState(newAlerts);
    const newStats = calculateStats(newAlerts);
    console.log('[AlertStore] Calculated stats:', newStats);
    setStatsState(newStats);
    setLastUpdated(Date.now());
    setError(null);
  }, []);

  const setStats = useCallback((newStats: AlertStats) => {
    setStatsState(newStats);
    setLastUpdated(Date.now());
  }, []);

  const addAlert = useCallback((alert: Alert) => {
    setAlertsState((prev) => {
      const newAlerts = [alert, ...prev];
      const newStats = calculateStats(newAlerts);
      setStatsState(newStats);
      setLastUpdated(Date.now());
      return newAlerts;
    });
  }, []);

  const removeAlert = useCallback((id: string) => {
    setAlertsState((prev) => {
      const newAlerts = prev.filter((a) => a.id !== id);
      const newStats = calculateStats(newAlerts);
      setStatsState(newStats);
      setLastUpdated(Date.now());
      return newAlerts;
    });
  }, []);

  const clearAlerts = useCallback(() => {
    setAlertsState([]);
    setStatsState(initialStats);
    setLastUpdated(Date.now());
  }, []);

  const reset = useCallback(() => {
    setAlertsState([]);
    setStatsState(initialStats);
    setLoading(false);
    setError(null);
    setLastUpdated(0);
  }, []);

  const value: AlertState = {
    alerts,
    stats,
    loading,
    error,
    lastUpdated,
    setAlerts,
    setStats,
    addAlert,
    removeAlert,
    clearAlerts,
    setLoading,
    setError,
    reset,
  };

  activeAlertStore = value;

  return React.createElement(
    AlertStoreContext.Provider,
    { value },
    children
  );
};

/**
 * Hook to use alert store
 */
export function useAlertStore(): AlertState {
  const context = useContext(AlertStoreContext);
  if (!context) {
    throw new Error('useAlertStore must be used within AlertStoreProvider');
  }
  return context;
}
