/**
 * useAlerts Hook
 * Provides access to centralized alert store
 * All pages should use this instead of direct API calls
 */

import { useAlertStore } from '../store/alertStore';

export function useAlerts() {
  const store = useAlertStore();
  
  return {
    alerts: store.alerts,
    stats: store.stats,
    loading: store.loading,
    error: store.error,
    isEmpty: store.alerts.length === 0,
    hasError: store.error !== null,
  };
}

/**
 * useAlertStats Hook
 * Provides access to alert statistics only
 */
export function useAlertStats() {
  const store = useAlertStore();

  return {
    stats: store.stats,
    loading: store.loading,
    total: store.stats.total,
    bySeverity: store.stats.bySeverity,
    byAttackType: store.stats.byAttackType,
    riskScore: store.stats.riskScore,
    detectionRate: store.stats.detectionRate,
    responseTime: store.stats.responseTime,
  };
}

/**
 * useAlertActions Hook
 * Provides access to alert store actions
 */
export function useAlertActions() {
  const store = useAlertStore();

  return {
    setAlerts: store.setAlerts,
    addAlert: store.addAlert,
    removeAlert: store.removeAlert,
    clearAlerts: store.clearAlerts,
    setLoading: store.setLoading,
    setError: store.setError,
    reset: store.reset,
  };
}
