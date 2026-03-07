/**
 * IDS Data Service - Central Data Polling
 * Single source for all alert and stats fetching
 * Handles polling, caching, and store updates
 */

import { useAlertStore, type Alert, type AlertStats } from '../store/alertStore';

const IS_DEV = import.meta.env.DEV === true;

type AlertRecord = Alert;
type StatsRecord = AlertStats;

const EMPTY_STATS: AlertStats = {
  total: 0,
  bySeverity: { critical: 0, high: 0, medium: 0, low: 0 },
  byAttackType: {},
  detectionRate: 0,
  riskScore: 0,
  responseTime: 0,
};

function fingerprintAlerts(alerts: AlertRecord[]): string {
  if (alerts.length === 0) return '[]';
  return `${alerts.length}:${String(alerts[0]?.id ?? '')}:${String(
    alerts[alerts.length - 1]?.id ?? ''
  )}`;
}

function fingerprintStats(stats: StatsRecord): string {
  const bySeverity = stats.bySeverity;
  return [
    String(stats.total ?? 0),
    String(bySeverity.critical ?? 0),
    String(bySeverity.high ?? 0),
    String(bySeverity.medium ?? 0),
    String(bySeverity.low ?? 0),
  ].join(':');
}

export interface IDSDataServiceConfig {
  pollingInterval?: number; // milliseconds
  enableAutoPolling?: boolean;
}

class IDSDataService {
  private pollingInterval: number = 3000; // 3 seconds default
  private pollingTimer: ReturnType<typeof setTimeout> | null = null;
  private isPolling: boolean = false;
  private lastFetchTime: number = 0;
  private fetchInProgress: boolean = false;
  private abortController: AbortController | null = null;
  private lastAlertsFingerprint: string = '';
  private lastStatsFingerprint: string = '';

  constructor(config: IDSDataServiceConfig = {}) {
    this.pollingInterval = config.pollingInterval || 3000;
    if (config.enableAutoPolling) {
      this.startPolling();
    }
  }

  /**
   * Start polling for alerts and stats
   */
  startPolling(): void {
    if (this.isPolling) {
      if (IS_DEV) console.warn('[IDSDataService] Polling already active');
      return;
    }

    if (IS_DEV) {
      console.log('[IDSDataService] Starting polling with interval:', this.pollingInterval);
    }
    this.isPolling = true;

    // Initial fetch
    void this.poll();
  }

  /**
   * Stop polling
   */
  stopPolling(): void {
    if (!this.isPolling) return;

    if (IS_DEV) console.log('[IDSDataService] Stopping polling');
    this.isPolling = false;

    if (this.pollingTimer) {
      clearTimeout(this.pollingTimer);
      this.pollingTimer = null;
    }

    this.abortController?.abort();
    this.abortController = null;
  }

  private scheduleNextPoll(): void {
    if (!this.isPolling) return;
    this.pollingTimer = setTimeout(() => {
      void this.poll();
    }, this.pollingInterval);
  }

  /**
   * Single poll cycle: fetch alerts and stats
   */
  private async poll(): Promise<void> {
    if (!this.isPolling) return;
    if (this.fetchInProgress) {
      return;
    }

    this.abortController = new AbortController();
    const { signal } = this.abortController;

    try {
      this.fetchInProgress = true;
      const store = useAlertStore();
      store.setLoading(true);
      if (IS_DEV) console.log('[IDSDataService] Poll cycle started');

      // Fetch alerts and stats in parallel
      const [alerts, stats] = await Promise.all([
        this.fetchAlerts(signal),
        this.fetchStats(signal),
      ]);

      if (signal.aborted) return;

      if (IS_DEV) {
        console.log('[IDSDataService] Fetched data:', {
          alertCount: alerts.length,
          statsTotal: stats.total,
        });
      }

      const alertsFingerprint = fingerprintAlerts(alerts);
      const statsFingerprint = fingerprintStats(stats);
      const hasChanged =
        alertsFingerprint !== this.lastAlertsFingerprint ||
        statsFingerprint !== this.lastStatsFingerprint;

      if (hasChanged) {
        this.lastAlertsFingerprint = alertsFingerprint;
        this.lastStatsFingerprint = statsFingerprint;
        store.setAlerts(alerts);
        store.setStats(stats);
      }

      this.lastFetchTime = Date.now();
      if (IS_DEV) {
        console.log('[IDSDataService] Poll complete:', {
          alertCount: alerts.length,
          timestamp: new Date().toISOString(),
          changed: hasChanged,
        });
      }
    } catch (error) {
      if ((error as { name?: string })?.name === 'AbortError') {
        return;
      }
      const store = useAlertStore();
      const errorMsg = error instanceof Error ? error.message : 'Unknown error';
      store.setError(errorMsg);
      if (IS_DEV) console.error('[IDSDataService] Poll error:', errorMsg);
    } finally {
      this.fetchInProgress = false;
      this.abortController = null;
      const store = useAlertStore();
      store.setLoading(false);
      this.scheduleNextPoll();
    }
  }

  /**
   * Fetch alerts from backend
   * Backend handles mock vs live mode internally
   */
  async fetchAlerts(signal?: AbortSignal): Promise<AlertRecord[]> {
    try {
      if (IS_DEV) console.log('[IDSDataService] Fetching alerts from /api/alerts');
      const response = await fetch('/api/alerts', { signal });
      if (IS_DEV) console.log('[IDSDataService] Response status:', response.status);
      
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}: ${response.statusText}`);
      }
      const data: unknown = await response.json();
      const alerts = Array.isArray(data) ? (data as AlertRecord[]) : [];
      if (IS_DEV) {
        console.log('[IDSDataService] Fetched alerts:', alerts.length || 0, 'items');
      }
      return alerts;
    } catch (error) {
      if ((error as { name?: string })?.name === 'AbortError') {
        throw error;
      }
      if (IS_DEV) console.error('[IDSDataService] Error fetching alerts:', error);
      return [];
    }
  }

  /**
   * Fetch statistics from backend
   */
  async fetchStats(signal?: AbortSignal): Promise<StatsRecord> {
    try {
      if (IS_DEV) console.log('[IDSDataService] Fetching stats from /api/stats');
      const response = await fetch('/api/stats', { signal });
      if (IS_DEV) console.log('[IDSDataService] Stats response status:', response.status);
      
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}: ${response.statusText}`);
      }
      const data: unknown = await response.json();
      if (IS_DEV) console.log('[IDSDataService] Fetched stats:', data);
      const parsed = (data as Partial<AlertStats>) || {};
      return {
        ...EMPTY_STATS,
        ...parsed,
        bySeverity: {
          ...EMPTY_STATS.bySeverity,
          ...(parsed.bySeverity || {}),
        },
        byAttackType: {
          ...EMPTY_STATS.byAttackType,
          ...(parsed.byAttackType || {}),
        },
      };
    } catch (error) {
      if ((error as { name?: string })?.name === 'AbortError') {
        throw error;
      }
      if (IS_DEV) console.error('[IDSDataService] Error fetching stats:', error);
      // Return empty stats on error
      return EMPTY_STATS;
    }
  }

  /**
   * Fetch agent metrics
   */
  async fetchAgentMetrics() {
    try {
      const response = await fetch('/api/agent/metrics');
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}: ${response.statusText}`);
      }
      return await response.json();
    } catch (error) {
      console.error('[IDSDataService] Error fetching agent metrics:', error);
      return null;
    }
  }

  /**
   * Manual refresh
   */
  async refresh(): Promise<void> {
    if (IS_DEV) console.log('[IDSDataService] Manual refresh triggered');

    if (this.pollingTimer) {
      clearTimeout(this.pollingTimer);
      this.pollingTimer = null;
    }

    await this.poll();
  }

  /**
   * Get current state
   */
  getState() {
    return useAlertStore();
  }

  /**
   * Check if polling is active
   */
  isActive(): boolean {
    return this.isPolling;
  }

  /**
   * Get last fetch time
   */
  getLastFetchTime(): number {
    return this.lastFetchTime;
  }
}

// Singleton instance
let instance: IDSDataService | null = null;

export function getIDSDataService(config?: IDSDataServiceConfig): IDSDataService {
  if (!instance) {
    instance = new IDSDataService(config);
  }
  return instance;
}

export function resetIDSDataService(): void {
  if (instance) {
    instance.stopPolling();
    instance = null;
  }
}
