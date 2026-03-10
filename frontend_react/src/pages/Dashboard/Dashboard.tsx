import { useNavigate } from 'react-router-dom';
import { Button, Card } from '@/components/base';
import { MetricCard } from '@/components/shared/widgets/MetricCard';
import { AlertCard } from '@/components/shared/alerts/AlertCard';
import { useWorkflow } from '@/context/WorkflowContext';
import { useDataLoader } from '@/hooks/useDataLoader';
import { DataStateRenderer } from '@/components/common';
import styles from './Dashboard.module.css';

interface DashboardMetrics {
  activeAlerts: number;
  detectionRate: number;
  responseTime: number;
  systemHealth: 'healthy' | 'warning' | 'critical';
  alertTrend: { direction: 'up' | 'down' | 'stable'; percentage: number };
  detectionTrend: { direction: 'up' | 'down' | 'stable'; percentage: number };
}

interface RecentAlert {
  id: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  type: string;
  sourceIp: string;
  destinationIp?: string;
  timestamp: string;
  description: string;
}

const Dashboard: React.FC = () => {
  const navigate = useNavigate();
  const { navigateToMonitor, navigateToAnalyze, navigateToPentest, navigateToAssistant } = useWorkflow();

  const {
    data: metrics,
    state: metricsState,
    error: metricsError,
    refresh: refreshMetrics,
  } = useDataLoader<DashboardMetrics>({
    onFetch: () => fetchDashboardMetrics(),
  });

  const {
    data: recentAlerts,
    state: alertsState,
    error: alertsError,
    refresh: refreshAlerts,
  } = useDataLoader<RecentAlert[]>({
    onFetch: () => fetchRecentAlerts(),
  });

  const handleAlertSelect = (alert: RecentAlert) => {
    navigateToMonitor(alert);
    navigate('/monitor');
  };

  const handleAnalyzeAlert = (alertId: string) => {
    const alert = recentAlerts?.find((a: RecentAlert) => a.id === alertId);
    if (alert) {
      navigateToAnalyze(alert);
      navigate('/analyze');
    }
  };

  const handlePentestAlert = (sourceIp: string) => {
    navigateToPentest(sourceIp);
    navigate('/pentest');
  };

  const handleAskAI = (alertId: string) => {
    const alert = recentAlerts?.find((a: RecentAlert) => a.id === alertId);
    if (alert) {
      navigateToAssistant({ alert });
      navigate('/assistant');
    }
  };

  const headerActions = (
    <div className={styles['dashboard__header-actions']}>
      <Button variant="secondary" size="md">
        Generate Report
      </Button>
      <Button variant="primary" size="md" onClick={() => navigate('/pentest')}>
        New Scan
      </Button>
    </div>
  );

  const sidebar = (
    <div className={styles['dashboard__sidebar']}>
      <Card elevation="md">
        <Card.Header title="Quick Actions" />
        <Card.Body>
          <div className={styles['dashboard__quick-actions']}>
            <Button fullWidth variant="secondary" size="sm" onClick={() => navigate('/monitor')}>
              View Live Alerts
            </Button>
            <Button fullWidth variant="secondary" size="sm" onClick={() => navigate('/analyze')}>
              Deep Analysis
            </Button>
            <Button fullWidth variant="secondary" size="sm" onClick={() => navigate('/pentest')}>
              Run Scan
            </Button>
            <Button fullWidth variant="primary" size="sm" onClick={() => navigate('/assistant')}>
              Ask AI Assistant
            </Button>
          </div>
        </Card.Body>
      </Card>

      <Card elevation="md" className={styles['dashboard__sidebar-card']}>
        <Card.Header title="System Status" />
        <Card.Body>
          <div className={styles['dashboard__status-items']}>
            <div className={styles['dashboard__status-item']}>
              <span className={styles['dashboard__status-label']}>IDS Engine</span>
              <span className={`${styles['dashboard__status-value']} ${styles['dashboard__status-value--healthy']}`}>
                ● Active
              </span>
            </div>
            <div className={styles['dashboard__status-item']}>
              <span className={styles['dashboard__status-label']}>ML Models</span>
              <span className={`${styles['dashboard__status-value']} ${styles['dashboard__status-value--healthy']}`}>
                ● Ready
              </span>
            </div>
            <div className={styles['dashboard__status-item']}>
              <span className={styles['dashboard__status-label']}>Database</span>
              <span className={`${styles['dashboard__status-value']} ${styles['dashboard__status-value--healthy']}`}>
                ● Connected
              </span>
            </div>
          </div>
        </Card.Body>
      </Card>
    </div>
  );

  return (
    <div className={styles['dashboard']}>
      <div className={styles['dashboard__header']}>
        <div>
          <h1 className={styles['dashboard__header-title']}>Security Dashboard</h1>
          <p className={styles['dashboard__header-subtitle']}>Executive Overview & Quick Actions</p>
        </div>
        {headerActions}
      </div>

      <div style={{ display: 'flex', flex: 1, overflow: 'hidden' }}>
        {sidebar}
        
        <div className={styles['dashboard__content']}>
          <div className={styles['dashboard__metrics-grid']}>
            <DataStateRenderer
              state={metricsState}
              error={metricsError}
              isEmpty={!metrics}
              onRefresh={refreshMetrics}
              emptyMessage="No metrics available"
            >
              {metrics && (
                <>
                  <MetricCard
                    title="Active Alerts"
                    value={metrics.activeAlerts}
                    status={metrics.activeAlerts > 10 ? 'critical' : metrics.activeAlerts > 5 ? 'warning' : 'healthy'}
                    trend={metrics.alertTrend}
                    onClick={() => navigate('/monitor')}
                  />
                  <MetricCard
                    title="Detection Rate"
                    value={metrics.detectionRate}
                    unit="%"
                    status="healthy"
                    trend={metrics.detectionTrend}
                  />
                  <MetricCard
                    title="Response Time"
                    value={metrics.responseTime}
                    unit="ms"
                    status="healthy"
                  />
                  <MetricCard
                    title="System Health"
                    value={metrics.systemHealth === 'healthy' ? '✓' : '⚠'}
                    status={metrics.systemHealth}
                  />
                </>
              )}
            </DataStateRenderer>
          </div>

          <Card elevation="md" className={styles['dashboard__alert-feed']}>
            <Card.Header
              title="Recent Alerts"
              action={
                <Button variant="secondary" size="sm" onClick={() => navigate('/monitor')}>
                  View All
                </Button>
              }
            />
            <Card.Body>
              <DataStateRenderer
                state={alertsState}
                error={alertsError}
                isEmpty={!recentAlerts || recentAlerts.length === 0}
                onRefresh={refreshAlerts}
                emptyMessage="No recent alerts"
              >
                {recentAlerts && recentAlerts.length > 0 && (
                  <div className={styles['dashboard__alert-list']}>
                    {recentAlerts.slice(0, 5).map((alert) => (
                      <AlertCard
                        key={alert.id}
                        {...alert}
                        onSelect={() => handleAlertSelect(alert)}
                        onAnalyze={() => handleAnalyzeAlert(alert.id)}
                        onPentest={() => handlePentestAlert(alert.sourceIp)}
                        onAskAI={() => handleAskAI(alert.id)}
                      />
                    ))}
                  </div>
                )}
              </DataStateRenderer>
            </Card.Body>
          </Card>
        </div>
      </div>
    </div>
  );
};

async function fetchDashboardMetrics(): Promise<DashboardMetrics> {
  await new Promise((resolve) => setTimeout(resolve, 500));
  return {
    activeAlerts: Math.floor(Math.random() * 20),
    detectionRate: 94 + Math.random() * 6,
    responseTime: 150 + Math.random() * 100,
    systemHealth: 'healthy',
    alertTrend: {
      direction: Math.random() > 0.5 ? 'up' : 'down',
      percentage: Math.floor(Math.random() * 15),
    },
    detectionTrend: {
      direction: 'up',
      percentage: Math.floor(Math.random() * 10),
    },
  };
}

async function fetchRecentAlerts(): Promise<RecentAlert[]> {
  await new Promise((resolve) => setTimeout(resolve, 500));
  const alertTypes = ['DDoS_SYN', 'MITM_ARP', 'DNS_Exfiltration', 'Brute_Force', 'Scanning'];
  const severities: Array<'critical' | 'high' | 'medium' | 'low'> = ['critical', 'high', 'medium', 'low'];

  return Array.from({ length: 8 }, (_, i) => ({
    id: `alert-${i}`,
    severity: severities[Math.floor(Math.random() * severities.length)],
    type: alertTypes[Math.floor(Math.random() * alertTypes.length)],
    sourceIp: `192.168.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`,
    destinationIp: `10.0.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`,
    timestamp: new Date(Date.now() - Math.random() * 3600000).toISOString(),
    description: 'Suspicious network activity detected by ML model',
  }));
}

export default Dashboard;
