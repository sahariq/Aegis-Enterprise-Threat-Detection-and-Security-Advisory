/**
 * Settings Page
 * Configuration for system, alerts, notifications, and integrations
 * Uses AnalyzeLayout (full-width with sidebar)
 */

import React, { useState } from 'react';
import { AnalyzeLayout } from '@/components/layouts';
import { Button, Card, Input } from '@/components/base';
import { Select, Checkbox } from '@/components/composite';

type TabType = 'general' | 'alerts' | 'notifications' | 'integrations';

interface SettingsState {
  organizationName: string;
  timezone: string;
  dateFormat: string;
  environment: 'demo' | 'live';
  detectionSensitivity: number;
  minSeverityForAlert: 'low' | 'medium' | 'high' | 'critical';
  notificationsEnabled: boolean;
  emailNotificationsEnabled: boolean;
  emailForAlerts: string;
  slackEnabled: boolean;
  slackWebhookUrl: string;
  apiKey: string;
  agentToken: string;
}

export const Settings: React.FC = () => {
  const [activeTab, setActiveTab] = useState<TabType>('general');
  const [settings, setSettings] = useState<SettingsState>({
    organizationName: 'Acme Security Labs',
    timezone: 'UTC',
    dateFormat: 'YYYY-MM-DD',
    environment: 'demo',
    detectionSensitivity: 70,
    minSeverityForAlert: 'low',
    notificationsEnabled: true,
    emailNotificationsEnabled: true,
    emailForAlerts: 'security@acme-sec.com',
    slackEnabled: false,
    slackWebhookUrl: '',
    apiKey: '',
    agentToken: '',
  });

  const [saved, setSaved] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSave = async () => {
    setLoading(true);
    setError(null);
    
    try {
      // If environment changed, call backend to switch mode
      if (settings.environment === 'demo' || settings.environment === 'live') {
        const response = await fetch('/api/mock/mode', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ enabled: settings.environment === 'demo' })
        });
        
        if (!response.ok) {
          throw new Error(`Failed to switch mode: ${response.statusText}`);
        }
      }
      
      console.log('Settings saved:', settings);
      setSaved(true);
      setTimeout(() => setSaved(false), 3000);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to save settings';
      setError(message);
      console.error('Error saving settings:', err);
    } finally {
      setLoading(false);
    }
  };

  const tabs: Array<{ id: TabType; label: string }> = [
    { id: 'general', label: 'General' },
    { id: 'alerts', label: 'Alerts & Detection' },
    { id: 'notifications', label: 'Notifications' },
    { id: 'integrations', label: 'Integrations' },
  ];

  const headerActions = (
    <div style={{ display: 'flex', gap: '0.75rem', alignItems: 'center' }}>
      {error && (
        <span style={{ color: '#e74c3c', fontSize: '0.875rem' }}>
          ✗ {error}
        </span>
      )}
      {saved && !error && (
        <span style={{ color: '#4a90e2', fontSize: '0.875rem' }}>
          ✓ Saved
        </span>
      )}
      <Button 
        variant="primary" 
        size="md" 
        onClick={handleSave}
        disabled={loading}
      >
        {loading ? 'Saving...' : 'Save Changes'}
      </Button>
    </div>
  );

  const sidebar = (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
      <Card elevation="md">
        <Card.Header title="Configuration" />
        <Card.Body>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
            {tabs.map((tab) => (
              <button
                key={tab.id}
                onClick={() => setActiveTab(tab.id)}
                style={{
                  padding: '0.75rem',
                  background: activeTab === tab.id ? '#f0f4ff' : 'transparent',
                  border: 'none',
                  borderRadius: '0.5rem',
                  color: activeTab === tab.id ? '#1f3299' : '#495057',
                  fontSize: '0.875rem',
                  fontWeight: activeTab === tab.id ? '600' : '400',
                  cursor: 'pointer',
                  textAlign: 'left',
                  transition: 'all 200ms ease-out',
                }}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </Card.Body>
      </Card>
    </div>
  );

  return (
    <AnalyzeLayout
      title="Settings"
      subtitle="Configure your Aegis environment and preferences"
      content={
        <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
          {activeTab === 'general' && (
            <Card elevation="md">
              <Card.Header title="General Settings" />
              <Card.Body>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '1.5rem' }}>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                    <label style={{ fontSize: '0.875rem', fontWeight: '600' }}>Organization Name</label>
                    <Input
                      value={settings.organizationName}
                      onChange={(e) => setSettings({ ...settings, organizationName: e.target.value })}
                      placeholder="Your organization"
                      size="md"
                    />
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                    <label style={{ fontSize: '0.875rem', fontWeight: '600' }}>Environment</label>
                    <Select
                      options={[
                        { value: 'demo', label: 'Demo' },
                        { value: 'live', label: 'Live' },
                      ]}
                      value={settings.environment}
                      onChange={(value: string) => setSettings({ ...settings, environment: value as 'demo' | 'live' })}
                      size="md"
                    />
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                    <label style={{ fontSize: '0.875rem', fontWeight: '600' }}>Timezone</label>
                    <Select
                      options={[
                        { value: 'UTC', label: 'UTC' },
                        { value: 'EST', label: 'Eastern Time' },
                        { value: 'CST', label: 'Central Time' },
                        { value: 'PST', label: 'Pacific Time' },
                      ]}
                      value={settings.timezone}
                      onChange={(value: string) => setSettings({ ...settings, timezone: value })}
                      size="md"
                    />
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                    <label style={{ fontSize: '0.875rem', fontWeight: '600' }}>Date Format</label>
                    <Select
                      options={[
                        { value: 'YYYY-MM-DD', label: 'YYYY-MM-DD' },
                        { value: 'DD/MM/YYYY', label: 'DD/MM/YYYY' },
                        { value: 'MM/DD/YYYY', label: 'MM/DD/YYYY' },
                      ]}
                      value={settings.dateFormat}
                      onChange={(value: string) => setSettings({ ...settings, dateFormat: value })}
                      size="md"
                    />
                  </div>
                </div>
              </Card.Body>
            </Card>
          )}

          {activeTab === 'alerts' && (
            <Card elevation="md">
              <Card.Header title="Alerts & Detection" />
              <Card.Body>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                    <label style={{ fontSize: '0.875rem', fontWeight: '600' }}>Detection Sensitivity: {settings.detectionSensitivity}%</label>
                    <input
                      type="range"
                      min="0"
                      max="100"
                      value={settings.detectionSensitivity}
                      onChange={(e) => setSettings({ ...settings, detectionSensitivity: parseInt(e.target.value) })}
                      style={{ width: '100%' }}
                    />
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                    <label style={{ fontSize: '0.875rem', fontWeight: '600' }}>Minimum Severity for Alert</label>
                    <Select
                      options={[
                        { value: 'low', label: 'Low' },
                        { value: 'medium', label: 'Medium' },
                        { value: 'high', label: 'High' },
                        { value: 'critical', label: 'Critical' },
                      ]}
                      value={settings.minSeverityForAlert}
                      onChange={(value: string) => setSettings({ ...settings, minSeverityForAlert: value as any })}
                      size="md"
                    />
                  </div>
                </div>
              </Card.Body>
            </Card>
          )}

          {activeTab === 'notifications' && (
            <Card elevation="md">
              <Card.Header title="Notifications" />
              <Card.Body>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                  <Checkbox
                    label="Enable notifications"
                    checked={settings.notificationsEnabled}
                    onChange={(checked) => setSettings({ ...settings, notificationsEnabled: checked })}
                  />
                  <Checkbox
                    label="Email notifications"
                    checked={settings.emailNotificationsEnabled}
                    onChange={(checked) => setSettings({ ...settings, emailNotificationsEnabled: checked })}
                  />
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                    <label style={{ fontSize: '0.875rem', fontWeight: '600' }}>Email Address</label>
                    <Input
                      type="email"
                      value={settings.emailForAlerts}
                      onChange={(e) => setSettings({ ...settings, emailForAlerts: e.target.value })}
                      placeholder="security@example.com"
                      size="md"
                    />
                  </div>
                  <Checkbox
                    label="Slack notifications"
                    checked={settings.slackEnabled}
                    onChange={(checked) => setSettings({ ...settings, slackEnabled: checked })}
                  />
                  {settings.slackEnabled && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                      <label style={{ fontSize: '0.875rem', fontWeight: '600' }}>Slack Webhook URL</label>
                      <Input
                        value={settings.slackWebhookUrl}
                        onChange={(e) => setSettings({ ...settings, slackWebhookUrl: e.target.value })}
                        placeholder="https://hooks.slack.com/..."
                        size="md"
                      />
                    </div>
                  )}
                </div>
              </Card.Body>
            </Card>
          )}

          {activeTab === 'integrations' && (
            <Card elevation="md">
              <Card.Header title="Integrations" />
              <Card.Body>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                    <label style={{ fontSize: '0.875rem', fontWeight: '600' }}>API Key</label>
                    <Input
                      type="password"
                      value={settings.apiKey}
                      onChange={(e) => setSettings({ ...settings, apiKey: e.target.value })}
                      placeholder="Your API key"
                      size="md"
                    />
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                    <label style={{ fontSize: '0.875rem', fontWeight: '600' }}>Agent Token</label>
                    <Input
                      type="password"
                      value={settings.agentToken}
                      onChange={(e) => setSettings({ ...settings, agentToken: e.target.value })}
                      placeholder="Your agent token"
                      size="md"
                    />
                  </div>
                </div>
              </Card.Body>
            </Card>
          )}
        </div>
      }
      sidebar={sidebar}
      headerActions={headerActions}
      collapsibleSidebar
    />
  );
};

Settings.displayName = 'Settings';

export default Settings;
