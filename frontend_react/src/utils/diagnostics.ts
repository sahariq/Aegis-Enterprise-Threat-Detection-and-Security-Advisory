/**
 * Diagnostics Utility
 * Run in browser console to diagnose data flow issues
 * Usage: window.runDiagnostics()
 */

import { getIDSDataService } from '../services/idsDataService';
import { useAlertStore } from '../store/alertStore';

export async function runDiagnostics() {
  console.log('='.repeat(60));
  console.log('AEGIS PHASE 1 DIAGNOSTICS');
  console.log('='.repeat(60));

  // Step 1: Check data service
  console.log('\n📋 STEP 1: Data Service');
  try {
    const service = getIDSDataService();
    console.log('✅ Data service exists');
    console.log('   - Polling active:', service.isActive());
    console.log('   - Last fetch:', new Date(service.getLastFetchTime()).toISOString());
  } catch (error) {
    console.error('❌ Data service error:', error);
  }

  // Step 2: Check store
  console.log('\n📋 STEP 2: Alert Store');
  try {
    const store = useAlertStore();
    console.log('✅ Alert store exists');
    console.log('   - Alerts:', store.alerts.length);
    console.log('   - Stats total:', store.stats.total);
    console.log('   - Loading:', store.loading);
    console.log('   - Error:', store.error);
    
    if (store.alerts.length > 0) {
      console.log('   - First alert:', store.alerts[0]);
    }
  } catch (error) {
    console.error('❌ Alert store error:', error);
  }

  // Step 3: Test backend endpoints
  console.log('\n📋 STEP 3: Backend Endpoints');
  
  try {
    console.log('Testing /api/alerts...');
    const alertsRes = await fetch('/api/alerts');
    const alertsData = await alertsRes.json();
    console.log('✅ /api/alerts:', alertsRes.status);
    console.log('   - Count:', Array.isArray(alertsData) ? alertsData.length : 'N/A');
    if (Array.isArray(alertsData) && alertsData.length > 0) {
      console.log('   - First:', alertsData[0]);
    }
  } catch (error) {
    console.error('❌ /api/alerts error:', error);
  }

  try {
    console.log('Testing /api/stats...');
    const statsRes = await fetch('/api/stats');
    const statsData = await statsRes.json();
    console.log('✅ /api/stats:', statsRes.status);
    console.log('   - Data:', statsData);
  } catch (error) {
    console.error('❌ /api/stats error:', error);
  }

  try {
    console.log('Testing /api/health...');
    const healthRes = await fetch('/api/health');
    const healthData = await healthRes.json();
    console.log('✅ /api/health:', healthRes.status);
    console.log('   - Data:', healthData);
  } catch (error) {
    console.error('❌ /api/health error:', error);
  }

  // Step 4: Manual refresh
  console.log('\n📋 STEP 4: Manual Refresh');
  try {
    const service = getIDSDataService();
    console.log('Triggering manual refresh...');
    await service.refresh();
    console.log('✅ Refresh complete');
    
    const store = useAlertStore();
    console.log('   - Alerts after refresh:', store.alerts.length);
    console.log('   - Stats after refresh:', store.stats.total);
  } catch (error) {
    console.error('❌ Refresh error:', error);
  }

  // Step 5: Summary
  console.log('\n' + '='.repeat(60));
  console.log('DIAGNOSTICS SUMMARY');
  console.log('='.repeat(60));

  const service = getIDSDataService();
  const store = useAlertStore();

  const checks = {
    'Data service exists': !!service,
    'Polling is active': service.isActive(),
    'Store has alerts': store.alerts.length > 0,
    'Store has stats': store.stats.total > 0,
    'No errors': !store.error,
  };

  Object.entries(checks).forEach(([check, passed]) => {
    console.log(`${passed ? '✅' : '❌'} ${check}`);
  });

  const allPassed = Object.values(checks).every(v => v);
  console.log('\n' + (allPassed ? '✅ ALL CHECKS PASSED' : '❌ SOME CHECKS FAILED'));
  console.log('='.repeat(60));

  return {
    service: {
      exists: !!service,
      pollingActive: service.isActive(),
      lastFetch: new Date(service.getLastFetchTime()).toISOString(),
    },
    store: {
      alertCount: store.alerts.length,
      statsTotal: store.stats.total,
      loading: store.loading,
      error: store.error,
    },
    checks,
    allPassed,
  };
}

// Make available globally
declare global {
  interface Window {
    runDiagnostics: typeof runDiagnostics;
  }
}

if (typeof window !== 'undefined') {
  window.runDiagnostics = runDiagnostics;
}
