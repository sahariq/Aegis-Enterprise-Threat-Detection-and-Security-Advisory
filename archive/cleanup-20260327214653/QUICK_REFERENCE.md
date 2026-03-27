# Aegis Phase 1 - Quick Reference Card

## 🚀 Quick Start

### Start Backend
```bash
python -m uvicorn backend.ids.serve.app:app --reload
```

### Start Frontend
```bash
npm run dev
```

### Run Diagnostics
```javascript
// Browser console
window.runDiagnostics()
```

---

## 📊 Use in Components

### Get Alerts & Stats
```jsx
import { useAlerts } from '../hooks/useAlerts';

function MyPage() {
  const { alerts, stats, loading, error, isEmpty } = useAlerts();
  
  if (loading) return <LoadingState />;
  if (error) return <ErrorState error={error} />;
  if (isEmpty) return <EmptyState />;
  
  return <AlertTable alerts={alerts} />;
}
```

### Get Stats Only
```jsx
import { useAlertStats } from '../hooks/useAlerts';

function MetricsPage() {
  const { stats, riskScore, detectionRate } = useAlertStats();
  
  return (
    <div>
      <div>Risk: {riskScore}/100</div>
      <div>Detection: {detectionRate}%</div>
    </div>
  );
}
```

### Manual Refresh
```jsx
import { getIDSDataService } from '../services/idsDataService';

const service = getIDSDataService();
await service.refresh();
```

---

## 🔍 Debug Commands

### Check Polling
```javascript
getIDSDataService().isActive()
// true = polling running
// false = polling stopped
```

### Check Store
```javascript
const store = useAlertStore();
console.log('Alerts:', store.alerts.length);
console.log('Stats:', store.stats);
console.log('Error:', store.error);
```

### Test Backend
```bash
curl http://localhost:8000/api/alerts
curl http://localhost:8000/api/stats
curl http://localhost:8000/api/health
```

### Run Full Diagnostics
```javascript
window.runDiagnostics()
```

---

## 📋 Common Patterns

### Pattern 1: Display Alert Count
```jsx
const { stats } = useAlerts();
return <div>Total: {stats.total}</div>;
```

### Pattern 2: Display Severity Distribution
```jsx
const { stats } = useAlerts();
return (
  <div>
    Critical: {stats.bySeverity.critical}
    High: {stats.bySeverity.high}
    Medium: {stats.bySeverity.medium}
    Low: {stats.bySeverity.low}
  </div>
);
```

### Pattern 3: Display Risk Score
```jsx
const { stats } = useAlertStats();
return <div>Risk: {Math.round(stats.riskScore)}/100</div>;
```

### Pattern 4: Filter Alerts
```jsx
const { alerts } = useAlerts();
const critical = alerts.filter(a => a.severity === 'critical');
return <AlertTable alerts={critical} />;
```

### Pattern 5: With Loading State
```jsx
const { alerts, loading, isEmpty } = useAlerts();

if (loading) return <Spinner />;
if (isEmpty) return <EmptyState />;

return <AlertTable alerts={alerts} />;
```

---

## ⚠️ Common Issues

| Issue | Solution |
|-------|----------|
| Empty alerts | Check: `curl http://localhost:8000/api/alerts` |
| Polling not active | Check: `getIDSDataService().isActive()` |
| Store empty | Check: `useAlertStore().alerts.length` |
| Component shows empty | Check: Component uses `useAlerts()` hook |
| Network error | Check: Backend is running |

---

## 📁 Key Files

| File | Purpose |
|------|---------|
| `frontend_react/src/store/alertStore.ts` | Central store |
| `frontend_react/src/services/idsDataService.ts` | Data service |
| `frontend_react/src/hooks/useAlerts.ts` | Store hooks |
| `frontend_react/src/components/RootDataProvider.tsx` | Root provider |
| `frontend_react/src/utils/diagnostics.ts` | Diagnostics |
| `backend/ids/serve/app.py` | Backend API |

---

## 📚 Documentation

| Document | Purpose |
|----------|---------|
| PHASE_1_QUICK_START.md | Quick reference |
| PHASE_1_DEBUG_GUIDE.md | Debug guide |
| PHASE_1_TROUBLESHOOTING.md | Troubleshooting |
| PHASE_1_COMPLETE.md | Full summary |

---

## ✅ Success Indicators

- ✅ `window.runDiagnostics()` passes all checks
- ✅ Backend returns data
- ✅ Polling is active
- ✅ Store has alerts
- ✅ Dashboard shows data
- ✅ No console errors

---

## 🔧 Restart Everything

```bash
# Kill backend (Ctrl+C)
# Kill frontend (Ctrl+C)
# Clear cache (Ctrl+Shift+Delete)

# Restart backend
python -m uvicorn backend.ids.serve.app:app --reload

# Restart frontend
npm run dev
```

---

## 📞 Need Help?

1. Run: `window.runDiagnostics()`
2. Check: PHASE_1_DEBUG_GUIDE.md
3. Check: PHASE_1_TROUBLESHOOTING.md
4. Check: Browser console logs
5. Check: Backend terminal logs

---

**Last Updated:** February 14, 2025
**Status:** ✅ Complete
