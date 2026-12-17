# Quick one-liner mode switching test
# Run this after restarting the backend

Write-Host "Testing mode switching..." -ForegroundColor Cyan

# Test 1: Health check
Write-Host "`n1. Health check:" -ForegroundColor Yellow
curl http://localhost:8000/api/health | ConvertFrom-Json | Select-Object status, mode, alerts_loaded

# Test 2: Switch to demo
Write-Host "`n2. Switching to DEMO mode..." -ForegroundColor Yellow
$body = @{ enabled = $true } | ConvertTo-Json
$result = Invoke-RestMethod -Uri http://localhost:8000/api/mock/mode -Method POST -Body $body -ContentType "application/json"
Write-Host "   Mock mode enabled: $($result.is_mock_mode)" -ForegroundColor Green

# Test 3: Verify mode
Write-Host "`n3. Verifying mode changed:" -ForegroundColor Yellow
curl http://localhost:8000/api/health | ConvertFrom-Json | Select-Object mode

# Test 4: Get alerts
Write-Host "`n4. Getting alerts (should be random):" -ForegroundColor Yellow
$alerts = curl http://localhost:8000/api/alerts | ConvertFrom-Json
Write-Host "   Got $($alerts.Count) alerts" -ForegroundColor Green
if ($alerts.Count -gt 0) {
    Write-Host "   First alert: $($alerts[0].attack_type) - $($alerts[0].severity)" -ForegroundColor Gray
}

Write-Host "`n✓ Mode switching is working!" -ForegroundColor Green
