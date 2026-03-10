export function normalizeDetectionRateToPercent(rate: unknown): number | null {
  if (typeof rate !== 'number' || !Number.isFinite(rate)) {
    return null;
  }

  const rawPercent = rate <= 1 ? rate * 100 : rate;
  const clampedPercent = Math.max(0, Math.min(100, rawPercent));

  return clampedPercent;
}

export function formatDetectionRate(rate: unknown, decimals = 1): string {
  const percent = normalizeDetectionRateToPercent(rate);
  if (percent == null) {
    return 'N/A';
  }

  return `${percent.toFixed(decimals)}%`;
}
