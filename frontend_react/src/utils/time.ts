/**
 * Time utilities — all display times in Pakistan Standard Time (PKT, UTC+5)
 */

const PKT_LOCALE = "en-PK";
const PKT_TZ = "Asia/Karachi";

/**
 * Format a timestamp for display in PKT.
 * Returns e.g. "31 Mar 2026, 11:42:07 PM"
 */
export function formatPKT(timestamp: string | Date | number | null | undefined): string {
  if (!timestamp) return "—";
  const d = new Date(timestamp);
  if (isNaN(d.getTime())) return "—";
  return d.toLocaleString(PKT_LOCALE, {
    timeZone: PKT_TZ,
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: true,
  });
}

/**
 * Format just the time portion in PKT.
 * Returns e.g. "11:42:07 PM"
 */
export function formatTimePKT(timestamp: string | Date | number | null | undefined): string {
  if (!timestamp) return "—";
  const d = new Date(timestamp);
  if (isNaN(d.getTime())) return "—";
  return d.toLocaleTimeString(PKT_LOCALE, {
    timeZone: PKT_TZ,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: true,
  });
}

/**
 * Format just the date portion in PKT.
 * Returns e.g. "31 Mar 2026"
 */
export function formatDatePKT(timestamp: string | Date | number | null | undefined): string {
  if (!timestamp) return "—";
  const d = new Date(timestamp);
  if (isNaN(d.getTime())) return "—";
  return d.toLocaleDateString(PKT_LOCALE, {
    timeZone: PKT_TZ,
    day: "2-digit",
    month: "short",
    year: "numeric",
  });
}
