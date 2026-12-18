import { getPreferences } from "./preferences";

type Moment = string | number | Date | null | undefined;

function format(moment: Moment, options: Intl.DateTimeFormatOptions): string {
  const date = new Date(moment ?? NaN);
  if (Number.isNaN(date.getTime())) return "Unknown";
  const { timeZone, hour12 } = getPreferences();
  return new Intl.DateTimeFormat("en-GB", { timeZone, hour12, ...options }).format(date);
}

export const formatTime = (moment: Moment) =>
  format(moment, { hour: "2-digit", minute: "2-digit", second: "2-digit" });

export const formatClock = (moment: Moment) => format(moment, { hour: "2-digit", minute: "2-digit" });

export const formatDateTime = (moment: Moment) =>
  format(moment, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });

/** Rounds down, so 99.99% never reads as a certain 100%. */
export const formatPercent = (ratio: number, digits = 1) => {
  const scale = 10 ** digits;
  return `${(Math.floor(ratio * 100 * scale + 1e-6) / scale).toFixed(digits).replace(/\.0+$/, "")}%`;
};

export const plural = (count: number, one: string, many = `${one}s`) =>
  `${count.toLocaleString("en-GB")} ${count === 1 ? one : many}`;
