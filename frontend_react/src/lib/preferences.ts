import { useSyncExternalStore } from "react";

export type Theme = "auto" | "day" | "night";

export interface Preferences {
  theme: Theme;
  timeZone: string;
  hour12: boolean;
}

const KEY = "aegis_preferences";
const DEFAULTS: Preferences = { theme: "auto", timeZone: "Asia/Karachi", hour12: true };
const listeners = new Set<() => void>();
const prefersNight = window.matchMedia("(prefers-color-scheme: dark)");

function load(): Preferences {
  try {
    return { ...DEFAULTS, ...JSON.parse(localStorage.getItem(KEY) ?? "{}") };
  } catch {
    return DEFAULTS;
  }
}

let current = load();

export function applyTheme() {
  const night = current.theme === "night" || (current.theme === "auto" && prefersNight.matches);
  document.documentElement.dataset.theme = night ? "night" : "day";
}

prefersNight.addEventListener("change", applyTheme);

export const getPreferences = () => current;

export function setPreferences(change: Partial<Preferences>) {
  current = { ...current, ...change };
  try {
    localStorage.setItem(KEY, JSON.stringify(current));
  } catch {
    // Storage can be unavailable in private windows.
  }
  applyTheme();
  listeners.forEach((notify) => notify());
}

export function usePreferences(): Preferences {
  return useSyncExternalStore((notify) => {
    listeners.add(notify);
    return () => listeners.delete(notify);
  }, getPreferences);
}
