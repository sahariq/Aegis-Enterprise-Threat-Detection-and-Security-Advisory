import { useEffect, useState } from "react";
import type { Detection } from "../../api/detectionClient";
import { attackName } from "../../lib/attacks";
import { formatPercent } from "../../lib/format";

export const asRatio = (value: number | undefined) => {
  const number = Number(value ?? 0);
  return number > 1 ? number / 100 : number;
};

export const isAttack = (detection: Detection) => String(detection.label).toUpperCase() === "ATTACK";

export const detectionName = (detection: Detection) => (isAttack(detection) ? attackName(detection.attack_type) : "Normal traffic");

export const timeOf = (detection: Detection) => Date.parse(detection.timestamp);

/** Tab separated, the format the Ask panel and the old detections page understand. */
export function alertLine(parts: {
  time: string;
  source: string;
  destination: string;
  protocol?: string;
  attack?: string;
  severity?: string;
  confidence?: number;
  label?: string;
}) {
  const confidence = parts.confidence == null ? "?" : `${(asRatio(parts.confidence) * 100).toFixed(1)}%`;
  return [parts.time, parts.source, parts.destination, parts.protocol || "TCP", parts.attack || "Unknown", parts.severity || "unknown", confidence, parts.label || "ATTACK"].join("\t");
}

export const detectionLine = (d: Detection) =>
  alertLine({
    time: d.timestamp || "",
    source: `${d.src_ip || "?"}:${d.src_port || "?"}`,
    destination: `${d.dst_ip || "?"}:${d.dst_port || "?"}`,
    protocol: d.protocol,
    attack: d.attack_type || d.model_type,
    severity: d.severity,
    confidence: d.score ?? d.confidence,
    label: d.label,
  });

export const askAbout = (line: string) => `Explain this alert and tell me what to do about it: ${line}`;

export function useNow(interval: number) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), interval);
    return () => window.clearInterval(timer);
  }, [interval]);
  return now;
}

export const ratio = (value: number | undefined) => formatPercent(asRatio(value));
