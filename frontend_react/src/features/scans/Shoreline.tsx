import { useEffect, useRef, useState } from "react";
import type { Port } from "../../api/aegisClient";
import { portRisk } from "./model";

const MAX_PORT = 65535;
const TICKS = [1, 10, 100, 1000, 10000, 65535];
const PAD = 14;
const AXIS = 30;
const LABEL_H = 22;
const CHAR = 7.4;

const position = (port: number, width: number) => PAD + ((width - PAD * 2) * Math.log(Math.max(port, 1))) / Math.log(MAX_PORT);
const tone = (risk: number) => (risk >= 9 ? "danger" : risk >= 7 ? "high" : risk >= 4 ? "caution" : "depth");
const labelOf = (port: Port) => `${port.port} ${port.service || "unknown"}`;

function useWidth() {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  useEffect(() => {
    const node = ref.current;
    if (!node) return;
    const observer = new ResizeObserver(([entry]) => setWidth(Math.round(entry.contentRect.width)));
    observer.observe(node);
    return () => observer.disconnect();
  }, []);
  return [ref, width] as const;
}

interface Sounding {
  port: Port;
  x: number;
  tip: number;
  labelTop: number;
  left: number;
  risk: number;
}

function layout(ports: Port[], width: number): Sounding[] {
  const placed: Sounding[] = [];
  const spans: { left: number; right: number; top: number }[] = [];
  for (const port of [...ports].sort((a, b) => a.port - b.port)) {
    const risk = portRisk(port);
    const x = position(port.port, width);
    const labelWidth = labelOf(port).length * CHAR + 10;
    const left = x + 6 + labelWidth > width - 4 ? x - 6 - labelWidth : x + 6;
    const tip = AXIS + 34 + (Math.min(risk, 10) / 10) * 190;
    let labelTop = tip - LABEL_H / 2;
    while (spans.some((span) => left < span.right && left + labelWidth > span.left && Math.abs(span.top - labelTop) < LABEL_H)) {
      labelTop += LABEL_H;
    }
    spans.push({ left, right: left + labelWidth, top: labelTop });
    placed.push({ port, x, tip, labelTop, left, risk });
  }
  return placed;
}

export function Shoreline({ ports }: { ports: Port[] }) {
  const [ref, width] = useWidth();
  const narrow = width > 0 && width < 600;
  const soundings = width ? layout(ports, width) : [];
  const height = Math.max(AXIS + 60, ...soundings.map((item) => item.labelTop + LABEL_H)) + 8;

  return (
    <div ref={ref} className="scans-shore">
      {ports.length === 0 ? (
        <p className="soft">No open ports were found.</p>
      ) : narrow ? (
        <ul className="scans-depths">
          {[...ports].sort((a, b) => a.port - b.port).map((port) => {
            const risk = portRisk(port);
            return (
              <li key={`${port.port}${port.protocol}`}>
                <span>{labelOf(port)}</span>
                <span className={`scans-bar scans-bar--${tone(risk)}`} style={{ width: `${12 + (Math.min(risk, 10) / 10) * 88}%` }} />
              </li>
            );
          })}
        </ul>
      ) : width > 0 ? (
        <div className="scans-sea" style={{ height }} role="img" aria-label={`${ports.length} open ports on a log scale from 1 to 65535`}>
          <div className="scans-axis" style={{ top: AXIS }} />
          {TICKS.map((tick) => (
            <span key={tick} className="scans-tick soft" style={{ left: Math.min(Math.max(position(tick, width), 14), width - 14) }}>
              {tick.toLocaleString("en-GB")}
            </span>
          ))}
          {soundings.map(({ port, x, tip, labelTop, risk }) => (
            <span key={`l${port.port}${port.protocol}`}>
              <span className="scans-thread" style={{ left: x, top: AXIS, height: Math.max(tip, labelTop + LABEL_H / 2) - AXIS }} />
              <span className={`scans-sounding scans-sounding--${tone(risk)}`} style={{ left: x - 1, top: AXIS, height: tip - AXIS }} />
            </span>
          ))}
          {soundings.map(({ port, labelTop, left }) => (
            <span key={`t${port.port}${port.protocol}`} className="scans-label" style={{ left, top: labelTop }}>{labelOf(port)}</span>
          ))}
        </div>
      ) : null}
    </div>
  );
}
