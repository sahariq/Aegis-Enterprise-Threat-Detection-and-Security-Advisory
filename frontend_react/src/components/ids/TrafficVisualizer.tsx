import React, { useMemo } from "react";
import { Activity } from "lucide-react";
import {
  Area,
  CartesianGrid,
  ComposedChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  type TooltipProps,
  Line,
} from "recharts";

type TrafficPoint = {
  time: string;
  packetsPerSecond: number;
  anomalyScore: number;
};

type TrafficVisualizerProps = {
  data: TrafficPoint[];
  droppedCount: number;
  minAnomalyScore?: number;
  selectedAlertTime?: string;
  pulseTimes?: string[];
};

const CHART_BACKGROUND = "#0f172a";
const BENIGN_COLOR = "#10b981";
const ANOMALY_COLOR = "#ef4444";
const FOCUS_COLOR = "#38bdf8";
const MONO_FONT = '"JetBrains Mono", "Roboto Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';

function TrafficTooltip({ active, payload, label }: TooltipProps<number, string>) {
  if (!active || !payload?.length) return null;

  const snapshot = payload[0]?.payload as {
    packetsPerSecond?: number;
    anomalyScore?: number;
    benignTraffic?: number;
    anomalousTraffic?: number;
  };

  const pps = Number(snapshot?.packetsPerSecond ?? 0);
  const confidence = Number(snapshot?.anomalyScore ?? 0);
  const benign = Number(snapshot?.benignTraffic ?? 0);
  const anomalous = Number(snapshot?.anomalousTraffic ?? 0);

  return (
    <div
      style={{
        background: "#020617",
        border: "1px solid rgba(56, 189, 248, 0.7)",
        borderRadius: "8px",
        padding: "10px 12px",
        color: "#f8fafc",
        minWidth: "208px",
        fontFamily: MONO_FONT,
      }}
    >
      <div style={{ color: "#93c5fd", fontSize: "11px", marginBottom: "6px" }}>{label}</div>
      <div style={{ display: "flex", justifyContent: "space-between", fontSize: "12px", marginBottom: "4px" }}>
        <span>PPS</span>
        <span>{pps.toFixed(0)}</span>
      </div>
      <div style={{ display: "flex", justifyContent: "space-between", fontSize: "12px", marginBottom: "4px" }}>
        <span>Confidence</span>
        <span>{(confidence * 100).toFixed(1)}%</span>
      </div>
      <div style={{ display: "flex", justifyContent: "space-between", fontSize: "11px", color: "#86efac", marginBottom: "2px" }}>
        <span>Benign</span>
        <span>{benign.toFixed(1)}</span>
      </div>
      <div style={{ display: "flex", justifyContent: "space-between", fontSize: "11px", color: "#fca5a5" }}>
        <span>Anomalous</span>
        <span>{anomalous.toFixed(1)}</span>
      </div>
    </div>
  );
}

function toTimeKey(value?: string) {
  if (!value) return "";
  if (/^\d{2}:\d{2}:\d{2}$/.test(value)) return value;
  const timestamp = new Date(value);
  if (Number.isNaN(timestamp.getTime())) return "";
  return `${timestamp.getHours().toString().padStart(2, "0")}:${timestamp
    .getMinutes()
    .toString()
    .padStart(2, "0")}:${timestamp.getSeconds().toString().padStart(2, "0")}`;
}

function getAdaptiveYAxisMax(maxObservedPps: number) {
  if (!Number.isFinite(maxObservedPps) || maxObservedPps <= 0) return 10;

  const withHeadroom = Math.max(10, maxObservedPps * 1.08);
  const magnitude = 10 ** Math.floor(Math.log10(withHeadroom));
  const normalized = withHeadroom / magnitude;

  const niceNormalized = normalized <= 1 ? 1 : normalized <= 2 ? 2 : normalized <= 5 ? 5 : 10;
  return niceNormalized * magnitude;
}

function TrafficVisualizerComponent({
  data,
  droppedCount,
  minAnomalyScore = 0.1,
  selectedAlertTime,
  pulseTimes = [],
}: TrafficVisualizerProps) {
  const chartData = useMemo(
    () =>
      data.map((point) => {
        const clampedScore = Math.max(0, Math.min(1, point.anomalyScore));
        const anomalyWeight = clampedScore > minAnomalyScore ? clampedScore : 0;
        const anomalousTraffic = point.packetsPerSecond * anomalyWeight;
        const benignTraffic = Math.max(0, point.packetsPerSecond - anomalousTraffic);

        return {
          ...point,
          anomalousTraffic: Number(anomalousTraffic.toFixed(2)),
          benignTraffic: Number(benignTraffic.toFixed(2)),
        };
      }),
    [data, minAnomalyScore]
  );

  const yAxisMax = useMemo(() => {
    const observedMax = chartData.reduce((max, point) => {
      const composedTotal = Number(point.benignTraffic) + Number(point.anomalousTraffic);
      return Math.max(max, point.packetsPerSecond, composedTotal);
    }, 0);

    return getAdaptiveYAxisMax(observedMax);
  }, [chartData]);

  const selectedTimeKey = useMemo(() => toTimeKey(selectedAlertTime), [selectedAlertTime]);
  const pulseTimeKeys = useMemo(() => {
    const keys = pulseTimes.map((value) => toTimeKey(value)).filter((value) => Boolean(value));
    return Array.from(new Set(keys)).slice(0, 28);
  }, [pulseTimes]);

  return (
    <section className="ids-hero-section aegis-card">
      <div className="aegis-card" style={{ padding: "16px", minHeight: "380px" }}>
        <div className="aegis-card-header">
          <div>
            <h2 style={{ display: "flex", alignItems: "center", gap: "8px" }}>
              <Activity size={18} /> Traffic & Anomaly Visualizer
            </h2>
            <p className="aegis-card-subtext">
              Green: benign volume • Red: anomalous volume • vertical pulses: SYN detections
            </p>
          </div>
          <div style={{ fontSize: "12px", color: "#e2e8f0", fontFamily: MONO_FONT }}>Dropped buffered events: {droppedCount}</div>
        </div>

        <div
          style={{
            height: "320px",
            marginTop: "8px",
            background: CHART_BACKGROUND,
            border: "1px solid rgba(148, 163, 184, 0.25)",
            borderRadius: "10px",
            padding: "6px 4px 0",
          }}
        >
          <ResponsiveContainer width="100%" height="100%">
            <ComposedChart data={chartData}>
              <CartesianGrid
                vertical={false}
                strokeDasharray="4 6"
                stroke="rgba(248, 250, 252, 0.1)"
              />
              <XAxis
                dataKey="time"
                minTickGap={24}
                padding={{ left: 16, right: 16 }}
                tick={{ fill: "#f8fafc", fontSize: 11, fontFamily: MONO_FONT }}
                axisLine={{ stroke: "rgba(248, 250, 252, 0.24)" }}
                tickLine={false}
              />
              <YAxis
                yAxisId="left"
                domain={[0, yAxisMax]}
                allowDecimals={false}
                tickCount={5}
                tick={{ fill: "#f8fafc", fontSize: 11, fontFamily: MONO_FONT }}
                axisLine={{ stroke: "rgba(248, 250, 252, 0.24)" }}
                tickLine={false}
              />
              <Tooltip content={<TrafficTooltip />} cursor={{ stroke: FOCUS_COLOR, strokeWidth: 2 }} />

              {pulseTimeKeys.map((timeKey) => (
                <ReferenceLine
                  key={`pulse-${timeKey}`}
                  x={timeKey}
                  stroke="rgba(239, 68, 68, 0.25)"
                  strokeWidth={6}
                />
              ))}

              {selectedTimeKey ? (
                <ReferenceLine
                  x={selectedTimeKey}
                  stroke={FOCUS_COLOR}
                  strokeWidth={2}
                  label={{ value: "Focus", position: "top", fill: FOCUS_COLOR, fontSize: 11, fontFamily: MONO_FONT }}
                />
              ) : null}

              <Line
                yAxisId="left"
                type="monotone"
                dataKey="benignTraffic"
                stroke={BENIGN_COLOR}
                strokeWidth={2.5}
                dot={false}
                activeDot={{ r: 3, fill: BENIGN_COLOR }}
                isAnimationActive={false}
              />
              <Area
                yAxisId="left"
                type="monotone"
                dataKey="anomalousTraffic"
                stroke={ANOMALY_COLOR}
                fill={ANOMALY_COLOR}
                strokeWidth={1.6}
                fillOpacity={0.2}
                isAnimationActive={false}
              />
            </ComposedChart>
          </ResponsiveContainer>
        </div>
      </div>
    </section>
  );
}

export const TrafficVisualizer = React.memo(TrafficVisualizerComponent);
