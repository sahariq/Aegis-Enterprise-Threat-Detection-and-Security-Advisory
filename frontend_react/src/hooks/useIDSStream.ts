import { wsUrl as liveDetectionUrl } from "../utils/wsUrl";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { IdsAlert } from "../types/idsAlert";

type StreamFeature = {
  name: string;
  value?: number;
  contribution?: number;
};

type ModelSignals = {
  dl: number;
  ml: number;
  agreement: number;
};

type IncidentPacket = {
  id: string;
  timestamp: string;
  sourceIp?: string;
  destIp?: string;
  protocol?: string;
  confidence: number;
  anomalyScore: number;
  severity: string;
};

export type StreamAlert = IdsAlert & {
  confidence: number;
  anomalyScore: number;
  attackTypeResolved: string;
  topFeatures: StreamFeature[];
  sourcePort?: number;
  destPort?: number;
  modelType?: string;
  modelSignals: ModelSignals;
};

export type CorrelatedIncident = StreamAlert & {
  count: number;
  firstSeen: string;
  lastSeen: string;
  eventHistogram: Record<string, number>;
  recentPackets: IncidentPacket[];
};

type RawPrediction = {
  id?: string;
  timestamp?: string;
  attack_type?: string;
  label?: string;
  severity?: string;
  score?: number;
  confidence?: number;
  anomaly_score?: number;
  src_ip?: string;
  dst_ip?: string;
  src_port?: number;
  dst_port?: number;
  protocol?: string;
  model_type?: string;
  dl_confidence?: number;
  ml_confidence?: number;
  top_features?: StreamFeature[];
  feature_importance?: Record<string, number>;
};

type StreamEnvelope = {
  items?: RawPrediction[];
  predictions?: RawPrediction[];
};

export type TrafficPoint = {
  time: string;
  packetsPerSecond: number;
  attacks: number;
  anomalyScore: number;
};

type PendingTrafficBucket = {
  packets: number;
  attacks: number;
  anomalySum: number;
  anomalyCount: number;
};

type UseIDSStreamOptions = {
  wsUrl?: string;
  captureInterface?: string;
  maxAlerts?: number;
  incomingQueueLimit?: number;
  flushIntervalMs?: number;
  minAnomalyScore?: number;
  maxTrafficPoints?: number;
  stressTest?: {
    enabled?: boolean;
    tickMs?: number;
    synPps?: number;
    arpPps?: number;
    phaseDurationMs?: number;
    cooldownMs?: number;
  };
};

const DEFAULT_WS_URL = liveDetectionUrl("/ws/detection/live");
const DEFAULT_CAPTURE_INTERFACE = import.meta.env.VITE_CAPTURE_INTERFACE || "eth0";
const DEFAULT_MAX_ALERTS = 150;
const DEFAULT_INCOMING_QUEUE_LIMIT = 3000;
const DEFAULT_FLUSH_INTERVAL_MS = 400;
const DEFAULT_MIN_ANOMALY_SCORE = 0.1;
const DEFAULT_MAX_TRAFFIC_POINTS = 120;
const DEFAULT_STRESS_ENABLED = String(import.meta.env.VITE_IDS_STRESS_TEST || "false").toLowerCase() === "true";
const DEFAULT_STRESS_TICK_MS = 350;
const DEFAULT_STRESS_SYN_PPS = 2000;
const DEFAULT_STRESS_ARP_PPS = 800;
const DEFAULT_STRESS_PHASE_DURATION_MS = 2500;
const DEFAULT_STRESS_COOLDOWN_MS = 1500;
const MAX_ALERTS_PER_FLUSH = 50;
const DEFAULT_CORRELATION_WINDOW_MS = Number(import.meta.env.VITE_IDS_CORRELATION_WINDOW_MS || 15000);
const CORRELATION_WINDOW_MS = Number.isFinite(DEFAULT_CORRELATION_WINDOW_MS)
  ? Math.max(5000, DEFAULT_CORRELATION_WINDOW_MS)
  : 15000;
const INCIDENT_TREND_WINDOW_MS = 60000;
const INCIDENT_PACKET_SAMPLE_LIMIT = 5;

function toMillis(value: string | undefined, fallbackMs: number) {
  if (!value) return fallbackMs;
  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? parsed : fallbackMs;
}

function toEpochSecond(value: string | undefined, fallbackMs: number) {
  return Math.floor(toMillis(value, fallbackMs) / 1000);
}

function toHmsFromEpochSecond(epochSecond: number) {
  const timestamp = new Date(epochSecond * 1000);
  return `${timestamp.getHours().toString().padStart(2, "0")}:${timestamp
    .getMinutes()
    .toString()
    .padStart(2, "0")}:${timestamp.getSeconds().toString().padStart(2, "0")}`;
}

function toIncidentKey(alert: {
  sourceIp?: string;
  src_ip?: string;
  destIp?: string;
  dst_ip?: string;
  attackTypeResolved?: string;
  label?: string;
}) {
  const source = (alert.sourceIp || alert.src_ip || "unknown").toLowerCase();
  const destination = (alert.destIp || alert.dst_ip || "unknown").toLowerCase();
  const classification = (alert.attackTypeResolved || alert.label || "unknown").toLowerCase();
  return `${source}|${destination}|${classification}`;
}

function severityRank(value: string | undefined) {
  const normalized = String(value || "").toLowerCase();
  if (normalized === "critical") return 4;
  if (normalized === "high") return 3;
  if (normalized === "medium") return 2;
  return 1;
}

function mergeSeverity(current: string | undefined, incoming: string | undefined) {
  const currentValue = String(current || "low").toLowerCase();
  const incomingValue = String(incoming || "low").toLowerCase();
  return (
    severityRank(incomingValue) >= severityRank(currentValue)
      ? incomingValue
      : currentValue
  ) as StreamAlert["severity"];
}

function updateIncidentHistogram(
  existing: Record<string, number> | undefined,
  eventTimestampMs: number,
  nowMs: number,
) {
  const next = { ...(existing || {}) };
  const eventSecond = Math.floor(eventTimestampMs / 1000);
  next[String(eventSecond)] = (next[String(eventSecond)] || 0) + 1;

  const minSecond = Math.floor((nowMs - INCIDENT_TREND_WINDOW_MS) / 1000);
  for (const key of Object.keys(next)) {
    const second = Number(key);
    if (!Number.isFinite(second) || second < minSecond) {
      delete next[key];
    }
  }

  return next;
}

function toIncidentPacket(alert: StreamAlert): IncidentPacket {
  return {
    id: alert.id,
    timestamp: alert.timestamp,
    sourceIp: alert.sourceIp || alert.src_ip,
    destIp: alert.destIp || alert.dst_ip,
    protocol: alert.protocol,
    confidence: alert.confidence,
    anomalyScore: alert.anomalyScore,
    severity: String(alert.severity || "low"),
  };
}

function correlateIncomingAlerts(
  incidents: CorrelatedIncident[],
  incomingAlerts: StreamAlert[],
  maxAlerts: number,
): CorrelatedIncident[] {
  if (incomingAlerts.length === 0) return incidents;

  const nowMs = Date.now();
  const next = [...incidents];

  for (const incoming of incomingAlerts) {
    const incomingTsMs = toMillis(incoming.timestamp, nowMs);
    const incomingTsIso = new Date(incomingTsMs).toISOString();
    const incomingKey = toIncidentKey(incoming);

    const matchIndex = next.findIndex((incident) => {
      if (toIncidentKey(incident) !== incomingKey) return false;
      const incidentLastSeenMs = toMillis(incident.lastSeen || incident.timestamp, nowMs);
      return Math.abs(incomingTsMs - incidentLastSeenMs) <= CORRELATION_WINDOW_MS;
    });

    if (matchIndex >= 0) {
      const matched = next[matchIndex];
      const merged: CorrelatedIncident = {
        ...matched,
        ...incoming,
        id: matched.id,
        count: (matched.count || 1) + 1,
        firstSeen: matched.firstSeen || matched.timestamp,
        lastSeen: incomingTsIso,
        timestamp: incomingTsIso,
        confidence: Math.max(matched.confidence, incoming.confidence),
        score: Math.max(matched.score, incoming.score),
        anomalyScore: Math.max(matched.anomalyScore, incoming.anomalyScore),
        severity: mergeSeverity(String(matched.severity), String(incoming.severity)),
        topFeatures: incoming.topFeatures.length > 0 ? incoming.topFeatures : matched.topFeatures,
        modelType: incoming.modelType || matched.modelType,
        sourceIp: incoming.sourceIp || matched.sourceIp,
        destIp: incoming.destIp || matched.destIp,
        src_ip: incoming.src_ip || matched.src_ip,
        dst_ip: incoming.dst_ip || matched.dst_ip,
        eventHistogram: updateIncidentHistogram(matched.eventHistogram, incomingTsMs, nowMs),
        recentPackets: [toIncidentPacket(incoming), ...(matched.recentPackets || [])].slice(0, INCIDENT_PACKET_SAMPLE_LIMIT),
      };

      next.splice(matchIndex, 1);
      next.unshift(merged);
      continue;
    }

    const created: CorrelatedIncident = {
      ...incoming,
      count: 1,
      firstSeen: incomingTsIso,
      lastSeen: incomingTsIso,
      timestamp: incomingTsIso,
      eventHistogram: updateIncidentHistogram({}, incomingTsMs, nowMs),
      recentPackets: [toIncidentPacket(incoming)],
    };
    next.unshift(created);
  }

  // Sort by lastSeen descending (newest first) to ensure consistent ordering
  next.sort((a, b) => {
    const aTime = toMillis(a.lastSeen || a.timestamp, nowMs);
    const bTime = toMillis(b.lastSeen || b.timestamp, nowMs);
    return bTime - aTime;
  });

  return next.slice(0, maxAlerts);
}

function correlateIncomingAlertsChunked(
  incidents: CorrelatedIncident[],
  incomingAlerts: StreamAlert[],
  maxAlerts: number,
  chunkSize: number,
) {
  if (incomingAlerts.length <= chunkSize) {
    return correlateIncomingAlerts(incidents, incomingAlerts, maxAlerts);
  }

  let next = incidents;
  for (let index = 0; index < incomingAlerts.length; index += chunkSize) {
    const slice = incomingAlerts.slice(index, index + chunkSize);
    next = correlateIncomingAlerts(next, slice, maxAlerts);
  }

  return next;
}

export function mergeTrafficBuckets(
  prev: TrafficPoint[],
  entries: [number, PendingTrafficBucket][],
  maxPoints: number,
  toHms: (epochSecond: number) => string,
): TrafficPoint[] {
  const next = [...prev];

  for (const [epochSecond, bucket] of entries) {
    const secondKey = toHms(epochSecond);
    const avgAnomaly =
      bucket.anomalyCount > 0 ? Number((bucket.anomalySum / bucket.anomalyCount).toFixed(3)) : 0;

    const lastPoint = next[next.length - 1];
    if (lastPoint && lastPoint.time === secondKey) {
      const mergedPackets = lastPoint.packetsPerSecond + bucket.packets;
      const mergedAnomaly =
        mergedPackets > 0
          ? (lastPoint.anomalyScore * lastPoint.packetsPerSecond + avgAnomaly * bucket.packets) / mergedPackets
          : 0;

      next[next.length - 1] = {
        ...lastPoint,
        packetsPerSecond: mergedPackets,
        attacks: lastPoint.attacks + bucket.attacks,
        anomalyScore: Number(mergedAnomaly.toFixed(3)),
      };
    } else {
      next.push({
        time: secondKey,
        packetsPerSecond: bucket.packets,
        attacks: bucket.attacks,
        anomalyScore: avgAnomaly,
      });
    }
  }

  return next.slice(-maxPoints);
}

// Confidence is confidence in the verdict, so a harmless flow also scores near 1.
function isBenign(item: RawPrediction): boolean {
  return item.label?.toUpperCase() === "BENIGN";
}

function toStreamAlert(item: RawPrediction): StreamAlert | null {
  const nowIso = new Date().toISOString();
  const confidence = Number(item.confidence ?? item.score ?? 0);
  const anomalyScore = Number(item.anomaly_score ?? confidence);
  const attackTypeResolved = item.attack_type || item.label || "UNKNOWN";
  const clamp01 = (value: number) => Math.max(0, Math.min(1, value));
  const hasExplicitDualSignals =
    item.dl_confidence != null || item.ml_confidence != null || item.anomaly_score != null;

  let dlSignal = clamp01(Number(item.dl_confidence ?? item.anomaly_score ?? item.confidence ?? item.score ?? 0));
  let mlSignal = clamp01(Number(item.ml_confidence ?? item.confidence ?? item.score ?? item.anomaly_score ?? 0));
  let agreement = clamp01(1 - Math.abs(dlSignal - mlSignal));

  if (!hasExplicitDualSignals) {
    dlSignal = clamp01(confidence);
    mlSignal = clamp01(confidence * 0.9 + 0.05);
    agreement = clamp01(confidence);
  }

  if (!Number.isFinite(confidence) || !Number.isFinite(anomalyScore)) {
    return null;
  }

  let topFeatures: StreamFeature[] = [];
  if (Array.isArray(item.top_features)) {
    topFeatures = item.top_features.slice(0, 6);
  } else if (item.feature_importance && typeof item.feature_importance === "object") {
    topFeatures = Object.entries(item.feature_importance)
      .map(([name, contribution]) => ({ name, contribution }))
      .sort((a, b) => (b.contribution ?? 0) - (a.contribution ?? 0))
      .slice(0, 6);
  }

  const severity =
    (item.severity as StreamAlert["severity"]) ||
    (confidence >= 0.9
      ? "critical"
      : confidence >= 0.75
        ? "high"
        : confidence >= 0.5
          ? "medium"
          : "low");

  return {
    id: item.id || `evt-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    timestamp: item.timestamp || nowIso,
    attackType: attackTypeResolved,
    label: item.label || attackTypeResolved,
    severity,
    score: confidence,
    confidence,
    anomalyScore,
    attackTypeResolved,
    sourceIp: item.src_ip,
    destIp: item.dst_ip,
    src_ip: item.src_ip,
    dst_ip: item.dst_ip,
    sourcePort: item.src_port,
    destPort: item.dst_port,
    protocol: item.protocol,
    modelType: item.model_type,
    modelSignals: {
      dl: dlSignal,
      ml: mlSignal,
      agreement,
    },
    topFeatures,
  };
}

export function useIDSStream(options?: UseIDSStreamOptions) {
  const wsUrl = options?.wsUrl ?? DEFAULT_WS_URL;
  const captureInterface = options?.captureInterface ?? DEFAULT_CAPTURE_INTERFACE;
  const maxAlerts = options?.maxAlerts ?? DEFAULT_MAX_ALERTS;
  const incomingQueueLimit = options?.incomingQueueLimit ?? DEFAULT_INCOMING_QUEUE_LIMIT;
  const flushIntervalMs = options?.flushIntervalMs ?? DEFAULT_FLUSH_INTERVAL_MS;
  const minAnomalyScore = options?.minAnomalyScore ?? DEFAULT_MIN_ANOMALY_SCORE;
  const maxTrafficPoints = options?.maxTrafficPoints ?? DEFAULT_MAX_TRAFFIC_POINTS;
  const stressEnabled = options?.stressTest?.enabled ?? DEFAULT_STRESS_ENABLED;
  const stressTickMs = Math.max(80, options?.stressTest?.tickMs ?? DEFAULT_STRESS_TICK_MS);
  const stressSynPps = Math.max(10, options?.stressTest?.synPps ?? DEFAULT_STRESS_SYN_PPS);
  const stressArpPps = Math.max(10, options?.stressTest?.arpPps ?? DEFAULT_STRESS_ARP_PPS);
  const stressPhaseDurationMs = Math.max(500, options?.stressTest?.phaseDurationMs ?? DEFAULT_STRESS_PHASE_DURATION_MS);
  const stressCooldownMs = Math.max(250, options?.stressTest?.cooldownMs ?? DEFAULT_STRESS_COOLDOWN_MS);

  const [alerts, setAlerts] = useState<CorrelatedIncident[]>([]);
  const [connected, setConnected] = useState(false);
  const [droppedCount, setDroppedCount] = useState(0);
  const [sessionPacketsAnalyzed, setSessionPacketsAnalyzed] = useState(0);
  const [lastStreamEventAt, setLastStreamEventAt] = useState(0);
  const [clockNow, setClockNow] = useState(Date.now());
  const [trafficSeries, setTrafficSeries] = useState<TrafficPoint[]>([]);
  const [isPaused, setPaused] = useState(false);
  const [pausedPendingCount, setPausedPendingCount] = useState(0);

  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimerRef = useRef<number | null>(null);
  const reconnectAttemptRef = useRef(0);
  const queueRef = useRef<StreamAlert[]>([]);
  const isPausedRef = useRef(false);
  const pendingSessionPacketsRef = useRef(0);
  const pendingDroppedRef = useRef(0);
  const pendingLastEventAtRef = useRef(0);
  const pendingTrafficRef = useRef<Map<number, PendingTrafficBucket>>(new Map());

  useEffect(() => {
    isPausedRef.current = isPaused;
    if (!isPaused) {
      setPausedPendingCount(0);
    }
  }, [isPaused]);

  const ingestPredictions = useCallback(
    (items: RawPrediction[]) => {
      if (items.length === 0) return;

      const ingestAtMs = Date.now();
      pendingSessionPacketsRef.current += items.length;
      pendingLastEventAtRef.current = ingestAtMs;

      for (const item of items) {
        const anomalyValue = Number(item.anomaly_score ?? item.confidence ?? item.score ?? 0);
        const isFiniteAnomaly = Number.isFinite(anomalyValue);
        const epochSecond = toEpochSecond(item.timestamp, ingestAtMs);
        const existing = pendingTrafficRef.current.get(epochSecond) || {
          packets: 0,
          attacks: 0,
          anomalySum: 0,
          anomalyCount: 0,
        };

        existing.packets += 1;
        if (!isBenign(item)) existing.attacks += 1;
        if (isFiniteAnomaly) {
          existing.anomalySum += anomalyValue;
          existing.anomalyCount += 1;
        }

        pendingTrafficRef.current.set(epochSecond, existing);
      }

      const incoming: StreamAlert[] = [];
      for (const item of items) {
        if (isBenign(item)) continue;
        const normalized = toStreamAlert(item);
        if (!normalized) continue;
        if (normalized.anomalyScore <= minAnomalyScore) continue;
        incoming.push(normalized);
      }

      if (incoming.length > 0) {
        queueRef.current.push(...incoming);
        if (queueRef.current.length > incomingQueueLimit) {
          const overflow = queueRef.current.length - incomingQueueLimit;
          queueRef.current.splice(0, overflow);
          pendingDroppedRef.current += overflow;
        }
      }
    },
    [incomingQueueLimit, minAnomalyScore]
  );

  useEffect(() => {
    if (stressEnabled) {
      return () => {
        if (reconnectTimerRef.current) {
          window.clearTimeout(reconnectTimerRef.current);
        }
        wsRef.current?.close();
      };
    }

    const connect = () => {
      const ws = new WebSocket(wsUrl);
      wsRef.current = ws;

      ws.onopen = () => {
        reconnectAttemptRef.current = 0;
        setConnected(true);
      };

      ws.onmessage = (event) => {
        try {
          const payload = JSON.parse(event.data) as StreamEnvelope | RawPrediction | RawPrediction[];

          const items = Array.isArray(payload)
            ? payload
            : Array.isArray((payload as StreamEnvelope).items)
              ? (payload as StreamEnvelope).items!
              : Array.isArray((payload as StreamEnvelope).predictions)
                ? (payload as StreamEnvelope).predictions!
                : [payload as RawPrediction];
          ingestPredictions(items);
        } catch {
          return;
        }
      };

      ws.onclose = () => {
        setConnected(false);
        const attempt = Math.min(reconnectAttemptRef.current + 1, 6);
        reconnectAttemptRef.current = attempt;
        const delayMs = Math.min(1000 * 2 ** attempt, 15000);
        reconnectTimerRef.current = window.setTimeout(connect, delayMs);
      };

      ws.onerror = () => {
        ws.close();
      };
    };

    connect();

    return () => {
      if (reconnectTimerRef.current) {
        window.clearTimeout(reconnectTimerRef.current);
      }
      wsRef.current?.close();
    };
  }, [ingestPredictions, stressEnabled, wsUrl]);

  useEffect(() => {
    if (!stressEnabled) return;

    setConnected(true);

    let phase: "syn" | "arp" | "cooldown" = "syn";
    let phaseStartAt = performance.now();

    const buildBatch = (count: number, attackType: "DDoS_SYN" | "MITM_ARP"): RawPrediction[] => {
      const now = Date.now();
      const isSyn = attackType === "DDoS_SYN";
      const anomalyBase = isSyn ? 0.94 : 0.82;

      return Array.from({ length: count }, (_, index) => {
        const spread = Math.min(4, Math.floor(Math.random() * 5));
        const ts = new Date(now - spread).toISOString();
        const confidence = Math.min(0.999, Math.max(0.65, anomalyBase + (Math.random() - 0.5) * 0.08));

        return {
          id: `stress-${attackType.toLowerCase()}-${now}-${index}`,
          timestamp: ts,
          attack_type: attackType,
          label: attackType,
          severity: isSyn ? "critical" : "high",
          score: confidence,
          confidence,
          anomaly_score: confidence,
          src_ip: isSyn ? "185.71.66.10" : "192.168.1.77",
          dst_ip: isSyn ? "10.0.0.25" : "192.168.1.1",
          protocol: isSyn ? "TCP" : "ARP",
          model_type: isSyn ? "Syn" : "mitm_arp",
          dl_confidence: Math.min(0.999, confidence + 0.02),
          ml_confidence: Math.max(0.65, confidence - 0.02),
          top_features: isSyn
            ? [
                { name: "SYN Flag Count", contribution: 0.98 },
                { name: "Flow Packets/s", contribution: 0.86 },
                { name: "ACK Flag Count", contribution: -0.41 },
              ]
            : [
                { name: "bidirectional_packets", contribution: 0.77 },
                { name: "bidirectional_syn_packets", contribution: 0.69 },
                { name: "dst2src_packets", contribution: -0.31 },
              ],
        };
      });
    };

    const timerId = window.setInterval(() => {
      const nowPerf = performance.now();
      const elapsed = nowPerf - phaseStartAt;

      if (phase === "syn" && elapsed >= stressPhaseDurationMs) {
        phase = "arp";
        phaseStartAt = nowPerf;
        return;
      }

      if (phase === "arp" && elapsed >= stressPhaseDurationMs) {
        phase = "cooldown";
        phaseStartAt = nowPerf;
        return;
      }

      if (phase === "cooldown") {
        if (elapsed >= stressCooldownMs) {
          phase = "syn";
          phaseStartAt = nowPerf;
        }
        return;
      }

      const pps = phase === "syn" ? stressSynPps : stressArpPps;
      const attackType = phase === "syn" ? "DDoS_SYN" : "MITM_ARP";
      const eventCount = Math.max(1, Math.round((pps * stressTickMs) / 1000));
      const batch = buildBatch(eventCount, attackType);
      ingestPredictions(batch);
    }, stressTickMs);

    return () => {
      window.clearInterval(timerId);
      setConnected(false);
    };
  }, [
    ingestPredictions,
    stressArpPps,
    stressCooldownMs,
    stressEnabled,
    stressPhaseDurationMs,
    stressSynPps,
    stressTickMs,
  ]);

  useEffect(() => {
    const flushEveryMs = Math.max(16, flushIntervalMs);
    const clockEveryMs = 1000;
    const hiddenTickMs = 250;

    let frameId: number | null = null;
    let hiddenTimerId: number | null = null;
    let lastFlushAt = performance.now();
    let lastClockAt = performance.now();

    const flushPendingStreamState = () => {
      const pendingPackets = pendingSessionPacketsRef.current;
      if (pendingPackets > 0) {
        pendingSessionPacketsRef.current = 0;
        setSessionPacketsAnalyzed((prev) => prev + pendingPackets);
      }

      const pendingDropped = pendingDroppedRef.current;
      if (pendingDropped > 0) {
        pendingDroppedRef.current = 0;
        setDroppedCount((prev) => prev + pendingDropped);
      }

      const pendingLastEventAt = pendingLastEventAtRef.current;
      if (pendingLastEventAt > 0) {
        pendingLastEventAtRef.current = 0;
        setLastStreamEventAt((prev) => Math.max(prev, pendingLastEventAt));
      }

      if (pendingTrafficRef.current.size === 0) return;

      const entries = [...pendingTrafficRef.current.entries()].sort((a, b) => a[0] - b[0]);
      pendingTrafficRef.current = new Map();

      setTrafficSeries((prev) => {
        return mergeTrafficBuckets(prev, entries, maxTrafficPoints, toHmsFromEpochSecond);
      });
    };

    const flushQueue = () => {
      flushPendingStreamState();

      if (queueRef.current.length === 0) return;

      if (isPausedRef.current) {
        const pending = queueRef.current.length;
        setPausedPendingCount((prev) => (prev === pending ? prev : pending));
        return;
      }

      const totalQueued = queueRef.current.length;
      const batchSize = Math.min(totalQueued, MAX_ALERTS_PER_FLUSH);
      const staleCount = totalQueued - batchSize;

      if (staleCount > 0) {
        queueRef.current.splice(0, staleCount);
        pendingDroppedRef.current += staleCount;
      }

      const batch = queueRef.current.splice(0, batchSize);
      setPausedPendingCount((prev) => (prev === 0 ? prev : 0));
      setAlerts((prev) =>
        correlateIncomingAlertsChunked(prev, batch, maxAlerts, Math.max(20, Math.floor(MAX_ALERTS_PER_FLUSH / 2)))
      );
    };

    const updateClock = (now: number) => {
      lastClockAt = now;
      const nextClock = Date.now();
      setClockNow((prev) => (prev === nextClock ? prev : nextClock));
    };

    const runLoopCycle = (now: number) => {
      if (now - lastClockAt >= clockEveryMs) {
        updateClock(now);
      }

      if (now - lastFlushAt >= flushEveryMs) {
        lastFlushAt = now;
        flushQueue();
      }
    };

    const tick = (now: number) => {
      runLoopCycle(now);
      frameId = window.requestAnimationFrame(tick);
    };

    const hiddenTick = () => {
      runLoopCycle(performance.now());
      hiddenTimerId = window.setTimeout(hiddenTick, hiddenTickMs);
    };

    const stopSchedulers = () => {
      if (frameId !== null) {
        window.cancelAnimationFrame(frameId);
        frameId = null;
      }
      if (hiddenTimerId !== null) {
        window.clearTimeout(hiddenTimerId);
        hiddenTimerId = null;
      }
    };

    const startSchedulers = () => {
      stopSchedulers();
      const now = performance.now();
      lastFlushAt = now;
      lastClockAt = now;

      if (document.visibilityState === "hidden") {
        hiddenTick();
      } else {
        frameId = window.requestAnimationFrame(tick);
      }
    };

    const onVisibilityChange = () => {
      startSchedulers();
    };

    startSchedulers();
    document.addEventListener("visibilitychange", onVisibilityChange);

    return () => {
      document.removeEventListener("visibilitychange", onVisibilityChange);
      stopSchedulers();
    };
  }, [flushIntervalMs, maxAlerts, maxTrafficPoints]);

  const streamProcessing = connected && clockNow - lastStreamEventAt < 3000;

  const togglePause = useCallback(() => {
    setPaused((prev) => !prev);
  }, []);

  const stats = useMemo(
    () => ({
      connected,
      droppedCount,
      sessionPacketsAnalyzed,
      streamProcessing,
    }),
    [connected, droppedCount, sessionPacketsAnalyzed, streamProcessing]
  );

  return {
    alerts,
    trafficSeries,
    isPaused,
    pausedPendingCount,
    togglePause,
    captureInterface,
    connected,
    droppedCount,
    sessionPacketsAnalyzed,
    streamProcessing,
    stats,
  };
}
