import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { FixedSizeList as List, type ListChildComponentProps } from "react-window";
import {
  AlertTriangle,
  Crosshair,
  Pause,
  Play,
  Radio,
  ShieldAlert,
  Skull,
  ArrowRight,
  Zap,
} from "lucide-react";
import type { CorrelatedIncident } from "../../hooks/useIDSStream";

/* ── Constants ───────────────────────────────────────────────────────────── */
const ROW_HEIGHT = 66;
const BATCH_FLUSH_MS = 400;

/* ── Severity Styling ────────────────────────────────────────────────────── */
type SeverityKey = "critical" | "high" | "medium" | "low" | "benign";

const SEVERITY_CONFIG: Record<SeverityKey, { icon: React.ElementType; class: string }> = {
  critical: { icon: Skull, class: "cockpit-severity--critical" },
  high: { icon: ShieldAlert, class: "cockpit-severity--high" },
  medium: { icon: AlertTriangle, class: "cockpit-severity--medium" },
  low: { icon: Radio, class: "cockpit-severity--low" },
  benign: { icon: Crosshair, class: "cockpit-severity--benign" },
};

function getSeverityKey(severity: string, attackType: string): SeverityKey {
  const lower = severity.toLowerCase();
  if (lower === "critical" || lower === "attack") return "critical";
  if (lower === "high") return "high";
  if (lower === "medium") return "medium";
  if (lower === "low") return "low";
  const isAttack = !/benign|normal/i.test(attackType);
  return isAttack ? "high" : "benign";
}

/* ── Incident Row (Memoized) ─────────────────────────────────────────────── */
type IncidentRowProps = {
  incident: CorrelatedIncident;
  isSelected: boolean;
  onSelect: (id: string) => void;
};

function incidentRowPropsAreEqual(prev: IncidentRowProps, next: IncidentRowProps): boolean {
  return (
    prev.isSelected === next.isSelected &&
    prev.incident.id === next.incident.id &&
    prev.incident.count === next.incident.count &&
    prev.incident.lastSeen === next.incident.lastSeen
  );
}

const IncidentRow: React.FC<IncidentRowProps> = React.memo(({ incident, isSelected, onSelect }) => {
  const sevKey = getSeverityKey(incident.severity, incident.attackTypeResolved);
  const { icon: SevIcon, class: sevClass } = SEVERITY_CONFIG[sevKey];

  const sourceIp = incident.sourceIp || incident.src_ip || "—";
  const destIp = incident.destIp || incident.dst_ip || "—";

  const handleClick = useCallback(() => onSelect(incident.id), [onSelect, incident.id]);

  return (
    <article
      className={`cockpit-row ${isSelected ? "cockpit-row--selected" : ""} cockpit-row--${sevKey}`}
      onClick={handleClick}
      role="button"
      tabIndex={0}
      onKeyDown={(e) => e.key === "Enter" && handleClick()}
    >
      {/* Icon column */}
      <div className={`cockpit-row-icon ${sevClass}`}>
        <SevIcon size={14} strokeWidth={2.2} />
      </div>

      {/* Main content */}
      <div className="cockpit-row-main">
        <div className="cockpit-row-title">
          {incident.attackTypeResolved}
          {incident.count > 1 && (
            <span className="cockpit-row-count">×{incident.count}</span>
          )}
        </div>
        <div className="cockpit-row-meta">
          <span className="cockpit-row-ip">{sourceIp}</span>
          <ArrowRight size={12} className="cockpit-row-arrow" />
          <span className="cockpit-row-ip">{destIp}</span>
          {incident.protocol && (
            <span className="cockpit-row-protocol">{incident.protocol.toUpperCase()}</span>
          )}
        </div>
      </div>

      {/* Status column */}
      <div className={`cockpit-row-status cockpit-row-status--${sevKey}`}>
        {sevKey.toUpperCase()}
      </div>
    </article>
  );
}, incidentRowPropsAreEqual);
IncidentRow.displayName = "IncidentRow";

/* ── Virtualized Row Wrapper ─────────────────────────────────────────────── */
type RowData = {
  incidents: CorrelatedIncident[];
  selectedId: string;
  onSelect: (id: string) => void;
};

const VirtualRow: React.FC<ListChildComponentProps<RowData>> = ({ index, style, data }) => {
  const incident = data.incidents[index];
  if (!incident) return null;

  return (
    <div style={style}>
      <IncidentRow incident={incident} isSelected={incident.id === data.selectedId} onSelect={data.onSelect} />
    </div>
  );
};

/* ── Main AlertFeed Component ────────────────────────────────────────────── */
export type AlertFeedProps = {
  incidents: CorrelatedIncident[];
  selectedId: string;
  onSelectIncident: (id: string) => void;
  isPaused: boolean;
  pausedPendingCount: number;
  onTogglePause: () => void;
  sessionMitigationCount?: number;
  totalAlerts?: number;
};

export const AlertFeed: React.FC<AlertFeedProps> = ({
  incidents: rawIncidents,
  selectedId,
  onSelectIncident,
  isPaused,
  pausedPendingCount,
  onTogglePause,
  sessionMitigationCount = 0,
  totalAlerts = 0,
}) => {
  /* ── Batching Buffer ───────────────────────────────────────────────────── */
  const [bufferedIncidents, setBufferedIncidents] = useState<CorrelatedIncident[]>([]);
  const pendingBatchRef = useRef<CorrelatedIncident[]>([]);
  const flushTimerRef = useRef<number | null>(null);

  useEffect(() => {
    pendingBatchRef.current = rawIncidents;

    if (flushTimerRef.current === null) {
      flushTimerRef.current = window.setTimeout(() => {
        setBufferedIncidents(pendingBatchRef.current);
        flushTimerRef.current = null;
      }, BATCH_FLUSH_MS);
    }

    return () => {
      if (flushTimerRef.current !== null) {
        clearTimeout(flushTimerRef.current);
        flushTimerRef.current = null;
      }
    };
  }, [rawIncidents]);

  // Initial sync
  useEffect(() => {
    if (bufferedIncidents.length === 0 && rawIncidents.length > 0) {
      setBufferedIncidents(rawIncidents);
    }
  }, [rawIncidents, bufferedIncidents.length]);

  /* ── Virtualized List Setup ────────────────────────────────────────────── */
  const listRef = useRef<List>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const [listHeight, setListHeight] = useState(480);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const observer = new ResizeObserver((entries) => {
      const entry = entries[0];
      if (entry) setListHeight(entry.contentRect.height);
    });

    observer.observe(container);
    return () => observer.disconnect();
  }, []);

  const itemData = useMemo<RowData>(
    () => ({
      incidents: bufferedIncidents,
      selectedId,
      onSelect: onSelectIncident,
    }),
    [bufferedIncidents, selectedId, onSelectIncident]
  );

  const jumpToLatest = useCallback(() => {
    if (listRef.current && bufferedIncidents.length > 0) {
      listRef.current.scrollToItem(0, "start");
    }
  }, [bufferedIncidents.length]);

  /* ── Metrics ───────────────────────────────────────────────────────────── */
  const metrics = useMemo(() => {
    const attackCount = bufferedIncidents.filter((i) => !/benign|normal/i.test(i.attackTypeResolved)).length;
    return { total: totalAlerts || bufferedIncidents.length, attacks: attackCount, mitigations: sessionMitigationCount };
  }, [bufferedIncidents, totalAlerts, sessionMitigationCount]);

  return (
    <section className="cockpit-feed-panel">
      {/* Header */}
      <header className="cockpit-feed-header">
        <h2 className="cockpit-feed-title">
          <Zap size={16} />
          Rolling Alert Feed
        </h2>
        <div className="cockpit-feed-controls">
          <button className="cockpit-pause-btn" onClick={onTogglePause} title={isPaused ? "Resume" : "Pause"}>
            {isPaused ? <Play size={14} /> : <Pause size={14} />}
            {isPaused ? "Resume" : "Pause"}
          </button>
          <button className="cockpit-latest-btn" onClick={jumpToLatest} title="Jump to latest">
            Latest
          </button>
          {isPaused && pausedPendingCount > 0 && (
            <span className="cockpit-paused-pill">{pausedPendingCount} pending</span>
          )}
        </div>
      </header>

      {/* Metrics Bar */}
      <div className="cockpit-metrics-bar">
        <div className="cockpit-metric">
          <span className="cockpit-metric-value">{metrics.total}</span>
          <span className="cockpit-metric-label">Total</span>
        </div>
        <div className="cockpit-metric cockpit-metric--attacks">
          <span className="cockpit-metric-value">{metrics.attacks}</span>
          <span className="cockpit-metric-label">Attacks</span>
        </div>
        <div className="cockpit-metric">
          <span className="cockpit-metric-value">{metrics.mitigations}</span>
          <span className="cockpit-metric-label">Mitigated</span>
        </div>
      </div>

      {/* Virtualized List */}
      <div className="cockpit-scroll-host" ref={containerRef}>
        {bufferedIncidents.length === 0 ? (
          <div className="cockpit-empty-state">
            <ShieldAlert size={32} />
            <span>No incidents detected</span>
          </div>
        ) : (
          <List
            ref={listRef}
            height={listHeight}
            width="100%"
            itemCount={bufferedIncidents.length}
            itemSize={ROW_HEIGHT}
            itemData={itemData}
            className="cockpit-virtual-list"
            overscanCount={3}
          >
            {VirtualRow}
          </List>
        )}
      </div>
    </section>
  );
};

export default AlertFeed;
