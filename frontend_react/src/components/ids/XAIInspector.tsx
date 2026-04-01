import React, { useMemo } from "react";
import { BrainCircuit, ShieldBan, ShieldCheck, TrendingUp, TrendingDown, Minus } from "lucide-react";

type StreamFeature = {
  name: string;
  value?: number;
  contribution?: number;
};

export type XAIInspectorAlert = {
  id: string;
  attackTypeResolved: string;
  sourceIp?: string;
  destIp?: string;
  topFeatures?: StreamFeature[];
};

type XAIInspectorProps = {
  alert?: XAIInspectorAlert;
  actionPending: "block" | "false-positive" | null;
  actionStatus?: string;
  onConfirmBlockIp: () => void;
  onReportFalsePositive: () => void;
};

/** Human-readable label for a raw feature name */
function featureLabel(name: string): string {
  const map: Record<string, string> = {
    pkt_rate:           "Packet Rate",
    byte_rate:          "Byte Rate",
    flow_duration:      "Flow Duration",
    syn_flag_cnt:       "SYN Flag Count",
    ack_flag_cnt:       "ACK Flag Count",
    fin_flag_cnt:       "FIN Flag Count",
    rst_flag_cnt:       "RST Flag Count",
    psh_flag_cnt:       "PSH Flag Count",
    urg_flag_cnt:       "URG Flag Count",
    fwd_pkt_len_mean:   "Avg Forward Packet Size",
    bwd_pkt_len_mean:   "Avg Backward Packet Size",
    fwd_pkt_len_max:    "Max Forward Packet Size",
    bwd_pkt_len_max:    "Max Backward Packet Size",
    flow_iat_mean:      "Avg Inter-Arrival Time",
    flow_iat_std:       "Inter-Arrival Time Variance",
    fwd_iat_mean:       "Avg Forward IAT",
    bwd_iat_mean:       "Avg Backward IAT",
    down_up_ratio:      "Download/Upload Ratio",
    pkt_len_mean:       "Avg Packet Length",
    pkt_len_std:        "Packet Length Variance",
    active_mean:        "Avg Active Time",
    idle_mean:          "Avg Idle Time",
    subflow_fwd_pkts:   "Subflow Forward Packets",
    subflow_bwd_pkts:   "Subflow Backward Packets",
    init_win_bytes_fwd: "Initial Window Size (Fwd)",
    init_win_bytes_bwd: "Initial Window Size (Bwd)",
    dns_query_len:      "DNS Query Length",
    dns_ttl:            "DNS TTL",
    tls_sni_len:        "TLS SNI Length",
    arp_opcode:         "ARP Operation Code",
  };
  return map[name] ?? name.replace(/_/g, " ").replace(/\b\w/g, c => c.toUpperCase());
}

/** One-line plain-English explanation of what a feature means for this alert */
function featureExplanation(name: string, contribution: number, attackType: string): string {
  const isAttack = contribution > 0;
  const n = name.toLowerCase();

  if (n.includes("syn_flag"))
    return isAttack
      ? "High SYN count with no matching ACKs — classic SYN flood signature."
      : "Normal SYN handshake pattern observed.";
  if (n.includes("pkt_rate") || n.includes("byte_rate"))
    return isAttack
      ? "Unusually high traffic rate — consistent with volumetric attack."
      : "Traffic rate is within normal bounds.";
  if (n.includes("flow_duration"))
    return isAttack
      ? "Very short flow — typical of automated attack traffic."
      : "Flow duration looks normal for this protocol.";
  if (n.includes("iat") || n.includes("inter_arrival"))
    return isAttack
      ? "Packets arriving at machine-like regularity — likely automated."
      : "Packet timing looks human/normal.";
  if (n.includes("dns_query") || n.includes("dns_ttl"))
    return isAttack
      ? "DNS query pattern matches known DoH tunneling behaviour."
      : "DNS query looks benign.";
  if (n.includes("tls") || n.includes("sni"))
    return isAttack
      ? "TLS handshake anomaly detected — possible renegotiation attack."
      : "TLS handshake appears normal.";
  if (n.includes("arp"))
    return isAttack
      ? "ARP operation code is abnormal — possible ARP spoofing."
      : "ARP traffic looks legitimate.";
  if (n.includes("win") || n.includes("window"))
    return isAttack
      ? "Unusual TCP window size — may indicate crafted packets."
      : "TCP window size is normal.";
  if (n.includes("down_up") || n.includes("ratio"))
    return isAttack
      ? "Asymmetric traffic ratio — unusual for this connection type."
      : "Traffic ratio is balanced and normal.";

  return isAttack
    ? `This feature's value is abnormal for ${attackType} traffic.`
    : "This feature's value is within normal range.";
}

function FeatureCard({ feature, contribution, maxAbs, attackType }: {
  feature: string;
  contribution: number;
  maxAbs: number;
  attackType: string;
}) {
  const isAttack = contribution > 0;
  const isNeutral = Math.abs(contribution) < 0.001;
  const pct = Math.round((Math.abs(contribution) / maxAbs) * 100);
  const label = featureLabel(feature);
  const explanation = featureExplanation(feature, contribution, attackType);

  const color = isNeutral ? "#6b7280" : isAttack ? "#f87171" : "#4ade80";
  const bg    = isNeutral ? "rgba(107,114,128,0.08)" : isAttack ? "rgba(239,68,68,0.08)" : "rgba(34,197,94,0.08)";
  const border= isNeutral ? "rgba(107,114,128,0.2)"  : isAttack ? "rgba(239,68,68,0.25)"  : "rgba(34,197,94,0.25)";
  const Icon  = isNeutral ? Minus : isAttack ? TrendingUp : TrendingDown;

  return (
    <div style={{
      background: bg,
      border: `1px solid ${border}`,
      borderRadius: "10px",
      padding: "10px 12px",
      marginBottom: "8px",
    }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: "6px" }}>
        <div style={{ display: "flex", alignItems: "center", gap: "6px" }}>
          <Icon size={13} color={color} />
          <span style={{ fontSize: "12px", fontWeight: 600, color: "#e5e7eb" }}>{label}</span>
        </div>
        <span style={{ fontSize: "11px", fontWeight: 700, color, fontFamily: "monospace" }}>
          {contribution >= 0 ? "+" : ""}{contribution.toFixed(3)}
        </span>
      </div>

      {/* Progress bar */}
      <div style={{ height: "4px", background: "rgba(255,255,255,0.08)", borderRadius: "2px", marginBottom: "7px" }}>
        <div style={{ height: "100%", width: `${pct}%`, background: color, borderRadius: "2px", transition: "width 0.3s" }} />
      </div>

      <p style={{ fontSize: "11px", color: "#9ca3af", margin: 0, lineHeight: 1.5 }}>{explanation}</p>
    </div>
  );
}

function XAIInspectorComponent({
  alert,
  actionPending,
  actionStatus,
  onConfirmBlockIp,
  onReportFalsePositive,
}: XAIInspectorProps) {
  const featureData = useMemo(() => {
    if (!alert?.topFeatures?.length) return [];
    return [...alert.topFeatures]
      .map(f => ({ feature: f.name, contribution: Number(f.contribution ?? f.value ?? 0) }))
      .filter(f => Number.isFinite(f.contribution))
      .sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution))
      .slice(0, 5);
  }, [alert]);

  const maxAbs = useMemo(() =>
    featureData.length ? Math.max(0.001, ...featureData.map(f => Math.abs(f.contribution))) : 1,
    [featureData]
  );

  const emptyState = (title: string, sub: string) => (
    <div className="cockpit-empty-state" role="status">
      <div className="cockpit-empty-state-icon"><BrainCircuit size={24} /></div>
      <span className="cockpit-empty-state-title">{title}</span>
      <span className="cockpit-empty-state-subtitle">{sub}</span>
    </div>
  );

  if (!alert) {
    return (
      <section className="cockpit-xai-panel">
        <header className="cockpit-panel-header">
          <h2 className="cockpit-panel-title"><BrainCircuit size={16} />XAI Inspector</h2>
          <span className="cockpit-panel-subtitle">Why did the model flag this?</span>
        </header>
        {emptyState("Select an alert", "Click any row in the feed to see why the model flagged it.")}
      </section>
    );
  }

  return (
    <section className="cockpit-xai-panel">
      <header className="cockpit-panel-header">
        <h2 className="cockpit-panel-title"><BrainCircuit size={16} />XAI Inspector</h2>
        <span className="cockpit-panel-subtitle">Why did the model flag this?</span>
      </header>

      <div className="cockpit-xai-summary">
        <div className="cockpit-xai-summary-title">{alert.attackTypeResolved}</div>
        <div className="cockpit-xai-summary-meta">
          {alert.sourceIp || "unknown"} → {alert.destIp || "unknown"}
        </div>
      </div>

      <div style={{ padding: "0 2px", marginTop: "10px" }}>
        {featureData.length === 0
          ? emptyState("No feature data", "SHAP values not yet available for this alert.")
          : alert.attackTypeResolved?.toLowerCase().includes('benign') || alert.attackTypeResolved?.toLowerCase() === 'nondoh'
          ? (
            <div style={{ padding: '12px', background: 'rgba(34,197,94,0.08)', border: '1px solid rgba(34,197,94,0.2)', borderRadius: '10px', fontSize: '12px', color: '#9ca3af', lineHeight: 1.6 }}>
              <span style={{ color: '#4ade80', fontWeight: 600 }}>✓ Classified as Benign</span><br />
              This traffic was flagged as normal. The model found no significant attack indicators. No action needed.
            </div>
          )
          : (
            <>
              <div style={{ fontSize: "11px", color: "#6b7280", marginBottom: "10px" }}>
                <span style={{ color: "#f87171" }}>↑ Red</span> = pushed toward ATTACK &nbsp;·&nbsp;
                <span style={{ color: "#4ade80" }}>↓ Green</span> = pushed toward BENIGN
              </div>
              {featureData.map(f => (
                <FeatureCard
                  key={f.feature}
                  feature={f.feature}
                  contribution={f.contribution}
                  maxAbs={maxAbs}
                  attackType={alert.attackTypeResolved}
                />
              ))}
            </>
          )
        }
      </div>

      <div className="cockpit-xai-actions">
        <button
          type="button"
          className="cockpit-action-btn cockpit-action-btn--block"
          onClick={onConfirmBlockIp}
          disabled={!alert.sourceIp || actionPending !== null}
        >
          <ShieldBan size={15} />
          {actionPending === "block" ? "Blocking..." : "Block IP"}
        </button>
        <button
          type="button"
          className="cockpit-action-btn cockpit-action-btn--feedback"
          onClick={onReportFalsePositive}
          disabled={actionPending !== null}
        >
          <ShieldCheck size={15} />
          {actionPending === "false-positive" ? "Submitting..." : "False Positive"}
        </button>
      </div>

      {actionStatus ? <div className="cockpit-action-status">{actionStatus}</div> : null}
    </section>
  );
}

export const XAIInspector = React.memo(XAIInspectorComponent);
