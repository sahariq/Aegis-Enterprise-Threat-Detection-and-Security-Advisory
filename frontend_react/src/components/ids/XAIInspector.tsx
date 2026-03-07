import React, { useMemo } from "react";
import { BrainCircuit, ShieldBan, ShieldCheck } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  type TooltipProps,
} from "recharts";

const MONO_FONT = '"JetBrains Mono", "Roboto Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';

function XAITooltip({ active, payload }: TooltipProps<number, string>) {
  if (!active || !payload?.length) return null;

  const data = payload[0]?.payload as { feature?: string; contribution?: number };
  const feature = data?.feature ?? "Unknown";
  const contribution = Number(data?.contribution ?? 0);
  const isPositive = contribution >= 0;

  return (
    <div
      style={{
        background: "#020617",
        border: `1px solid ${isPositive ? "rgba(239, 68, 68, 0.7)" : "rgba(34, 197, 94, 0.7)"}`,
        borderRadius: "8px",
        padding: "10px 12px",
        color: "#f8fafc",
        minWidth: "180px",
        fontFamily: MONO_FONT,
      }}
    >
      <div style={{ color: "#93c5fd", fontSize: "11px", marginBottom: "6px", fontWeight: 600 }}>
        {feature}
      </div>
      <div style={{ display: "flex", justifyContent: "space-between", fontSize: "12px", marginBottom: "4px" }}>
        <span>Contribution</span>
        <span style={{ color: isPositive ? "#fca5a5" : "#86efac", fontWeight: 600 }}>
          {contribution >= 0 ? "+" : ""}{contribution.toFixed(3)}
        </span>
      </div>
      <div style={{ display: "flex", justifyContent: "space-between", fontSize: "11px", marginTop: "6px" }}>
        <span>Effect</span>
        <span style={{ color: isPositive ? "#fca5a5" : "#86efac" }}>
          {isPositive ? "↑ Increases anomaly" : "↓ Decreases anomaly"}
        </span>
      </div>
    </div>
  );
}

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
      .map((item) => ({
        feature: item.name,
        contribution: Number(item.contribution ?? item.value ?? 0),
      }))
      .filter((item) => Number.isFinite(item.contribution))
      .sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution))
      .slice(0, 5)
      .reverse();
  }, [alert]);

  const maxAbsContribution = useMemo(() => {
    if (featureData.length === 0) return 1;
    return Math.max(1, ...featureData.map((item) => Math.abs(item.contribution)));
  }, [featureData]);

  const renderEmptyState = (title: string, subtitle: string) => (
    <div className="cockpit-empty-state" role="status" aria-live="polite">
      <div className="cockpit-empty-state-icon">
        <BrainCircuit size={24} />
      </div>
      <span className="cockpit-empty-state-title">{title}</span>
      <span className="cockpit-empty-state-subtitle">{subtitle}</span>
    </div>
  );

  if (!alert) {
    return (
      <section className="cockpit-xai-panel">
        <header className="cockpit-panel-header">
          <h2 className="cockpit-panel-title">
            <BrainCircuit size={16} />
            XAI Inspector
          </h2>
          <span className="cockpit-panel-subtitle">Top 5 feature contributions</span>
        </header>

        {renderEmptyState(
          "Select an alert to view explainability",
          "Choose any row in the rolling feed to inspect feature contributions and take mitigation actions."
        )}
      </section>
    );
  }

  return (
    <section className="cockpit-xai-panel">
      <header className="cockpit-panel-header">
        <h2 className="cockpit-panel-title">
          <BrainCircuit size={16} />
          XAI Inspector
        </h2>
        <span className="cockpit-panel-subtitle">Top 5 feature contributions</span>
      </header>

      <div className="cockpit-xai-summary">
        <div className="cockpit-xai-summary-title">{alert.attackTypeResolved}</div>
        <div className="cockpit-xai-summary-meta">
          {alert.sourceIp || "unknown"} → {alert.destIp || "unknown"}
        </div>
      </div>

      <div className="cockpit-xai-feature-chart">
        {featureData.length === 0 ? (
          renderEmptyState(
            "Explainability payload not available",
            "This event has no feature contributions yet. Backend SHAP/LIME serialization will populate this panel."
          )
        ) : (
          <>
            <div className="cockpit-xai-diverging-note">
              Red increases anomaly score • Green decreases anomaly score
            </div>

            <ResponsiveContainer width="100%" height={220}>
              <BarChart data={featureData} layout="vertical" margin={{ left: 16, right: 10, top: 8, bottom: 8 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148, 163, 184, 0.16)" />
                <XAxis
                  type="number"
                  domain={[-maxAbsContribution * 1.1, maxAbsContribution * 1.1]}
                  tick={{ fill: "#9ca3af", fontSize: 11 }}
                />
                <YAxis dataKey="feature" type="category" width={120} tick={{ fill: "#cbd5e1", fontSize: 11 }} />
                <ReferenceLine x={0} stroke="rgba(148, 163, 184, 0.45)" />
                <Tooltip content={<XAITooltip />} cursor={{ fill: "rgba(56, 189, 248, 0.1)" }} />
                <Bar dataKey="contribution" radius={[4, 4, 4, 4]}>
                  {featureData.map((entry) => (
                    <Cell
                      key={`cell-${entry.feature}`}
                      fill={entry.contribution >= 0 ? "var(--severity-critical)" : "var(--severity-low)"}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </>
        )}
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
