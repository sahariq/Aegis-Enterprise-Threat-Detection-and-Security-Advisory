import React, { useState } from "react";
import { Flag, Shield, CheckCircle, Clock, Zap } from "lucide-react";
import { blockIp } from "../../api/aegisClient";

export type MitigationAuditAction = {
  id: string;
  timestamp: string;
  targetIp?: string;
  action: "BLOCK" | "FLAG";
  status: "SUCCESS" | "PENDING" | "DRY_RUN_OK" | "FAILED";
  attackType?: string;
};

type MitigationAuditProps = {
  actions: MitigationAuditAction[];
  onSelectTargetIp?: (ip: string) => void;
};

const STATUS_LABELS: Record<MitigationAuditAction["status"], string> = {
  SUCCESS: "SUCCESS",
  PENDING: "PENDING",
  DRY_RUN_OK: "DRY RUN",
  FAILED: "FAILED",
};

function formatTime(timestamp: string) {
  const value = new Date(timestamp);
  if (Number.isNaN(value.getTime())) return "--:--:--";
  return value.toLocaleTimeString('en-PK', { timeZone: 'Asia/Karachi' });
}

function MitigationAuditComponent({ actions, onSelectTargetIp }: MitigationAuditProps) {
  const [enforcing, setEnforcing] = useState<Record<string, boolean>>({});
  const [enforced, setEnforced] = useState<Record<string, boolean>>({});
  const [errors, setErrors] = useState<Record<string, string>>({});

  const handleEnforce = async (action: MitigationAuditAction) => {
    if (!action.targetIp) return;
    setEnforcing(prev => ({ ...prev, [action.id]: true }));
    setErrors(prev => ({ ...prev, [action.id]: "" }));
    try {
      const result = await blockIp(action.targetIp, action.id, action.attackType);
      if (result.firewall_applied) {
        setEnforced(prev => ({ ...prev, [action.id]: true }));
      } else {
        setErrors(prev => ({ ...prev, [action.id]: `Not enforced: ${result.message}` }));
      }
    } catch (error) {
      const reason = error instanceof Error ? error.message : "unknown error";
      setErrors(prev => ({ ...prev, [action.id]: `Failed to enforce: ${reason}` }));
    } finally {
      setEnforcing(prev => ({ ...prev, [action.id]: false }));
    }
  };

  return (
    <section className="cockpit-audit-panel">
      <header className="cockpit-panel-header">
        <h2 className="cockpit-panel-title">
          <Shield size={16} />
          Mitigation Audit
        </h2>
        <span className="cockpit-panel-badge">{actions.length} actions</span>
      </header>

      {/* Dry run explanation */}
      <div style={{
        fontSize: "11px", color: "#6b7280", padding: "6px 10px 10px",
        borderBottom: "1px solid rgba(148,163,184,0.1)", marginBottom: "4px",
        lineHeight: 1.5,
      }}>
        <span style={{ color: "#fbbf24", fontWeight: 600 }}>DRY RUN</span> = logged but not applied to firewall.
        Click <span style={{ color: "#60a5fa", fontWeight: 600 }}>Enforce</span> to actually block the IP.
      </div>

      {actions.length === 0 ? (
        <div className="cockpit-audit-empty">
          <Shield size={24} />
          <span>No mitigation actions yet</span>
        </div>
      ) : (
        <div className="cockpit-audit-list">
          {actions.map((action) => {
            const targetIp = action.targetIp?.trim();
            const isEnforced = enforced[action.id] || action.status === "SUCCESS";
            const isEnforcing = enforcing[action.id];
            const isDryRun = action.status === "DRY_RUN_OK" && !isEnforced;
            const err = errors[action.id];

            return (
              <article key={action.id} className="cockpit-audit-row">
                <div className={`cockpit-audit-icon ${action.action === "BLOCK" ? "cockpit-audit-icon--block" : "cockpit-audit-icon--flag"}`}>
                  {action.action === "BLOCK" ? <Shield size={14} /> : <Flag size={14} />}
                </div>

                <div className="cockpit-audit-main">
                  <div className="cockpit-audit-title">
                    {action.action === "BLOCK" ? "Block" : "Flag"}
                    {" "}
                    {targetIp ? (
                      <button
                        type="button"
                        className="cockpit-audit-ip-btn"
                        onClick={() => onSelectTargetIp?.(targetIp)}
                      >
                        {targetIp}
                      </button>
                    ) : (
                      <span className="cockpit-audit-ip-fallback">—</span>
                    )}
                  </div>
                  <div className="cockpit-audit-meta">
                    {formatTime(action.timestamp)}
                    {action.attackType ? ` • ${action.attackType}` : ""}
                  </div>
                  {err && <div style={{ fontSize: "10px", color: "#f87171", marginTop: "2px" }}>{err}</div>}
                </div>

                {/* Status / Action button */}
                {isEnforced ? (
                  <div style={{
                    display: "flex", alignItems: "center", gap: "4px",
                    fontSize: "11px", fontWeight: 700, color: "#4ade80",
                    background: "rgba(34,197,94,0.12)", border: "1px solid rgba(34,197,94,0.3)",
                    borderRadius: "6px", padding: "4px 10px", whiteSpace: "nowrap",
                  }}>
                    <CheckCircle size={11} />
                    ENFORCED
                  </div>
                ) : isDryRun && targetIp ? (
                  <button
                    type="button"
                    disabled={isEnforcing}
                    onClick={() => handleEnforce(action)}
                    title="Click to actually block this IP at the firewall"
                    style={{
                      display: "flex", alignItems: "center", gap: "4px",
                      fontSize: "11px", fontWeight: 700,
                      color: isEnforcing ? "#9ca3af" : "#fbbf24",
                      background: isEnforcing ? "rgba(156,163,175,0.1)" : "rgba(251,191,36,0.12)",
                      border: `1px solid ${isEnforcing ? "rgba(156,163,175,0.3)" : "rgba(251,191,36,0.4)"}`,
                      borderRadius: "6px", padding: "4px 10px",
                      cursor: isEnforcing ? "not-allowed" : "pointer",
                      whiteSpace: "nowrap", transition: "all 0.2s",
                    }}
                    onMouseEnter={e => {
                      if (!isEnforcing) {
                        (e.currentTarget as HTMLButtonElement).style.background = "rgba(251,191,36,0.25)";
                        (e.currentTarget as HTMLButtonElement).style.color = "#fde68a";
                      }
                    }}
                    onMouseLeave={e => {
                      if (!isEnforcing) {
                        (e.currentTarget as HTMLButtonElement).style.background = "rgba(251,191,36,0.12)";
                        (e.currentTarget as HTMLButtonElement).style.color = "#fbbf24";
                      }
                    }}
                  >
                    {isEnforcing ? (
                      <><Clock size={11} /> Enforcing...</>
                    ) : (
                      <><Zap size={11} /> Enforce</>
                    )}
                  </button>
                ) : (
                  <div className={`cockpit-audit-status cockpit-audit-status--${action.status.toLowerCase()}`}>
                    {STATUS_LABELS[action.status]}
                  </div>
                )}
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}

export const MitigationAudit = React.memo(MitigationAuditComponent);
