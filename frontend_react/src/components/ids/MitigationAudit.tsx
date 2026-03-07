import React from "react";
import { Flag, Shield } from "lucide-react";

export type MitigationAuditAction = {
  id: string;
  timestamp: string;
  targetIp?: string;
  action: "BLOCK" | "FLAG";
  status: "SUCCESS" | "PENDING" | "DRY_RUN_OK";
  attackType?: string;
};

type MitigationAuditProps = {
  actions: MitigationAuditAction[];
  onSelectTargetIp?: (ip: string) => void;
};

function formatTime(timestamp: string) {
  const value = new Date(timestamp);
  if (Number.isNaN(value.getTime())) return "--:--:--";
  return value.toLocaleTimeString();
}

function statusLabel(status: MitigationAuditAction["status"]) {
  if (status === "DRY_RUN_OK") return "DRY RUN";
  if (status === "PENDING") return "PENDING";
  return "ENFORCED";
}

function MitigationAuditComponent({ actions, onSelectTargetIp }: MitigationAuditProps) {
  return (
    <section className="cockpit-audit-panel">
      <header className="cockpit-panel-header">
        <h2 className="cockpit-panel-title">
          <Shield size={16} />
          Mitigation Audit
        </h2>
        <span className="cockpit-panel-badge">{actions.length} actions</span>
      </header>

      {actions.length === 0 ? (
        <div className="cockpit-audit-empty">
          <Shield size={24} />
          <span>No mitigation actions yet</span>
        </div>
      ) : (
        <div className="cockpit-audit-list">
          {actions.map((action) => {
            const targetIp = action.targetIp?.trim();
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
                        onClick={() => {
                          if (targetIp && onSelectTargetIp) onSelectTargetIp(targetIp);
                        }}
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
                </div>

                <div className={`cockpit-audit-status cockpit-audit-status--${action.status.toLowerCase()}`}>
                  {statusLabel(action.status)}
                </div>
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}

export const MitigationAudit = React.memo(MitigationAuditComponent);
