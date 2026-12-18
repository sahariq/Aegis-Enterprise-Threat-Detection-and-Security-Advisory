import React, { useCallback, useEffect, useMemo, useState } from "react";
import "../index.css";
import { AlertFeed } from "../components/ids/AlertFeed";
import { LivePulseHeader } from "../components/ids/LivePulseHeader";
import { MitigationAudit, type MitigationAuditAction } from "../components/ids/MitigationAudit";
import { TrafficVisualizer } from "../components/ids/TrafficVisualizer";
import { XAIInspector } from "../components/ids/XAIInspector";
import { useIDSStreamContext } from "../context/IDSStreamContext";

const BLOCK_IP_ENDPOINT = import.meta.env.VITE_IDS_BLOCK_IP_ENDPOINT || "/api/ids/actions/block-ip";
const FALSE_POSITIVE_ENDPOINT =
  import.meta.env.VITE_IDS_FALSE_POSITIVE_ENDPOINT || "/api/ids/actions/false-positive";
const ACTION_HISTORY_ENDPOINT =
  import.meta.env.VITE_IDS_ACTION_HISTORY_ENDPOINT || "/api/ids/actions/history";
const ALERT_BUFFER_CAP = 250;
const MIN_ANOMALY_SCORE = 0.1;
const SYNC_ATTACK_MATCH = /(ddos[_-]?syn|syn[_-]?flood|dos[_-]?hulk)/i;

type MitigationAction = "block" | "flag";

const IDSPage: React.FC = () => {
  const {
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
  } = useIDSStreamContext();

  const [selectedId, setSelectedId] = useState<string>("");
  const [actionPending, setActionPending] = useState<"block" | "false-positive" | null>(null);
  const [actionStatus, setActionStatus] = useState<string>("");
  const [auditActions, setAuditActions] = useState<MitigationAuditAction[]>([]);
  const [sessionMitigationCount, setSessionMitigationCount] = useState(0);
  const [xaiData, setXaiData] = useState<Record<string, any>>({});

  // Fetch SHAP/LIME explainability when an alert is selected
  useEffect(() => {
    if (!selectedId || xaiData[selectedId]) return;
    fetch(`/api/explainability/${selectedId}`)
      .then(r => r.ok ? r.json() : null)
      .then(data => {
        if (data?.feature_importance) {
          setXaiData(prev => ({ ...prev, [selectedId]: data }));
        }
      })
      .catch(() => {});
  }, [selectedId]);

  useEffect(() => {
    if (alerts.length === 0) {
      setSelectedId("");
      return;
    }

    if (!alerts.some((alert) => alert.id === selectedId)) {
      setSelectedId(alerts[0].id);
    }
  }, [alerts, selectedId]);

  const selectedAlert = useMemo(() => {
    const alert = alerts.find((a) => a.id === selectedId);
    if (!alert) return undefined;
    const xai = xaiData[selectedId];
    if (!xai?.feature_importance) return alert;
    // Merge SHAP feature importance into topFeatures
    const topFeatures = Object.entries(xai.feature_importance as Record<string, number>)
      .map(([name, contribution]) => ({ name, contribution }))
      .sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution))
      .slice(0, 5);
    return { ...alert, topFeatures };
  }, [alerts, selectedId, xaiData]);

  const pulseTimes = useMemo(
    () => alerts.filter((alert) => SYNC_ATTACK_MATCH.test(alert.attackTypeResolved)).map((alert) => alert.timestamp),
    [alerts]
  );

  const loadActionHistory = useCallback(async () => {
    try {
      const response = await fetch(`${ACTION_HISTORY_ENDPOINT}?limit=25`);
      if (!response.ok) return;

      const payload = (await response.json()) as {
        records?: Array<{
          id?: string;
          timestamp?: string;
          type?: string;
          ip?: string;
          attack_type?: string;
          status?: string;
        }>;
      };

      const mapped = (payload.records || []).map((record, index) => {
        const action: MitigationAuditAction["action"] = record.type === "false_positive" ? "FLAG" : "BLOCK";
        const status = String(record.status || "").toLowerCase();

        let normalizedStatus: MitigationAuditAction["status"] = "SUCCESS";
        if (status === "pending" || status === "queued") {
          normalizedStatus = "PENDING";
        } else if (status.includes("dry")) {
          normalizedStatus = "DRY_RUN_OK";
        } else if (status === "failed") {
          normalizedStatus = "FAILED";
        }

        return {
          id: record.id || `audit-${index}`,
          timestamp: record.timestamp || new Date().toISOString(),
          targetIp: record.ip,
          action,
          status: normalizedStatus,
          attackType: record.attack_type,
        };
      });

      setAuditActions(mapped);
    } catch {
      return;
    }
  }, []);

  useEffect(() => {
    loadActionHistory();
    const timer = window.setInterval(loadActionHistory, 10000);
    return () => window.clearInterval(timer);
  }, [loadActionHistory]);

  const handleMitigation = useCallback(async (action: MitigationAction, alert: NonNullable<typeof selectedAlert>) => {
    const endpoint = action === "block" ? BLOCK_IP_ENDPOINT : FALSE_POSITIVE_ENDPOINT;

    if (action === "block" && !alert.sourceIp) {
      setActionStatus("No source IP available for this alert.");
      return;
    }

    try {
      setActionPending(action === "block" ? "block" : "false-positive");
      setActionStatus("");

      const payload =
        action === "block"
          ? {
              ip: alert.sourceIp,
              alertId: alert.id,
              attackType: alert.attackTypeResolved,
            }
          : {
              alertId: alert.id,
              label: alert.attackTypeResolved,
              confidence: alert.confidence,
              severity: alert.severity,
              sourceIp: alert.sourceIp,
              destinationIp: alert.destIp,
              features: alert.topFeatures,
              modelSignals: alert.modelSignals,
            };

      const response = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      if (!response.ok) {
        throw new Error(`Request failed (${response.status})`);
      }

      const result = (await response.json()) as {
        message?: string;
        blocked_ips_count?: number;
        feedback_count?: number;
      };

      if (action === "block") {
        const countSuffix =
          typeof result.blocked_ips_count === "number" ? ` • blocked IPs: ${result.blocked_ips_count}` : "";
        setActionStatus(`${result.message || `Block command sent for ${alert.sourceIp}`}${countSuffix}`);
      } else {
        const countSuffix = typeof result.feedback_count === "number" ? ` • feedback queued: ${result.feedback_count}` : "";
        setActionStatus(`${result.message || `False positive feedback queued for ${alert.id}`}${countSuffix}`);
      }

      setSessionMitigationCount((prev) => prev + 1);
      void loadActionHistory();
    } catch (error) {
      const message = error instanceof Error ? error.message : "Unknown error";
      const actionLabel = action === "block" ? "Block IP" : "False positive";
      setActionStatus(`${actionLabel} failed: ${message}`);
    } finally {
      setActionPending(null);
    }
  }, [loadActionHistory]);

  const blockSourceIp = useCallback(async () => {
    if (!selectedAlert) {
      setActionStatus("Select an alert first.");
      return;
    }

    await handleMitigation("block", selectedAlert);
  }, [handleMitigation, selectedAlert]);

  const flagFalsePositive = useCallback(async () => {
    if (!selectedAlert) {
      setActionStatus("Select an alert first.");
      return;
    }

    await handleMitigation("flag", selectedAlert);
  }, [handleMitigation, selectedAlert]);

  return (
    <div className="aegis-page ids-dedicated-page">
      <LivePulseHeader
        captureInterface={captureInterface}
        connected={connected}
        streamProcessing={streamProcessing}
        sessionPacketsAnalyzed={sessionPacketsAnalyzed}
      />

      <TrafficVisualizer
        data={trafficSeries}
        droppedCount={droppedCount}
        minAnomalyScore={MIN_ANOMALY_SCORE}
        selectedAlertTime={isPaused ? selectedAlert?.timestamp : undefined}
        pulseTimes={pulseTimes}
      />

      <section className="ids-bottom-grid">
        {/* Left Column: Alert Feed */}
        <AlertFeed
          incidents={alerts}
          selectedId={selectedId}
          onSelectIncident={setSelectedId}
          isPaused={isPaused}
          pausedPendingCount={pausedPendingCount}
          onTogglePause={togglePause}
          sessionMitigationCount={sessionMitigationCount}
          totalAlerts={sessionPacketsAnalyzed}
        />

        {/* Right Column: XAI & Audit */}
        <div className="ids-xai-column">
          <XAIInspector
            alert={selectedAlert}
            actionPending={actionPending}
            actionStatus={actionStatus}
            onConfirmBlockIp={blockSourceIp}
            onReportFalsePositive={flagFalsePositive}
          />

          <MitigationAudit
            actions={auditActions}
            onSelectTargetIp={(ip) => {
              const candidate = alerts.find((alert) => alert.sourceIp === ip || alert.src_ip === ip);
              if (candidate) {
                setSelectedId(candidate.id);
                setActionStatus("");
              }
            }}
          />
        </div>
      </section>
    </div>
  );
};

export default IDSPage;
