import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { FixedSizeList, type ListChildComponentProps } from "react-window";
import { blockIp, type BlockIpResult } from "../../api/aegisClient";
import { getJson, postJson } from "../../api/http";
import { useIDSStreamContext } from "../../context/IDSStreamContext";
import type { CorrelatedIncident } from "../../hooks/useIDSStream";
import { attackName } from "../../lib/attacks";
import { ask } from "../../lib/ask";
import { formatDateTime, formatPercent, formatTime, plural } from "../../lib/format";
import { Severity } from "../../ui/Severity";
import { alertLine, asRatio, askAbout, useNow } from "./traffic";
import "./traffic.css";

const ROW = 56;

const alertName = (alert: CorrelatedIncident) => attackName(alert.attackTypeResolved);
const sourceOf = (alert: CorrelatedIncident) => alert.sourceIp || "an unknown source";
const destinationOf = (alert: CorrelatedIncident) => alert.destIp || "an unknown destination";
const lastSeen = (alert: CorrelatedIncident) => alert.lastSeen || alert.timestamp;

const FEATURES: Record<string, string> = {
  pkt_rate: "Packet rate",
  byte_rate: "Byte rate",
  flow_duration: "Flow duration",
  syn_flag_cnt: "SYN flag count",
  ack_flag_cnt: "ACK flag count",
  fin_flag_cnt: "FIN flag count",
  rst_flag_cnt: "RST flag count",
  psh_flag_cnt: "PSH flag count",
  urg_flag_cnt: "URG flag count",
  fwd_pkt_len_mean: "Average packet size going out",
  bwd_pkt_len_mean: "Average packet size coming back",
  fwd_pkt_len_max: "Largest packet going out",
  bwd_pkt_len_max: "Largest packet coming back",
  flow_iat_mean: "Average time between packets",
  flow_iat_std: "Variation in time between packets",
  fwd_iat_mean: "Average time between outgoing packets",
  bwd_iat_mean: "Average time between returning packets",
  down_up_ratio: "Download to upload ratio",
  pkt_len_mean: "Average packet length",
  pkt_len_std: "Variation in packet length",
  active_mean: "Average active time",
  idle_mean: "Average idle time",
  subflow_fwd_pkts: "Packets going out",
  subflow_bwd_pkts: "Packets coming back",
  init_win_bytes_fwd: "Opening window size going out",
  init_win_bytes_bwd: "Opening window size coming back",
  dns_query_len: "DNS query length",
  dns_ttl: "DNS time to live",
  tls_sni_len: "TLS server name length",
  arp_opcode: "ARP operation code",
};

const sentenceCase = (text: string) =>
  text.split(" ").map((word) => (/^[A-Z]{2,}$/.test(word) ? word : word.toLowerCase())).join(" ").replace(/^\w/, (letter) => letter.toUpperCase());

const featureLabel = (name: string) => FEATURES[name] ?? sentenceCase(name.replace(/_/g, " ").replace(/([a-z])([A-Z])/g, "$1 $2").replace(/\bFwd\b/g, "outgoing").replace(/\bBwd\b/g, "returning"));

interface Explanation {
  feature_importance?: Record<string, number>;
}

function Why({ alert }: { alert: CorrelatedIncident }) {
  const [state, setState] = useState<{ id: string; data?: Explanation; failed?: boolean } | null>(null);

  useEffect(() => {
    let current = true;
    getJson<Explanation>(`/api/explainability/${encodeURIComponent(alert.id)}`)
      .then((data) => current && setState({ id: alert.id, data }))
      .catch(() => current && setState({ id: alert.id, failed: true }));
    return () => {
      current = false;
    };
  }, [alert.id]);

  const entries = useMemo(
    () => Object.entries(state?.data?.feature_importance ?? {}).sort((a, b) => Math.abs(b[1]) - Math.abs(a[1])).slice(0, 5),
    [state],
  );
  const biggest = Math.max(...entries.map(([, value]) => Math.abs(value)), 1e-9);

  return (
    <section className="traffic-section">
      <h3>What gives this attack away</h3>
      {(!state || state.id !== alert.id) && <p className="soft">Loading the explanation</p>}
      {state?.id === alert.id && state.failed && <p className="soft">The server has no explanation for this alert.</p>}
      {state?.id === alert.id && state.data && entries.length === 0 && <p className="soft">The model behind this alert does not report which signals it relies on.</p>}
      {state?.id === alert.id && entries.length > 0 && (
        <>
          <p>The signals that weigh most when the model judges this kind of attack. They come from a recorded example, not from this alert.</p>
          <div className="traffic-diverge-key soft" aria-hidden="true">
            <span>Points towards normal</span>
            <span>Points towards attack</span>
          </div>
          <ul className="traffic-diverge">
            {entries.map(([name, value]) => {
              const width = `${(Math.abs(value) / biggest) * 50}%`;
              return (
                <li key={name}>
                  <span className="traffic-diverge-name">{featureLabel(name)}</span>
                  <span className="traffic-diverge-bar" role="img" aria-label={`${value > 0 ? "Towards attack" : "Towards normal"}, ${Math.abs(value).toFixed(2)}`}>
                    <span className={value > 0 ? "traffic-diverge-fill traffic-diverge-fill--attack" : "traffic-diverge-fill"} style={value > 0 ? { left: "50%", width } : { right: "50%", width }} />
                  </span>
                </li>
              );
            })}
          </ul>
        </>
      )}
    </section>
  );
}

const notEnforced = (outcome: BlockIpResult) =>
  /dry-run/i.test(outcome.message) ? "Aegis is in dry run, so it records blocks without changing the firewall." : outcome.message;

function Detail({ alert, live, onAction }: { alert: CorrelatedIncident; live: boolean; onAction: () => void }) {
  const [busy, setBusy] = useState<"block" | "false-positive" | null>(null);
  const [result, setResult] = useState<{ id: string; text: string; failed?: boolean; done?: boolean } | null>(null);
  const ip = alert.sourceIp;

  const line = alertLine({
    time: alert.timestamp,
    source: `${alert.sourceIp ?? "?"}:${alert.sourcePort ?? "?"}`,
    destination: `${alert.destIp ?? "?"}:${alert.destPort ?? "?"}`,
    protocol: alert.protocol,
    attack: alert.attackTypeResolved,
    severity: alert.severity,
    confidence: alert.confidence,
  });

  async function block() {
    if (!ip) return;
    setBusy("block");
    try {
      const outcome: BlockIpResult = await blockIp(ip, alert.id, alert.attackTypeResolved);
      setResult({
        id: alert.id,
        done: outcome.firewall_applied,
        text: outcome.firewall_applied
          ? `${ip} is blocked. The firewall was changed.`
          : `Recorded, but ${ip} can still connect. ${notEnforced(outcome)}`,
      });
      onAction();
    } catch (reason) {
      setResult({ id: alert.id, failed: true, text: `Could not block ${ip}. ${reason instanceof Error ? reason.message : ""}` });
    } finally {
      setBusy(null);
    }
  }

  async function falsePositive() {
    setBusy("false-positive");
    try {
      await postJson("/api/ids/actions/false-positive", {
        alertId: alert.id,
        label: alert.attackTypeResolved,
        confidence: alert.confidence,
        severity: alert.severity,
        sourceIp: alert.sourceIp,
        destinationIp: alert.destIp,
        features: alert.topFeatures,
        modelSignals: alert.modelSignals,
      });
      setResult({ id: alert.id, done: true, text: "Marked as a false positive and saved for review." });
      onAction();
    } catch (reason) {
      setResult({ id: alert.id, failed: true, text: `Could not save the feedback. ${reason instanceof Error ? reason.message : ""}` });
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="traffic-detail-body">
      <div>
        <h2>{alertName(alert)}</h2>
        <p>From {sourceOf(alert)} to {destinationOf(alert)}</p>
        <p className="soft">
          <Severity level={alert.severity} /> severity, the model is {formatPercent(asRatio(alert.confidence), 0)} sure of this verdict.
          {alert.count > 1 && ` Seen ${plural(alert.count, "time")}, first at ${formatTime(alert.firstSeen)} and last at ${formatTime(lastSeen(alert))}.`}
          {alert.count <= 1 && ` Seen at ${formatDateTime(alert.timestamp)}.`}
        </p>
        {!live && <p className="soft">This alert has left the live list. It stays here until you pick another.</p>}
      </div>

      <div className="traffic-actions">
        <button type="button" className="button button--danger" disabled={!ip || busy !== null} onClick={block}>{ip ? `Block ${ip}` : "No source address to block"}</button>
        <button type="button" className="button button--quiet" disabled={busy !== null} onClick={falsePositive}>Mark as false positive</button>
        <button type="button" className="button button--quiet" onClick={() => ask(askAbout(line))}>Ask Aegis about this</button>
      </div>
      {result?.id === alert.id && <p role={result.failed ? "alert" : "status"} className={`notice${result.failed ? " notice--danger" : result.done ? " notice--safe" : ""}`}>{result.text}</p>}

      <Why alert={alert} />
    </div>
  );
}

function Row({ index, style, data }: ListChildComponentProps<{ alerts: CorrelatedIncident[]; selected: string; select: (alert: CorrelatedIncident) => void }>) {
  const alert = data.alerts[index];
  const selected = alert.id === data.selected;
  return (
    <div style={style} role="option" aria-selected={selected} id={`alert-${index}`} className={`traffic-row${selected ? " traffic-row--selected" : ""}`} onClick={() => data.select(alert)}>
      <span className="traffic-row-name">{alertName(alert)}</span>
      <span className="soft">{formatTime(lastSeen(alert))}</span>
      <span className="soft traffic-row-route">{sourceOf(alert)} to {destinationOf(alert)}{alert.count > 1 && `, ${alert.count} times`}</span>
      <Severity level={alert.severity} />
    </div>
  );
}

interface Actions {
  id?: string;
  timestamp?: string;
  type?: string;
  ip?: string;
  attack_type?: string;
  status?: string;
}

function statusOf(record: Actions) {
  const status = String(record.status || "").toLowerCase();
  if (status === "pending" || status === "queued") return "saved for review";
  if (status.includes("dry")) return "dry run";
  if (status === "failed") return "failed";
  return "done";
}

function ActionsTaken({ version }: { version: number }) {
  const [records, setRecords] = useState<Actions[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [enforced, setEnforced] = useState<Record<string, boolean>>({});

  const load = useCallback(() => {
    getJson<{ records?: Actions[] }>("/api/ids/actions/history?limit=25")
      .then((payload) => {
        setRecords(payload.records ?? []);
        setFailed(false);
      })
      .catch(() => setFailed(true));
  }, []);

  useEffect(() => {
    load();
    const timer = window.setInterval(load, 10_000);
    return () => window.clearInterval(timer);
  }, [load, version]);

  async function enforce(record: Actions, key: string) {
    setNotes((current) => ({ ...current, [key]: "Enforcing" }));
    try {
      const outcome = await blockIp(record.ip!, record.id, record.attack_type);
      if (outcome.firewall_applied) {
        setEnforced((current) => ({ ...current, [key]: true }));
        setNotes((current) => ({ ...current, [key]: "" }));
        load();
      } else {
        setNotes((current) => ({ ...current, [key]: `Not enforced. ${notEnforced(outcome)}` }));
      }
    } catch (reason) {
      setNotes((current) => ({ ...current, [key]: `Could not enforce. ${reason instanceof Error ? reason.message : ""}` }));
    }
  }

  return (
    <section className="traffic-section panel">
      <h2>Actions taken</h2>
      {failed && <p className="notice notice--danger" role="alert">Could not load the action history. Trying again in 10 seconds.</p>}
      {!failed && !records && <p className="soft">Loading actions</p>}
      {records && records.length === 0 && <p className="soft">Nothing has been blocked or marked yet.</p>}
      {records && records.length > 0 && (
        <div className="table-scroll">
          <table className="table">
            <thead>
              <tr><th>Time</th><th>Action</th><th>Attack</th><th>Result</th></tr>
            </thead>
            <tbody>
              {records.map((record, index) => {
                const key = record.id || `action-${index}`;
                const block = record.type !== "false_positive";
                const status = enforced[key] ? "enforced" : statusOf(record);
                return (
                  <tr key={key}>
                    <td>{formatTime(record.timestamp)}</td>
                    <td>{block ? `Block ${record.ip ?? "unknown address"}` : `False positive${record.ip ? ` from ${record.ip}` : ""}`}</td>
                    <td>{attackName(record.attack_type)}</td>
                    <td>
                      {status === "dry run" ? "Recorded only" : status === "enforced" ? "Enforced" : status[0].toUpperCase() + status.slice(1)}
                      {block && record.ip && status === "dry run" && (
                        <button type="button" className="link-button traffic-enforce" onClick={() => enforce(record, key)}>Enforce</button>
                      )}
                      {notes[key] && <span className="soft"> {notes[key]}</span>}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

export default function AlertsPage() {
  const { alerts, isPaused, pausedPendingCount, togglePause, connected } = useIDSStreamContext();
  const [selectedId, setSelectedId] = useState("");
  const [actions, setActions] = useState(0);
  const [snapshot, setSnapshot] = useState<CorrelatedIncident | null>(null);
  const list = useRef<FixedSizeList>(null);
  const picked = useRef(false);
  const now = useNow(60_000);

  const live = alerts.find((alert) => alert.id === selectedId);
  const selected = live ?? snapshot;

  useEffect(() => {
    if (live) setSnapshot(live);
  }, [live]);

  useEffect(() => {
    if (!picked.current && alerts.length > 0) {
      picked.current = true;
      setSelectedId(alerts[0].id);
      setSnapshot(alerts[0]);
    }
  }, [alerts]);

  const select = useCallback((alert: CorrelatedIncident) => {
    picked.current = true;
    setSelectedId(alert.id);
    setSnapshot(alert);
  }, []);

  function onKey(event: KeyboardEvent) {
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
    event.preventDefault();
    const at = alerts.findIndex((alert) => alert.id === selectedId);
    const next = Math.max(0, Math.min(alerts.length - 1, at + (event.key === "ArrowDown" ? 1 : -1)));
    if (alerts[next]) {
      select(alerts[next]);
      list.current?.scrollToItem(next);
    }
  }

  const recent = useMemo(() => alerts.filter((alert) => now - Date.parse(lastSeen(alert)) < 5 * 60_000).length, [alerts, now]);
  const heading = alerts.length === 0 ? (connected ? "No attacks so far, still listening" : "Alerts are not arriving, the live stream is disconnected") : recent === alerts.length ? `${plural(recent, "alert")} in the last 5 minutes` : `${plural(recent, "alert")} in the last 5 minutes, ${alerts.length} in all`;
  const height = Math.min(alerts.length, 11) * ROW || ROW * 3;

  return (
    <div className="page">
      <h1>{heading}</h1>

      <div className="traffic-split">
        <section className="traffic-section panel">
          <div className="row">
            <h2>Alerts</h2>
            <button type="button" className="button button--quiet" onClick={togglePause}>
              {isPaused ? `Resume${pausedPendingCount ? `, ${pausedPendingCount} waiting` : ""}` : "Pause"}
            </button>
          </div>
          {alerts.length === 0 ? (
            <p className="soft">Attacks appear here as the models find them. Use the arrow keys to move through the list.</p>
          ) : (
            <div
              className="traffic-list"
              role="listbox"
              tabIndex={0}
              aria-label="Alerts, newest first"
              aria-activedescendant={`alert-${alerts.findIndex((alert) => alert.id === selectedId)}`}
              onKeyDown={onKey}
            >
              <FixedSizeList ref={list} height={height} width="100%" itemCount={alerts.length} itemSize={ROW} itemData={{ alerts, selected: selectedId, select }} itemKey={(index, data) => data.alerts[index].id}>
                {Row}
              </FixedSizeList>
            </div>
          )}
        </section>

        <aside className="traffic-detail panel" aria-label="Selected alert">
          {selected ? <Detail key={selected.id} alert={selected} live={!!live} onAction={() => setActions((count) => count + 1)} /> : <p className="soft">Pick an alert to see where it came from and what gives it away.</p>}
        </aside>
      </div>

      <ActionsTaken version={actions} />
    </div>
  );
}
