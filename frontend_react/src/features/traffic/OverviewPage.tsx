import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { getPentestHistory, runPentest, type PentestScan } from "../../api/aegisClient";
import { fetchDetectionMetrics, fetchLiveDetections, type Detection, type DetectionMetrics } from "../../api/detectionClient";
import { useLiveDetectionContext } from "../../context/LiveDetectionContext";
import { ATTACK_TYPES, attackName } from "../../lib/attacks";
import { formatTime, plural } from "../../lib/format";
import { isAttack, ratio, timeOf, useNow } from "./traffic";
import "./traffic.css";

const WINDOW = 5 * 60_000;
const SHORTEST = 60_000;
const STEPS = 4;

interface Lane {
  key: string;
  name: string;
  attack: boolean;
  marks: number[];
}

const article = (name: string) => (/^([AEIOU]|SSL|SQL)/.test(name) ? "an" : "a");
const manyOf = (name: string) => (name.endsWith("ing") ? name : `${name}s`);

function headline(lanes: Lane[], waiting: boolean) {
  if (waiting) return "Listening for traffic";
  const attacks = lanes.filter((lane) => lane.attack && lane.marks.length > 0).sort((a, b) => b.marks.length - a.marks.length);
  const total = attacks.reduce((sum, lane) => sum + lane.marks.length, 0);
  if (total === 0) {
    const normal = lanes.find((lane) => !lane.attack)?.marks.length ?? 0;
    return normal ? `No attacks in the last 5 minutes, ${plural(normal, "flow")} looked normal` : "No attacks in the last 5 minutes";
  }
  const top = attacks[0].name;
  if (total === 1) return `1 attack in the last 5 minutes, ${article(top)} ${top}`;
  const tail = attacks.length === 1 ? `all ${manyOf(top)}` : `mostly ${manyOf(top)}`;
  return `${plural(total, "attack")} in the last 5 minutes, ${tail}`;
}

function Lanes({ lanes, now }: { lanes: Lane[]; now: number }) {
  const oldest = Math.min(now, ...lanes.flatMap((lane) => lane.marks));
  const span = Math.min(WINDOW, Math.max(SHORTEST, now - oldest));
  const position = (time: number) => `${((time - (now - span)) / span) * 100}%`;
  return (
    <figure className="traffic-lanes" aria-label="Detections in the last 5 minutes, one lane for each kind of traffic">
      {lanes.map((lane) => (
        <div key={lane.key} className="traffic-lane">
          <span className="traffic-lane-name">
            {lane.name}
            <span className={`traffic-lane-count narrow${lane.marks.length === 0 ? " soft" : ""}`}>{lane.marks.length}</span>
          </span>
          <div className="traffic-track">
            {lane.marks.map((time, index) => (
              <span key={index} className={`traffic-mark${lane.attack ? " traffic-mark--attack" : ""}`} style={{ left: position(time) }} />
            ))}
          </div>
        </div>
      ))}
      <div className="traffic-lane traffic-axis" aria-hidden="true">
        <span />
        <div className="traffic-track">
          {Array.from({ length: STEPS + 1 }, (_, step) => (
            <span key={step} className={`traffic-clock traffic-clock--${step === 0 ? "first" : step === STEPS ? "last" : "mid"}`} style={{ left: `${(step / STEPS) * 100}%` }}>
              {step === STEPS ? "Now" : formatTime(now - span + (step / STEPS) * span)}
            </span>
          ))}
        </div>
      </div>
    </figure>
  );
}

function modelSentence(metrics: DetectionMetrics | null, failed: boolean) {
  if (failed) return "The model results could not be loaded. Reload the page to try again.";
  if (!metrics) return "Checking how the models are doing";
  if (!metrics.total_predictions) return "The models have not judged any traffic yet, so there are no results to report.";
  return `Across ${plural(metrics.total_predictions, "flow")}, the models were right ${ratio(metrics.accuracy)} of the time and caught ${ratio(metrics.recall)} of the attacks. When they flagged an attack, it was real ${ratio(metrics.precision)} of the time.`;
}

const STATUS = { pending: "Waiting", running: "Running", completed: "Finished", failed: "Failed" };

function worstFinding(scan: PentestScan) {
  let worst: { id: string; score: number } | null = null;
  for (const host of scan.result?.hosts ?? []) {
    for (const port of host.ports ?? []) {
      for (const vulnerability of port.vulnerabilities ?? []) {
        const score = vulnerability.cvss_v3_score ?? vulnerability.severity_score;
        if (!worst || score > worst.score) worst = { id: vulnerability.id, score };
      }
    }
  }
  return worst;
}

const openPorts = (scan: PentestScan) => (scan.result?.hosts ?? []).reduce((sum, host) => sum + (host.ports?.length ?? 0), 0);

function Scans() {
  const [scans, setScans] = useState<PentestScan[] | null>(null);
  const [error, setError] = useState("");
  const [target, setTarget] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);

  const load = () =>
    getPentestHistory()
      .then((history) => {
        setScans([...history].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at)).slice(0, 5));
        setError("");
      })
      .catch((reason) => setError(reason.message));

  const unfinished = scans?.some((scan) => scan.status === "pending" || scan.status === "running") ?? true;

  useEffect(() => {
    load();
    if (!unfinished) return;
    const timer = window.setInterval(load, 5_000);
    return () => window.clearInterval(timer);
  }, [unfinished]);

  async function start(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setMessage("");
    try {
      await runPentest(target.trim(), "quick");
      setMessage(`Quick scan of ${target.trim()} started. It will show here when it finishes.`);
      setTarget("");
      load();
    } catch (reason) {
      setMessage(`The scan did not start. ${reason instanceof Error ? reason.message : ""}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="traffic-section panel">
      <h2>Latest scans</h2>
      {error && <p className="notice notice--danger" role="alert">Could not load scans. {error}</p>}
      {!error && !scans && <p className="soft">Loading scans</p>}
      {scans && scans.length === 0 && <p className="soft">No scans yet. Start a quick scan below.</p>}
      {scans && scans.length > 0 && (
        <div className="table-scroll">
          <table className="table">
            <thead>
              <tr><th>Target</th><th>Status</th><th>Worst finding</th><th>Open ports</th><th><span className="visually-hidden">Details</span></th></tr>
            </thead>
            <tbody>
              {scans.map((scan) => {
                const worst = worstFinding(scan);
                return (
                  <tr key={scan.id}>
                    <td>{scan.target}</td>
                    <td>{STATUS[scan.status] ?? scan.status}</td>
                    <td>{scan.result ? (worst ? `${worst.id}, CVSS ${worst.score.toFixed(1)}` : "None found") : "Not known yet"}</td>
                    <td>{scan.result ? openPorts(scan) : "Not known yet"}</td>
                    <td><Link to="/pentest">Open in Scans</Link></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <form className="traffic-scan-form" onSubmit={start}>
        <div className="field">
          <label htmlFor="quick-target">Quick scan a target</label>
          <input id="quick-target" className="input" value={target} onChange={(event) => setTarget(event.target.value)} placeholder="192.168.1.10 or example.com" required />
        </div>
        <button type="submit" className="button" disabled={busy || !target.trim()}>{busy ? "Starting" : "Start quick scan"}</button>
      </form>
      {message && <p role="status">{message}</p>}
    </section>
  );
}

export default function OverviewPage() {
  const { detections, metrics, isConnected, connect } = useLiveDetectionContext();
  const [fetched, setFetched] = useState<Detection[] | null>(null);
  const [localMetrics, setLocalMetrics] = useState<DetectionMetrics | null>(null);
  const [metricsFailed, setMetricsFailed] = useState(false);
  const connected = useRef(isConnected);
  const now = useNow(10_000);
  connected.current = isConnected;

  useEffect(() => {
    const timer = window.setTimeout(() => {
      if (!connected.current) connect();
    }, 1000);
    return () => window.clearTimeout(timer);
  }, [connect]);

  useEffect(() => {
    fetchLiveDetections(20).then((response) => setFetched(response.detections)).catch(() => setFetched([]));
    fetchDetectionMetrics().then(setLocalMetrics).catch(() => setMetricsFailed(true));
  }, []);

  const lanes = useMemo(() => {
    const merged = new Map<string, Detection>();
    if (detections.length < 20) fetched?.forEach((detection) => merged.set(detection.id, detection));
    detections.forEach((detection) => merged.set(detection.id, detection));
    const found = new Map<string, Lane>([["normal", { key: "normal", name: "Normal traffic", attack: false, marks: [] }]]);
    ATTACK_TYPES.forEach((type) => found.set(type, { key: type, name: attackName(type), attack: true, marks: [] }));
    for (const detection of merged.values()) {
      const time = timeOf(detection);
      if (!(time >= now - WINDOW && time <= now + 60_000)) continue;
      const key = isAttack(detection) ? detection.attack_type : "normal";
      if (!found.has(key)) found.set(key, { key, name: attackName(key), attack: true, marks: [] });
      found.get(key)!.marks.push(Math.min(time, now));
    }
    const all = [...found.values()];
    return [...all.filter((lane) => lane.attack).sort((a, b) => b.marks.length - a.marks.length), ...all.filter((lane) => !lane.attack)];
  }, [detections, fetched, now]);

  const waiting = detections.length === 0 && fetched === null;

  return (
    <div className="page">
      <h1>{headline(lanes, waiting)}</h1>

      <section className="traffic-section panel">
        <h2>Traffic lanes</h2>
        <Lanes lanes={lanes} now={now} />
        <p className="soft">Each mark is one detection. Red marks are attacks, green marks are normal traffic.{!isConnected && " The live stream is not connected, so new detections are not arriving."}</p>
      </section>

      <div className="traffic-pair">
      <section className="traffic-section panel">
        <h2>How the models are doing</h2>
        <p>{modelSentence(metrics ?? localMetrics, metricsFailed && !metrics)}</p>
        <p><Link to="/ml-detection">See the detections and the full results</Link></p>
      </section>

      <Scans />
      </div>
    </div>
  );
}
