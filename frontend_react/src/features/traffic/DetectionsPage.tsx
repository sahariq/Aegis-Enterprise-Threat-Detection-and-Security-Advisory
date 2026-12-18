import { useEffect, useLayoutEffect, useMemo, useRef, useState, type PointerEvent } from "react";
import { exportDetectionsAsCSV, exportDetectionsAsJSON, fetchDetectionMetrics, type Detection, type DetectionMetrics } from "../../api/detectionClient";
import { useLiveDetectionContext } from "../../context/LiveDetectionContext";
import { ATTACK_TYPES, SEVERITIES, attackName, type Severity as Level } from "../../lib/attacks";
import { ask } from "../../lib/ask";
import { formatPercent, formatTime, plural } from "../../lib/format";
import { Severity } from "../../ui/Severity";
import { asRatio, askAbout, detectionLine, detectionName, isAttack, ratio } from "./traffic";
import "./traffic.css";

const SLOT = 14;
const PAGE = 100;
const TICKS = [0, 0.9, 0.99, 0.999];
const DEEPEST = 4;

const confidenceOf = (detection: Detection) => asRatio(detection.confidence ?? detection.score);

// Verdicts crowd together near certainty, so each step up the chart is ten times less doubt.
const heightOf = (confidence: number) => Math.min(DEEPEST, -Math.log10(Math.max(1e-9, 1 - confidence))) / DEEPEST;
const topOf = (confidence: number) => `${6 + (1 - heightOf(confidence)) * 88}%`;

function Soundings({ detections }: { detections: Detection[] }) {
  const plot = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  const [pointedId, setPointedId] = useState<string | null>(null);

  useLayoutEffect(() => {
    const element = plot.current;
    if (!element) return;
    const observer = new ResizeObserver(() => setWidth(element.clientWidth));
    observer.observe(element);
    setWidth(element.clientWidth);
    return () => observer.disconnect();
  }, [detections.length > 0]);

  const shown = useMemo(() => detections.slice(-Math.max(1, Math.floor(width / SLOT))), [detections, width]);

  if (detections.length === 0) return null;
  const clocks = shown.length > 1 ? [0, Math.floor((shown.length - 1) / 2), shown.length - 1] : [0];
  const pointed = shown.find((detection) => detection.id === pointedId);
  const read = pointed ?? shown[shown.length - 1];

  function point(event: PointerEvent<HTMLDivElement>) {
    const box = event.currentTarget.getBoundingClientRect();
    const index = Math.floor(((event.clientX - box.left) / box.width) * shown.length);
    setPointedId(shown[Math.min(shown.length - 1, Math.max(0, index))].id);
  }

  return (
    <figure className="traffic-sounds">
      <figcaption className="traffic-sounds-head">
        <span>{pointed ? "" : "Latest: "}<strong>{detectionName(read)}</strong> at {formatTime(read.timestamp)}, {formatPercent(confidenceOf(read))} sure</span>
        <span className="traffic-key soft">
          <span><i className="traffic-sound traffic-sound--attack" />Attack</span>
          <span><i className="traffic-sound" />Normal traffic</span>
        </span>
      </figcaption>
      <div className="traffic-plot" ref={plot} onPointerDown={point} onPointerMove={point} onPointerLeave={() => setPointedId(null)}>
        {TICKS.map((tick) => (
          <span key={tick} className="traffic-tick soft" style={{ top: topOf(tick) }}><span>{formatPercent(tick)}</span></span>
        ))}
        {shown.map((detection, index) => (
          <i
            key={detection.id}
            className={`traffic-sound${isAttack(detection) ? " traffic-sound--attack" : ""}${detection === pointed ? " traffic-sound--pointed" : ""}`}
            style={{ left: `${((index + 0.5) / shown.length) * 100}%`, top: topOf(confidenceOf(detection)) }}
          />
        ))}
      </div>
      <div className="traffic-plot-axis soft" aria-hidden="true">
        {clocks.map((index) => (
          <span key={index} style={{ left: `clamp(2.75rem, ${((index + 0.5) / shown.length) * 100}%, calc(100% - 2.75rem))` }}>{formatTime(shown[index].timestamp)}</span>
        ))}
      </div>
    </figure>
  );
}

const CELL = (value: number, max: number) => `${Math.round(20 + 80 * Math.sqrt(value / Math.max(1, max)))}%`;

function Performance({ metrics, failed }: { metrics: DetectionMetrics | null; failed: boolean }) {
  if (failed) return <p className="soft">The model results could not be loaded. Reload the page to try again.</p>;
  if (!metrics) return <p className="soft">Loading the model results</p>;
  if (!metrics.total_predictions) return <p className="soft">The models have not judged any traffic yet.</p>;

  const matrix = metrics.confusion_matrix ?? { tp: metrics.true_positives, fp: metrics.false_positives, tn: metrics.true_negatives, fn: metrics.false_negatives };
  const max = Math.max(matrix.tp, matrix.fp, matrix.tn, matrix.fn);
  const cell = (value: number, tint: string) => ({ background: `color-mix(in srgb, var(${tint}) ${CELL(value, max)}, transparent)` });

  return (
    <>
      <p>
        Over {plural(metrics.total_predictions, "flow")}, accuracy is <strong>{ratio(metrics.accuracy)}</strong>. Precision is <strong>{ratio(metrics.precision)}</strong>, which is how often a flagged attack was real.
        Recall is <strong>{ratio(metrics.recall)}</strong>, which is how many real attacks were caught. F1, the balance of the two, is <strong>{ratio(metrics.f1_score)}</strong>.
      </p>
      <div className="traffic-matrix" role="group" aria-label="Confusion matrix">
        <span />
        <span className="soft">Really an attack</span>
        <span className="soft">Really normal</span>
        <span className="soft">Called an attack</span>
        <div style={cell(matrix.tp, "--safe-tint")}><b className="narrow">{matrix.tp.toLocaleString("en-GB")}</b>Caught attacks</div>
        <div style={cell(matrix.fp, "--caution-tint")}><b className="narrow">{matrix.fp.toLocaleString("en-GB")}</b>False alarms</div>
        <span className="soft">Called normal</span>
        <div style={cell(matrix.fn, "--danger-tint")}><b className="narrow">{matrix.fn.toLocaleString("en-GB")}</b>Missed attacks</div>
        <div style={cell(matrix.tn, "--safe-tint")}><b className="narrow">{matrix.tn.toLocaleString("en-GB")}</b>Normal traffic recognised</div>
      </div>
    </>
  );
}

export default function DetectionsPage() {
  const { detections, metrics, isConnected, isLoading, error, connect, disconnect, clearDetections, fetchBatch } = useLiveDetectionContext();
  const [localMetrics, setLocalMetrics] = useState<DetectionMetrics | null>(null);
  const [metricsFailed, setMetricsFailed] = useState(false);
  const [type, setType] = useState("all");
  const [levels, setLevels] = useState<Set<Level>>(new Set(SEVERITIES));
  const [limit, setLimit] = useState(PAGE);
  const [copied, setCopied] = useState("");

  useEffect(() => {
    fetchDetectionMetrics().then(setLocalMetrics).catch(() => setMetricsFailed(true));
    if (detections.length === 0) fetchBatch(20);
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const filtered = useMemo(
    () =>
      detections
        .filter((detection) => {
          if (type === "normal" ? isAttack(detection) : type !== "all" && detection.attack_type !== type) return false;
          return levels.has(detection.severity);
        })
        .reverse(),
    [detections, type, levels],
  );

  const attacks = detections.filter(isAttack).length;
  const heading = detections.length === 0 ? "No flows yet. Start the stream or fetch 20." : `${plural(detections.length, "flow")} checked, ${attacks === 0 ? "none of them attacks" : `${attacks.toLocaleString("en-GB")} of them attacks`}`;

  function toggle(level: Level) {
    const next = new Set(levels);
    if (next.has(level)) next.delete(level);
    else next.add(level);
    setLevels(next);
    setLimit(PAGE);
  }

  function copy(detection: Detection) {
    navigator.clipboard.writeText(detectionLine(detection)).then(() => {
      setCopied(detection.id);
      window.setTimeout(() => setCopied(""), 1500);
    });
  }

  return (
    <div className="page">
      <h1>{heading}</h1>

      <section className="traffic-section panel">
        <h2>Confidence of each verdict</h2>
        {detections.length === 0 ? <p className="soft">Nothing to chart yet.</p> : <Soundings detections={detections} />}
        <p className="soft">Each mark is one flow, newest on the right. The higher it sits, the surer the model was of its verdict. The scale is stretched near 100%, where most verdicts fall.</p>
      </section>

      <section className="traffic-section panel">
        <h2>How the models are doing</h2>
        <Performance metrics={metrics ?? localMetrics} failed={metricsFailed && !metrics} />
      </section>

      <section className="traffic-section panel">
        <h2>Detections</h2>
        <div className="traffic-controls">
          {isConnected ? (
            <button type="button" className="button button--quiet" onClick={disconnect}>Stop stream</button>
          ) : (
            <button type="button" className="button" onClick={connect}>Start stream</button>
          )}
          <button type="button" className="button button--quiet" onClick={() => fetchBatch(20)} disabled={isLoading}>{isLoading ? "Fetching" : "Fetch 20"}</button>
          <button type="button" className="button button--quiet" onClick={clearDetections} disabled={detections.length === 0}>Clear</button>
          <button type="button" className="link-button" onClick={() => exportDetectionsAsJSON(filtered)} disabled={filtered.length === 0}>Export JSON</button>
          <button type="button" className="link-button" onClick={() => exportDetectionsAsCSV(filtered)} disabled={filtered.length === 0}>Export CSV</button>
        </div>
        {error && <p className="notice notice--danger" role="alert">{error}. Start the stream to try again.</p>}
        <p className="soft" role="status">{isConnected ? "The stream is running." : "The stream is stopped."}</p>

        <div className="traffic-controls">
          <div className="field">
            <label htmlFor="filter-type">Show</label>
            <select id="filter-type" className="input" value={type} onChange={(event) => { setType(event.target.value); setLimit(PAGE); }}>
              <option value="all">All traffic</option>
              <option value="normal">Normal traffic only</option>
              {ATTACK_TYPES.map((name) => <option key={name} value={name}>{attackName(name)}</option>)}
            </select>
          </div>
          <fieldset className="traffic-levels">
            <legend>Severity</legend>
            {SEVERITIES.map((level) => (
              <label key={level}><input type="checkbox" checked={levels.has(level)} onChange={() => toggle(level)} />{level[0].toUpperCase() + level.slice(1)}</label>
            ))}
          </fieldset>
        </div>

        {filtered.length === 0 ? (
          <p className="soft">{detections.length === 0 ? "No detections yet." : "No detections match these filters. Change the filters to see more."}</p>
        ) : (
          <div className="table-scroll">
            <table className="table">
              <thead>
                <tr><th>Time</th><th>Verdict</th><th>Severity</th><th>From</th><th>To</th><th>Confidence</th><th><span className="visually-hidden">Actions</span></th></tr>
              </thead>
              <tbody>
                {filtered.slice(0, limit).map((detection) => (
                  <tr key={detection.id} className={isAttack(detection) ? "traffic-attack" : undefined}>
                    <td>{formatTime(detection.timestamp)}</td>
                    <td>{detectionName(detection)}</td>
                    <td><Severity level={detection.severity} /></td>
                    <td>{detection.src_ip}:{detection.src_port}</td>
                    <td>{detection.dst_ip}:{detection.dst_port}</td>
                    <td>{ratio(detection.confidence ?? detection.score)}</td>
                    <td className="traffic-row-actions">
                      <button type="button" className="link-button" onClick={() => copy(detection)}>{copied === detection.id ? "Copied" : "Copy line"}</button>
                      <button type="button" className="link-button" onClick={() => ask(askAbout(detectionLine(detection)))}>Ask</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {filtered.length > limit && (
          <p><button type="button" className="button button--quiet" onClick={() => setLimit(limit + PAGE)}>Show more, {filtered.length - limit} left</button></p>
        )}
      </section>
    </div>
  );
}
