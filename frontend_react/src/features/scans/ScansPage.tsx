import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useSearchParams } from "react-router-dom";
import {
  autoBlockPorts,
  explainVulnerability,
  getPentestHistory,
  runPentest,
  type PentestScan,
  type Port,
  type ScanType,
  type Vulnerability,
} from "../../api/aegisClient";
import { getJson } from "../../api/http";
import { ask } from "../../lib/ask";
import { toSeverity } from "../../lib/attacks";
import { formatDateTime, plural } from "../../lib/format";
import { Severity } from "../../ui/Severity";
import { askAbout, cvss, exposure, formatScanReport, hostsOf, riskLevel, SCAN_TYPES, typeName, worstRisk, worstVulnerability } from "./model";
import { Shoreline } from "./Shoreline";
import "./scans.css";

interface Policy {
  id: string;
  scan_id: string;
  host_ip: string;
  port: number;
  protocol: string;
  action: string;
  status: string;
  created_at: string;
}

const message = (reason: unknown) => (reason instanceof Error ? reason.message : "Something went wrong");

function Rich({ text }: { text: string }) {
  const inline = (line: string): ReactNode[] =>
    line.split(/\*\*(.+?)\*\*/g).map((part, index) => (index % 2 ? <strong key={index}>{part}</strong> : part));
  const blocks: ReactNode[] = [];
  let items: string[] = [];
  const flush = () => {
    if (items.length) blocks.push(<ul key={`l${blocks.length}`} className="scans-list">{items.map((item, i) => <li key={i}>{inline(item)}</li>)}</ul>);
    items = [];
  };
  for (const line of text.split("\n")) {
    const item = line.match(/^\s*(?:[-*]|\d+[.)])\s+(.*)$/);
    if (item) items.push(item[1]);
    else {
      flush();
      if (line.trim()) blocks.push(<p key={`p${blocks.length}`}>{inline(line)}</p>);
    }
  }
  flush();
  return <div className="scans-advice">{blocks}</div>;
}

function Vuln({ vuln, port, service }: { vuln: Vulnerability; port: Port; service: string }) {
  const [state, setState] = useState<{ loading?: boolean; text?: string; error?: string } | null>(null);
  const score = cvss(vuln);

  const explain = async () => {
    setState({ loading: true });
    try {
      const advice = await explainVulnerability({
        cve_id: vuln.id,
        service,
        version: port.version ?? "",
        cvss_score: score,
        description: vuln.description ?? "",
        known_exploited: vuln.known_exploited,
        port: port.port,
      });
      setState({ text: advice.advisory });
    } catch (reason) {
      setState({ error: message(reason) });
    }
  };

  return (
    <li className="scans-vuln">
      <div className="row">
        <strong>{vuln.id}</strong>
        <span>CVSS {score.toFixed(1)} <Severity level={toSeverity(riskLevel(score) ?? "low")} /></span>
        {vuln.known_exploited && <span className="severity severity--critical">Exploited in the wild</span>}
      </div>
      <p>{vuln.description}</p>
      {!state && <button type="button" className="link-button" onClick={explain}>Explain {vuln.id}</button>}
      {state?.loading && <p className="soft">Asking for advice</p>}
      {state?.error && (
        <p className="notice notice--danger" role="alert">
          Could not get advice. {state.error} <button type="button" className="link-button" onClick={explain}>Try again</button>
        </p>
      )}
      {state?.text && <Rich text={state.text} />}
    </li>
  );
}

function Report({ scan, onPolicies }: { scan: PentestScan; onPolicies: () => void }) {
  const [blocking, setBlocking] = useState(false);
  const [blockResult, setBlockResult] = useState("");
  const [blockError, setBlockError] = useState("");
  const worst = worstVulnerability(scan);
  const hosts = hostsOf(scan);

  const block = async () => {
    setBlocking(true);
    setBlockError("");
    setBlockResult("");
    try {
      const { policies_created } = await autoBlockPorts(scan.id);
      setBlockResult(
        policies_created === 0
          ? "No rules were created. No open port has a vulnerability serious enough to block."
          : `${plural(policies_created, "rule")} created. See firewall rules below for what each one did.`,
      );
      onPolicies();
    } catch (reason) {
      setBlockError(message(reason));
    } finally {
      setBlocking(false);
    }
  };

  const download = () => {
    const url = URL.createObjectURL(new Blob([formatScanReport(scan)], { type: "text/plain" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = `aegis-pentest-${scan.id}.txt`;
    link.click();
    URL.revokeObjectURL(url);
  };

  if (scan.status === "failed") {
    return (
      <section className="scans-report panel">
        <h2>{scan.target}</h2>
        <p className="notice notice--danger" role="alert">The scan failed. {scan.error ?? "The server gave no reason."} Start it again to retry.</p>
      </section>
    );
  }
  if (scan.status !== "completed") {
    return (
      <section className="scans-report panel">
        <h2>{scan.target}</h2>
        <p className="soft" role="status">This {typeName(scan.type)} scan is {scan.status === "pending" ? "waiting to start" : "running"}. The report appears here when it finishes.</p>
      </section>
    );
  }

  return (
    <section className="scans-report panel" aria-label={`Report for ${scan.target}`}>
      <div>
        <h2>{scan.target}</h2>
        <p className="soft">
          Finished a {typeName(scan.type)} scan on {formatDateTime(scan.completed_at)}.{" "}
          {worst ? `Worst finding is ${worst.vuln.id} on port ${worst.port.port}.` : "Nothing known was found against any open port."}
        </p>
      </div>

      <div className="row">
        {worst && <button type="button" className="button" onClick={block} disabled={blocking}>{blocking ? "Blocking" : "Block vulnerable ports"}</button>}
        <button type="button" className="button button--quiet" onClick={download}>Download report</button>
        <button type="button" className="button button--quiet" onClick={() => ask(askAbout(scan))}>Ask Aegis about this scan</button>
      </div>
      {blockResult && <p role="status">{blockResult}</p>}
      {blockError && <p className="notice notice--danger" role="alert">Could not block ports. {blockError}</p>}

      {hosts.length === 0 && <p className="soft">The scan found no hosts. The target may be offline or filtering probes.</p>}
      {hosts.map((host) => (
        <div key={host.ip} className="scans-host">
          <h3>{plural(host.ports?.length ?? 0, "open port")} on {host.ip}</h3>
          <Shoreline ports={host.ports ?? []} />
          <ul className="scans-ports">
            {[...(host.ports ?? [])].sort((a, b) => (b.risk_score ?? 0) - (a.risk_score ?? 0) || a.port - b.port).map((port) => {
              const detail = [port.product, port.version].filter(Boolean).join(" ");
              return (
                <li key={`${port.port}${port.protocol}`}>
                  <h3 className="narrow">{port.port}/{port.protocol} {port.service || "unknown service"}</h3>
                  <p className="soft">{detail || "Product and version not identified"}</p>
                  {port.vulnerabilities?.length ? (
                    <ul>
                      {port.vulnerabilities.map((vuln) => <Vuln key={vuln.id} vuln={vuln} port={port} service={port.service} />)}
                    </ul>
                  ) : (
                    <p className="soft">No known vulnerabilities.</p>
                  )}
                </li>
              );
            })}
          </ul>
        </div>
      ))}
    </section>
  );
}

function Rules({ policies, error, reload }: { policies: Policy[] | null; error: string; reload: () => void }) {
  const [problem, setProblem] = useState("");
  const remove = async (policy: Policy) => {
    setProblem("");
    try {
      await getJson(`/api/pentest/firewall/policy/${policy.id}`, { method: "DELETE" });
      reload();
    } catch (reason) {
      setProblem(`Could not remove the rule for port ${policy.port}. ${message(reason)}`);
    }
  };
  const state = (status: string) =>
    status === "applied" ? "Applied to the firewall" : status === "disabled" ? "Recorded only, the firewall is disabled" : "Recorded only, not applied (dry run)";

  return (
    <section className="scans-group panel">
      <h2>Firewall rules</h2>
      <div>
        {error && <p className="notice notice--danger" role="alert">Could not load firewall rules. {error}</p>}
        {problem && <p className="notice notice--danger" role="alert">{problem}</p>}
        {policies && policies.length === 0 && <p className="soft">No rules yet. Open a report and block vulnerable ports to create some.</p>}
        <ul className="scans-rules">
          {policies?.map((policy) => (
            <li key={policy.id}>
              <span><strong>{policy.action[0].toUpperCase() + policy.action.slice(1)} {policy.host_ip} port {policy.port}/{policy.protocol}</strong></span>
              <span className="soft">{state(policy.status)}, {formatDateTime(policy.created_at)}</span>
              <button type="button" className="link-button" onClick={() => remove(policy)}>Remove rule for port {policy.port}</button>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}

const STATUSES = ["completed", "running", "pending", "failed"];

export default function ScansPage() {
  const [params, setParams] = useSearchParams();
  const selected = params.get("scan");
  const [scans, setScans] = useState<PentestScan[] | null>(null);
  const [loadError, setLoadError] = useState("");
  const [policies, setPolicies] = useState<Policy[] | null>(null);
  const [policyError, setPolicyError] = useState("");
  const [target, setTarget] = useState("");
  const [type, setType] = useState<ScanType>("quick");
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState("");
  const [search, setSearch] = useState("");
  const [status, setStatus] = useState("all");
  const [risk, setRisk] = useState("all");
  const reportRef = useRef<HTMLDivElement>(null);

  const load = useCallback(async () => {
    try {
      const data = await getPentestHistory();
      setScans([...data].sort((a, b) => b.created_at.localeCompare(a.created_at)));
      setLoadError("");
    } catch (reason) {
      setLoadError(message(reason));
    }
  }, []);

  const loadPolicies = useCallback(async () => {
    try {
      setPolicies(await getJson<Policy[]>("/api/pentest/firewall/policies"));
      setPolicyError("");
    } catch (reason) {
      setPolicyError(message(reason));
    }
  }, []);

  useEffect(() => {
    load();
    loadPolicies();
  }, [load, loadPolicies]);

  const busy = scans?.some((scan) => scan.status === "pending" || scan.status === "running") ?? false;
  useEffect(() => {
    if (!busy) return;
    const timer = setInterval(load, 5000);
    return () => clearInterval(timer);
  }, [busy, load]);

  const open = useCallback((id: string | null) => {
    setParams(id ? { scan: id } : {}, { replace: false });
    if (id) setTimeout(() => reportRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }), 50);
  }, [setParams]);

  const start = async (event: React.FormEvent) => {
    event.preventDefault();
    setStartError("");
    if (!target.trim()) return setStartError("Enter an address or host name to scan.");
    setStarting(true);
    try {
      const { scan_id } = await runPentest(target.trim(), type);
      setTarget("");
      await load();
      open(scan_id);
    } catch (reason) {
      setStartError(message(reason));
    } finally {
      setStarting(false);
    }
  };

  const shown = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return (scans ?? []).filter((scan) => {
      const level = riskLevel(worstRisk(scan));
      return (
        (!needle || scan.target.toLowerCase().includes(needle) || scan.id.toLowerCase().includes(needle)) &&
        (status === "all" || scan.status === status) &&
        (risk === "all" || (risk === "low" ? level === "low" || (level === null && scan.status === "completed") : level === risk))
      );
    });
  }, [scans, search, status, risk]);

  const current = scans?.find((scan) => scan.id === selected);
  const headline = scans && exposure(scans);
  const about = SCAN_TYPES.find((item) => item.value === type)?.about;

  return (
    <div className="page">
      <div className="scans-top">
        <h1>{scans === null ? "Scans" : headline ?? "Scan a host to see what an attacker could reach"}</h1>

        <form className="scans-form panel" onSubmit={start}>
          <p className="scans-sentence">
            <label htmlFor="scan-target">Scan</label>
            <input id="scan-target" className="input scans-target" placeholder="address or host name" value={target} onChange={(event) => setTarget(event.target.value)} autoComplete="off" spellCheck={false} />
            <label htmlFor="scan-type">with a</label>
            <select id="scan-type" className="input" value={type} onChange={(event) => setType(event.target.value as ScanType)}>
              {SCAN_TYPES.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
            </select>
            <span>scan</span>
            <button type="submit" className="button" disabled={starting}>{starting ? "Starting" : "Start scan"}</button>
          </p>
          <p className="soft">{about}</p>
          {startError && <p className="notice notice--danger" role="alert">{startError}</p>}
        </form>
      </div>

      <section className="scans-group panel">
        <h2>All scans</h2>
        <div>
          {loadError && <p className="notice notice--danger" role="alert">Could not load scans. {loadError} <button type="button" className="link-button" onClick={load}>Try again</button></p>}
          {scans && scans.length === 0 && <p className="soft">No scans yet. Enter a target above and start one.</p>}
          {scans && scans.length > 0 && (
            <>
              <div className="scans-filters">
                <input className="input" type="search" aria-label="Search by target or scan ID" placeholder="Search target or ID" value={search} onChange={(event) => setSearch(event.target.value)} />
                <select className="input" aria-label="Filter by status" value={status} onChange={(event) => setStatus(event.target.value)}>
                  <option value="all">Any status</option>
                  {STATUSES.map((item) => <option key={item} value={item}>{item[0].toUpperCase() + item.slice(1)}</option>)}
                </select>
                <select className="input" aria-label="Filter by risk" value={risk} onChange={(event) => setRisk(event.target.value)}>
                  <option value="all">Any risk</option>
                  <option value="critical">Critical (9 and up)</option>
                  <option value="high">High (7 and up)</option>
                  <option value="medium">Medium (4 and up)</option>
                  <option value="low">Low (under 4)</option>
                </select>
              </div>
              {shown.length === 0 && <p className="soft">No scan matches. Clear the search or filters.</p>}
              <ul className="scans-history">
                {shown.map((scan) => {
                  const worst = worstRisk(scan);
                  const level = riskLevel(worst);
                  return (
                    <li key={scan.id} className="scans-row">
                      <button type="button" className={`link-button scans-name${scan.id === selected ? " scans-name--open" : ""}`} aria-current={scan.id === selected} onClick={() => open(scan.id)}>{scan.target}</button>
                      <span>{typeName(scan.type)}</span>
                      <span className="soft">{formatDateTime(scan.created_at)}</span>
                      <span>{scan.status[0].toUpperCase() + scan.status.slice(1)}</span>
                      <span>
                        {scan.status === "failed" ? <span className="soft">No result</span> : scan.status !== "completed" ? <span className="soft">None yet</span> : level ? <Fragment><Severity level={level} /> {worst?.toFixed(1)}</Fragment> : <span className="soft">Nothing known</span>}
                      </span>
                      <span>{scan.status === "completed" ? plural(hostsOf(scan).flatMap((host) => host.ports ?? []).length, "open port") : ""}</span>
                    </li>
                  );
                })}
              </ul>
            </>
          )}
        </div>
      </section>

      <div ref={reportRef}>
        {selected && scans && !current && <p className="notice" role="alert">Scan {selected} was not found. It may have been removed.</p>}
        {current && <Report key={current.id} scan={current} onPolicies={loadPolicies} />}
      </div>

      <Rules policies={policies} error={policyError} reload={loadPolicies} />
    </div>
  );
}
