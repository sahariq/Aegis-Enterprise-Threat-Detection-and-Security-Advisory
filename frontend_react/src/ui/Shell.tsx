import { Suspense, useMemo } from "react";
import { Link, NavLink, Outlet } from "react-router-dom";
import { useIDSStreamContext } from "../context/IDSStreamContext";
import { AskPanel } from "../features/assistant/AskPanel";
import { ask } from "../lib/ask";
import { plural } from "../lib/format";
import { usePreferences } from "../lib/preferences";
import { Contour } from "./Contour";
import { PageBoundary } from "./PageBoundary";
import "../styles/shell.css";

const LINKS = [
  { to: "/dashboard", label: "Overview" },
  { to: "/ids", label: "Alerts" },
  { to: "/ml-detection", label: "Detections" },
  { to: "/pentest", label: "Scans" },
  { to: "/chatbot", label: "Assistant" },
  { to: "/settings", label: "Settings" },
];

function LiveBand() {
  const { trafficSeries, connected } = useIDSStreamContext();
  const attacks = useMemo(() => trafficSeries.reduce((sum, point) => sum + point.attacks, 0), [trafficSeries]);
  const flows = useMemo(() => trafficSeries.reduce((sum, point) => sum + point.packetsPerSecond, 0), [trafficSeries]);

  return (
    <Link to="/ids" className="shell-stream">
      <span className="shell-stream-label">
        {connected ? (
          <>
            {plural(flows, "flow")} just now, {attacks > 0 ? <strong>{plural(attacks, "attack")}</strong> : "no attacks"}
          </>
        ) : (
          "Live traffic is disconnected. Trying again."
        )}
      </span>
      <Contour points={trafficSeries} height={84} label="Live traffic, with attacks in red" />
    </Link>
  );
}

export function Shell() {
  usePreferences();
  return (
    <>
      <header>
        <nav className="shell-nav" aria-label="Main">
          <Link to="/dashboard" className="shell-brand">Aegis</Link>
          <div className="shell-links">
            {LINKS.map(({ to, label }) => (
              <NavLink key={to} to={to}>{label}</NavLink>
            ))}
          </div>
          <button type="button" className="button shell-ask" onClick={() => ask()}>Ask Aegis</button>
        </nav>
        <LiveBand />
      </header>
      <main>
        <PageBoundary>
          <Suspense fallback={<p className="page soft">Loading</p>}>
            <Outlet />
          </Suspense>
        </PageBoundary>
      </main>
      <AskPanel />
    </>
  );
}
