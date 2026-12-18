import { useEffect, useState } from "react";
import { checkHealth, type HealthStatus } from "../../api/aegisClient";
import { getJson } from "../../api/http";
import { useAuth } from "../../context/AuthContext";
import { attackName } from "../../lib/attacks";
import { formatDateTime } from "../../lib/format";
import { setPreferences, usePreferences, type Theme } from "../../lib/preferences";
import "./account.css";

interface SystemStatus {
  models: { name: string; attacks: string[]; status: string }[];
}

const THEMES: { value: Theme; label: string }[] = [
  { value: "auto", label: "Match this device" },
  { value: "day", label: "Day" },
  { value: "night", label: "Night" },
];

const MODES: Record<string, string> = {
  static: "Sample alerts",
  demo: "Simulated alerts",
  live: "Live alerts",
};

const MODELS: Record<string, string> = { Syn: "SYN flood", doh: "DNS over HTTPS", kitsune: "Kitsune" };

const CLASSES: Record<string, string> = {
  "Malicious-DoH": "DNS tunnel",
  ARP_MitM: "ARP spoofing",
  OS_Scan: "OS fingerprint scan",
  SSL_Renegotiation: "SSL renegotiation",
};

const className = (name: string) => CLASSES[name] ?? attackName(name);

const TIME_ZONES = Intl.supportedValuesOf("timeZone");

function System() {
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [system, setSystem] = useState<SystemStatus | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    Promise.all([checkHealth(), getJson<SystemStatus>("/api/system/status")])
      .then(([healthStatus, systemStatus]) => {
        setHealth(healthStatus);
        setSystem(systemStatus);
      })
      .catch((reason) => setError(reason.message));
  }, []);

  if (error) return <p className="notice notice--danger" role="alert">Could not read the server status. {error}</p>;
  if (!health || !system) return <p className="soft">Checking the server</p>;

  return (
    <>
      <dl className="facts">
        <dt>Server</dt>
        <dd>{health.status === "ok" ? "Running" : health.status}</dd>
        <dt>Alert source</dt>
        <dd>{MODES[health.mode] ?? health.mode}</dd>
      </dl>
      <div className="table-scroll">
        <table className="table">
          <thead>
            <tr><th>Detection model</th><th>Recognises</th></tr>
          </thead>
          <tbody>
            {system.models.map((model) => (
              <tr key={model.name}>
                <td>{MODELS[model.name] ?? model.name}</td>
                <td>{[...new Set(model.attacks.map(className))].join(", ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="soft">The alert source is chosen on the server with MODE in the .env file.</p>
    </>
  );
}

export default function SettingsPage() {
  const { user, logout } = useAuth();
  const { theme, timeZone, hour12 } = usePreferences();

  return (
    <div className="page">
      <h1>Settings</h1>

      <section className="settings-group">
        <h2>Display</h2>
        <div>
          <fieldset className="choices">
            <legend>Colours</legend>
            {THEMES.map(({ value, label }) => (
              <label key={value}>
                <input type="radio" name="theme" checked={theme === value} onChange={() => setPreferences({ theme: value })} />
                {label}
              </label>
            ))}
          </fieldset>
          <fieldset className="choices">
            <legend>Clock</legend>
            <label><input type="radio" name="clock" checked={hour12} onChange={() => setPreferences({ hour12: true })} />12 hour</label>
            <label><input type="radio" name="clock" checked={!hour12} onChange={() => setPreferences({ hour12: false })} />24 hour</label>
          </fieldset>
          <div className="field">
            <label htmlFor="time-zone">Time zone</label>
            <select id="time-zone" className="input" value={timeZone} onChange={(event) => setPreferences({ timeZone: event.target.value })}>
              {[...new Set([timeZone, "UTC", ...TIME_ZONES])].map((zone) => (
                <option key={zone} value={zone}>{zone.replace(/_/g, " ")}</option>
              ))}
            </select>
            <span className="soft">Times will look like {formatDateTime(new Date())}</span>
          </div>
          <p className="soft">Saved in this browser as you change them.</p>
        </div>
      </section>

      <section className="settings-group">
        <h2>Account</h2>
        <div>
          <dl className="facts">
            <dt>Name</dt>
            <dd>{user?.name}</dd>
            <dt>Email</dt>
            <dd>{user?.email}</dd>
          </dl>
          <button type="button" className="button button--quiet" onClick={logout}>Log out</button>
        </div>
      </section>

      <section className="settings-group">
        <h2>System</h2>
        <div><System /></div>
      </section>
    </div>
  );
}
