export type Severity = "critical" | "high" | "medium" | "low";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

const NAMES: Record<string, string> = {
  DDoS_SYN: "SYN flood",
  DoH_Malicious_Tunnel: "DNS tunnel",
  MITM_ARP_Kitsune: "ARP spoofing",
  SSL_Renegotiation_Attack: "SSL renegotiation",
  OS_Fingerprint_Scan: "OS fingerprint scan",
};

export const ATTACK_TYPES = Object.keys(NAMES);

const HARMLESS = new Set(["benign", "nondoh", "benign-doh", "benign_doh", "normal"]);

export function attackName(type: string | undefined): string {
  if (!type) return "Unknown";
  if (HARMLESS.has(type.toLowerCase())) return "Normal traffic";
  return NAMES[type] ?? type.replace(/_/g, " ");
}

export function toSeverity(value: string | undefined): Severity {
  const severity = value?.toLowerCase() as Severity;
  return SEVERITIES.includes(severity) ? severity : "low";
}

export function severityOfScore(cvss: number): Severity {
  if (cvss >= 9) return "critical";
  if (cvss >= 7) return "high";
  if (cvss >= 4) return "medium";
  return "low";
}
