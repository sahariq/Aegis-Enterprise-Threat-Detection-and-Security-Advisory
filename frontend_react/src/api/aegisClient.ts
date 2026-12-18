import { ApiError, getJson, postJson } from "./http";

export interface HealthStatus {
  status: string;
  service: string;
  mode: string;
  alerts_loaded: number;
}

export function checkHealth(): Promise<HealthStatus> {
  return getJson("/api/health");
}

export type ScanType = "quick" | "full" | "service" | "stealth";

export interface Vulnerability {
  id: string;
  severity_score: number;
  cvss_v3_score?: number;
  known_exploited: boolean;
  description: string;
}

export interface Port {
  port: number;
  protocol: string;
  service: string;
  product?: string;
  version?: string;
  vulnerabilities?: Vulnerability[];
  risk_score?: number;
  vuln_count?: number;
}

export interface Host {
  ip: string;
  status: string;
  ports: Port[];
}

export interface PentestScan {
  id: string;
  target: string;
  type: ScanType;
  status: "pending" | "running" | "completed" | "failed";
  created_at: string;
  completed_at?: string;
  result?: { hosts: Host[] };
  error?: string;
}

export interface VulnerabilityQuestion {
  cve_id: string;
  service: string;
  version: string;
  cvss_score: number;
  description: string;
  known_exploited: boolean;
  port: number;
}

export interface VulnerabilityAdvice {
  cve_id: string;
  advisory: string;
  severity: string;
  known_exploited: boolean;
}

export function runPentest(
  target: string,
  scanType: ScanType = "quick"
): Promise<{ scan_id: string; status: string }> {
  return postJson("/api/pentest/scan", { target, scan_type: scanType });
}

export function getPentestHistory(): Promise<PentestScan[]> {
  return getJson("/api/pentest/history");
}

export function explainVulnerability(question: VulnerabilityQuestion): Promise<VulnerabilityAdvice> {
  return postJson("/api/pentest/advisor/explain", question);
}

export function autoBlockPorts(scanId: string): Promise<{ scan_id: string; policies_created: number }> {
  return postJson(`/api/pentest/firewall/auto-block/${scanId}`);
}

export interface ChatMessage {
  id: string;
  session_id: string;
  role: "user" | "assistant";
  content: string;
  timestamp: string;
  metadata: Record<string, any>;
}

export interface ChatSession {
  id: string;
  user_context: Record<string, any>;
  created_at: string;
  messages: ChatMessage[];
}

export interface AdvisoryResponse {
  answer: string;
  confidence: number;
  threat_level: string;
  references: string[];
  recommended_actions: string[];
}

export function createChatSession(context?: Record<string, any>): Promise<ChatSession> {
  return postJson("/api/chatbot/sessions", context ?? {});
}

export async function sendChatMessage(sessionId: string, query: string): Promise<AdvisoryResponse> {
  const ask = (id: string) => postJson<AdvisoryResponse>("/api/chatbot/query", { session_id: id, query });
  try {
    return await ask(sessionId);
  } catch (error) {
    if (!(error instanceof ApiError) || error.status !== 404) throw error;
  }
  // The server forgets sessions when it restarts. The chat windows read the new ID from here.
  const session = await createChatSession();
  (window as any).__aegis_new_session_id = session.id;
  return ask(session.id);
}

export interface BlockIpResult {
  message: string;
  blocked_ips_count: number;
  firewall_applied: boolean;
}

export function blockIp(ip: string, alertId?: string, attackType?: string): Promise<BlockIpResult> {
  return postJson("/api/ids/actions/block-ip", { ip, alertId, attackType });
}
