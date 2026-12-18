import { toSeverity } from "../lib/attacks";

const LABELS = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };

export function Severity({ level }: { level: string | undefined }) {
  const severity = toSeverity(level);
  return <span className={`severity severity--${severity}`}>{LABELS[severity]}</span>;
}
