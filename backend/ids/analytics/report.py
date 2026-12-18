from collections import Counter, defaultdict
from datetime import datetime, timedelta
from statistics import mean
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")
_BUCKET_MINUTES = ((15, 1), (60, 5), (1440, 15))


def _percentage(count: int, total: int) -> float:
    return round(count / total * 100, 1) if total else 0.0


class AnalyticsReport:
    def __init__(self, alerts: list[dict[str, Any]], start: datetime, end: datetime):
        self._alerts = alerts
        self._start = start
        self._end = end
        self._minutes = int((end - start).total_seconds() / 60)

    def full(self) -> dict[str, Any]:
        return {
            "time_range": {
                "from": self._start.isoformat(),
                "to": self._end.isoformat(),
                "duration_minutes": self._minutes,
            },
            "summary": self.summary(),
            "timeline": self.timeline(),
            "attack_types": self.attack_types(),
            "severity_breakdown": self.severity_breakdown(),
            "top_talkers": self.top_talkers(),
        }

    def summary(self) -> dict[str, Any]:
        severities = Counter(alert["severity"] for alert in self._alerts)
        urgent = severities["critical"] + severities["high"]
        confidences = [alert["confidence"] for alert in self._alerts if isinstance(alert["confidence"], (int, float))]
        return {
            "total_alerts": len(self._alerts),
            "detection_rate": _percentage(urgent + severities["medium"], len(self._alerts)),
            "high_critical_count": urgent,
            "unique_sources": len({alert["source_ip"] for alert in self._alerts}),
            "avg_confidence": round(mean(confidences), 2) if confidences else 0.0,
        }

    def timeline(self) -> list[dict[str, Any]]:
        step = next((size for limit, size in _BUCKET_MINUTES if self._minutes <= limit), 60)

        def bucket(moment: datetime) -> datetime:
            return moment.replace(minute=moment.minute // step * step, second=0, microsecond=0)

        counts: defaultdict[datetime, Counter] = defaultdict(Counter)
        for alert in self._alerts:
            severity = alert["severity"] if alert["severity"] in SEVERITIES else "info"
            counts[bucket(alert["timestamp"])][severity] += 1

        timeline = []
        moment = bucket(self._start)
        while moment <= self._end:
            timeline.append(
                {"timestamp": moment.isoformat(), **{severity: counts[moment][severity] for severity in SEVERITIES}}
            )
            moment += timedelta(minutes=step)
        return timeline

    def attack_types(self) -> list[dict[str, Any]]:
        counts = Counter(alert["attack_type"] for alert in self._alerts)
        return [
            {"type": name, "count": count, "percentage": _percentage(count, len(self._alerts))}
            for name, count in counts.most_common()
        ]

    def severity_breakdown(self) -> list[dict[str, Any]]:
        counts = Counter(alert["severity"] for alert in self._alerts)
        return [
            {"severity": name, "count": counts[name], "percentage": _percentage(counts[name], len(self._alerts))}
            for name in SEVERITIES
        ]

    def top_talkers(self, limit: int = 10) -> list[dict[str, Any]]:
        severities: defaultdict[str, Counter] = defaultdict(Counter)
        last_seen: dict[str, datetime] = {}
        for alert in self._alerts:
            severities[alert["source_ip"]][alert["severity"]] += 1
            last_seen[alert["source_ip"]] = alert["timestamp"]
        busiest = sorted(severities.items(), key=lambda item: item[1].total(), reverse=True)[:limit]
        return [
            {
                "ip": ip,
                "count": counts.total(),
                "last_seen": last_seen[ip].isoformat(),
                "threat_score": min(100, int((200 * counts["critical"] + 100 * counts["high"]) / counts.total())),
            }
            for ip, counts in busiest
        ]
