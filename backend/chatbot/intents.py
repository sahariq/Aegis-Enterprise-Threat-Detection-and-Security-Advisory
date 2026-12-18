import re
from enum import Enum


class Intent(str, Enum):
    XAI = "xai"
    GREETING = "greeting"
    REMEDIATE = "remediate"
    IMPACT = "impact"
    NEXT_STEPS = "next_steps"
    SOURCE = "source"
    MITRE = "mitre"
    EXPLAIN = "explain"
    PENTEST = "pentest"
    FULL_ANALYSIS = "full_analysis"
    GENERAL = "general"


# The first match wins, so the order matters.
_PATTERNS = (
    (Intent.PENTEST, r"^\[pentest scan:"),
    (Intent.XAI, r"xai inspector|feature contributions|pushed toward attack|shap|packet rate|flow duration"),
    (
        Intent.GREETING,
        r"^(hi|hello|hey|howdy|greetings|good\s*(morning|afternoon|evening|day)|sup|what.?s up|how are you)",
    ),
    (Intent.REMEDIATE, r"remedi|mitigat|how.{0,10}fix|how.{0,10}stop|how.{0,10}prevent|patch|resolve|fix"),
    (Intent.IMPACT, r"sever|how.{0,10}bad|impact|risk|danger|serious|critical|urgent"),
    (Intent.NEXT_STEPS, r"next.?step|what.{0,10}do|what.{0,10}should|action|recommend|now what"),
    (Intent.SOURCE, r"who|source|attacker|where.{0,10}from|origin|which ip"),
    (Intent.MITRE, r"mitre|att&ck|technique|tactic|ttp"),
    (Intent.EXPLAIN, r"explain|what.{0,10}(is|was|does|mean|about|log|alert|tell)"),
    (Intent.PENTEST, r"scan|pentest|vulnerab|cve|nmap|nessus|openvas|rpcbind|no known vuln|completed safe"),
    (Intent.FULL_ANALYSIS, r"\t|\d+\.\d+\.\d+\.\d+:\d+"),
)


def detect_intent(text: str) -> Intent:
    text = text.lower().strip()
    return next((intent for intent, pattern in _PATTERNS if re.search(pattern, text)), Intent.GENERAL)
