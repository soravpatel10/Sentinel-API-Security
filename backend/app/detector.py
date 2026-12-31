"""Defensive request-pattern detection."""
from dataclasses import dataclass
import re
from urllib.parse import unquote
from app.store import get_policies

@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    severity: str
    description: str

RULES = [
    ("SQLI-001", "SQL Injection", "high", re.compile(r"(?i)(union\s+select|select\s+.+\s+from|or\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|--\s|;\s*drop\s+table)")),
    ("XSS-001", "Cross-Site Scripting", "high", re.compile(r"(?i)(<\s*script\b|javascript\s*:|onerror\s*=|onload\s*=)")),
    ("TRAV-001", "Path Traversal", "medium", re.compile(r"(?i)(\.\./|%2e%2e%2f|%252e%252e)")),
]

def inspect_request(path: str, query: str, body: str, user_agent: str):
    enabled = {p['id'] for p in get_policies() if p['enabled']}
    text = " ".join([path or "", query or "", body or ""])
    decoded = unquote(text)
    findings=[]
    for rule_id, category, severity, pattern in RULES:
        if rule_id in enabled and (pattern.search(text) or pattern.search(decoded)):
            findings.append(Finding(rule_id, category, severity, f"Request matched the {category} detection rule."))
    if "UA-001" in enabled and user_agent and re.search(r"(?i)(sqlmap|nikto|masscan)", user_agent):
        findings.append(Finding("UA-001", "Suspicious User Agent", "medium", "Request used a commonly associated scanning user agent."))
    return findings
