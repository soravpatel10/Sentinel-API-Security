"""Defensive request-pattern detection for the Sentinel MVP."""
from dataclasses import dataclass
import re
from urllib.parse import unquote

@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    severity: str
    description: str

_RULES = [
    ("SQLI-001", "SQL Injection", "high",
     re.compile(r"(?i)(union\s+select|select\s+.+\s+from|or\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|--\s|;\s*drop\s+table)")),
    ("XSS-001", "Cross-Site Scripting", "high",
     re.compile(r"(?i)(<\s*script\b|javascript\s*:|onerror\s*=|onload\s*=)")),
    ("TRAV-001", "Path Traversal", "medium",
     re.compile(r"(?i)(\.\./|%2e%2e%2f|%252e%252e)")),
]

def inspect_text(value: str) -> list[Finding]:
    decoded = unquote(value or "")
    findings: list[Finding] = []
    for rule_id, category, severity, pattern in _RULES:
        if pattern.search(value or "") or pattern.search(decoded):
            findings.append(Finding(
                rule_id=rule_id,
                category=category,
                severity=severity,
                description=f"Request matched the {category} detection rule."
            ))
    return findings

def inspect_request(path: str, query: str, body: str, user_agent: str) -> list[Finding]:
    findings = inspect_text(" ".join([path or "", query or "", body or ""]))
    if user_agent and re.search(r"(?i)(sqlmap|nikto|masscan)", user_agent):
        findings.append(Finding(
            rule_id="UA-001",
            category="Suspicious User Agent",
            severity="medium",
            description="Request used a commonly associated scanning user agent."
        ))
    return findings
