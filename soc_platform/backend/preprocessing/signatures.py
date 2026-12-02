"""Attack signatures used when converting uploaded web-server access logs into
application events (the live target app applies its own equivalent checks)."""
import re

SIGNATURES = {
    "sql_injection": (re.compile(r"(union.{0,20}select|\bor\b\s*['\"]?\d+['\"]?\s*=\s*['\"]?\d+|'\s*or\s*'|%27\s*or|information_schema|sleep\(|;\s*drop\s+table)", re.I), "high"),
    "xss": (re.compile(r"(<\s*script|%3cscript|javascript:|onerror\s*=|document\.cookie)", re.I), "medium"),
    "path_traversal": (re.compile(r"(\.\./|\.\.%2f|%2e%2e%2f|%2e%2e/|/etc/passwd|win\.ini)", re.I), "high"),
    "command_injection": (re.compile(r"(;\s*(cat|ls|wget|curl|nc|bash)\b|%3b\s*(cat|ls)|\|\s*(cat|nc|bash)\b|\$\(|`)", re.I), "high"),
}


def scan(text: str) -> list[tuple[str, str]]:
    return [(name, sev) for name, (rx, sev) in SIGNATURES.items() if rx.search(text or "")]
