"""Compare a live header capture with the expected schema contract.

A capture records what was read, when, and from where. A check is only as good as its
capture: a stale or missing capture is treated as drift (fail closed).
"""
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import List, Optional
import json
from pathlib import Path

MAX_CAPTURE_AGE = timedelta(hours=12)


@dataclass(frozen=True)
class SchemaReport:
    status: str                      # "match" or "drift"
    diagnostics: List[str] = field(default_factory=list)
    captured_at: Optional[str] = None
    source: Optional[str] = None


def load_contract(path: Path) -> dict:
    contract = json.loads(Path(path).read_text(encoding="utf-8"))
    if not contract.get("headers"):
        raise ValueError("contract has no headers")
    return contract


def compare(captured_headers: list, expected_headers: list, captured_at: str = None,
            source: str = None) -> SchemaReport:
    if not captured_headers:
        return SchemaReport("drift", ["live header row is empty or unreadable"], captured_at, source)
    diags = []
    if len(captured_headers) != len(expected_headers):
        diags.append(f"column count {len(captured_headers)} != expected {len(expected_headers)}")
    expected_set, captured_set = set(expected_headers), set(captured_headers)
    for h in expected_headers:
        if h not in captured_set:
            diags.append(f"missing column: '{h}'")
    for h in captured_headers:
        if h not in expected_set:
            diags.append(f"unexpected column: '{h}'")
    for i, (got, want) in enumerate(zip(captured_headers, expected_headers)):
        if got != want and got in expected_set and want in captured_set:
            diags.append(f"column {i + 1} is '{got}', expected '{want}' (order changed)")
            break
    status = "match" if not diags and captured_headers == expected_headers else "drift"
    if status == "drift" and not diags:
        diags.append("header order differs from contract")
    return SchemaReport(status, diags, captured_at, source)


def attestation_ok(report: SchemaReport, now_iso: str) -> Optional[str]:
    """Return None if the report can support writes now, otherwise the reason it cannot."""
    if report.status != "match":
        return "schema drift: " + "; ".join(report.diagnostics)
    if not report.captured_at or not now_iso:
        return "schema capture time missing (fail closed)"
    captured = datetime.strptime(report.captured_at[:16], "%Y-%m-%d %H:%M")
    now = datetime.strptime(now_iso[:16], "%Y-%m-%d %H:%M")
    if now - captured > MAX_CAPTURE_AGE or captured > now + timedelta(minutes=5):
        return f"schema capture from {report.captured_at} is stale or in the future; re-read the live sheet"
    return None
