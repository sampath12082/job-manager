"""Shared test helpers. Nothing here talks to a real service."""
import json
import sqlite3
import tempfile
from pathlib import Path

from jobmgr.schema_check import compare

ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = ROOT / "policy" / "policy.v1.json"
CONTRACT_PATH = ROOT / "policy" / "schemas" / "applications.v1.json"
LIVE_CAPTURE_PATH = ROOT / "tests" / "fixtures" / "live_capture_applications_headers.json"


def load_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def expected_headers():
    return load_json(CONTRACT_PATH)["headers"]


def live_capture():
    return load_json(LIVE_CAPTURE_PATH)


def live_schema_report(now_capture="2026-11-29 19:20"):
    cap = live_capture()
    return compare(cap["headers"], expected_headers(), captured_at=now_capture, source=cap["source"])


def sqlite_connector(tmpdir):
    path = str(Path(tmpdir) / "jobmgr.sqlite3")
    return lambda: sqlite3.connect(path, timeout=10)


def temp_dir():
    return tempfile.TemporaryDirectory()


REQUIRED_TEST_POLICY_KEYS = ("policy_version", "authorization", "ledger", "side_effect_actions", "outreach", "caps",
                             "applications", "evidence_kinds", "scoring", "quality_gates",
                             "allowed_actions", "forbidden_actions")


def load_policy_file_for_tests(path):
    """TEST ONLY. Reads an arbitrary policy file with no location, pin or schema checks.

    Production code must never call this. Decisions use jobmgr.policy_source.load_protected_policy().
    """
    policy = json.loads(Path(path).read_text(encoding="utf-8"))
    for key in REQUIRED_TEST_POLICY_KEYS:
        if key not in policy:
            raise ValueError(f"policy missing key: {key}")
    return policy
