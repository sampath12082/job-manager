"""Gate-owned usage counts for caps. The caller never supplies these numbers.

Each allowed decision reserves its usage in the same SQLite transaction that read the counts, so two
concurrent requests cannot both pass a cap. A reservation is kept even if the action later fails: the
gate cannot see the outcome, so counting it is the conservative choice.

Days use Asia/Kolkata (UTC+05:30), the owner's local day.

Pending invitations are monotone here: a reserved invitation stays pending until a close path exists. That
is safe (it can only block more invitations) but means the pending ceiling eventually binds for good. Close
handling is not built yet.
"""
from __future__ import annotations

import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from typing import Callable

from .contracts import ActionContext
from .policy_gate import Decision

LOCAL_TZ = timezone(timedelta(hours=5, minutes=30))
USAGE_KEYS = ("invitations", "pending_invitations", "messages", "applications")

# action_type -> the counters it reserves when the gate allows it
_RESERVES = {
    "send_invitation": ("invitations", "pending_invitations"),
    "send_message": ("messages",),
    "apply": ("applications",),
}


def local_day(now: int) -> str:
    return datetime.fromtimestamp(now, LOCAL_TZ).strftime("%Y-%m-%d")


class UsageLedger:
    def __init__(self, path: str):
        self._lock = threading.RLock()
        self._db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)  # explicit transactions
        self._db.execute("CREATE TABLE IF NOT EXISTS daily_usage (day TEXT NOT NULL, kind TEXT NOT NULL, "
                         "n INTEGER NOT NULL, PRIMARY KEY (day, kind))")
        self._db.execute("CREATE TABLE IF NOT EXISTS pending_usage (kind TEXT PRIMARY KEY, n INTEGER NOT NULL)")

    def close(self) -> None:
        self._db.close()

    def _read(self, day: str) -> dict:
        usage = {k: 0 for k in USAGE_KEYS}
        for kind, n in self._db.execute("SELECT kind, n FROM daily_usage WHERE day = ?", (day,)):
            if kind in usage:
                usage[kind] = n
        for kind, n in self._db.execute("SELECT kind, n FROM pending_usage"):
            if kind == "pending_invitations":
                usage[kind] = n
        return usage

    def _reserve(self, day: str, action_type: str) -> None:
        for kind in _RESERVES.get(action_type, ()):
            if kind == "pending_invitations":
                self._db.execute("INSERT INTO pending_usage (kind, n) VALUES (?, 1) "
                                 "ON CONFLICT(kind) DO UPDATE SET n = n + 1", (kind,))
            else:
                self._db.execute("INSERT INTO daily_usage (day, kind, n) VALUES (?, ?, 1) "
                                 "ON CONFLICT(day, kind) DO UPDATE SET n = n + 1", (day, kind))

    def decide_and_reserve(self, ctx: ActionContext, now: int,
                           decide: Callable[[dict], Decision]) -> Decision:
        """Read counts, decide, and reserve on allow, all in one IMMEDIATE transaction."""
        with self._lock:
            return self._decide_and_reserve(ctx, now, decide)

    def _decide_and_reserve(self, ctx: ActionContext, now: int,
                            decide: Callable[[dict], Decision]) -> Decision:
        day = local_day(now)
        self._db.execute("BEGIN IMMEDIATE")
        try:
            usage = self._read(day)
            decision = decide(usage)
            if decision.allowed:
                self._reserve(day, ctx.action_type)
            self._db.execute("COMMIT")
            return decision
        except BaseException:
            self._db.execute("ROLLBACK")
            raise

    def snapshot(self, now: int) -> dict:
        """Read-only view for tests and for the owner."""
        with self._lock:
            return self._read(local_day(now))
