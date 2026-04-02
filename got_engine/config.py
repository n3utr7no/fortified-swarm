"""
GoT Engine — Configuration Constants.

All tunable parameters for the Graph-of-Thought state machine.
"""

from __future__ import annotations

# ── Retry Budget ──────────────────────────────────────────
MAX_RETRIES: int = 3

# ── Status Sentinels ──────────────────────────────────────
STATUS_PENDING: str = "PENDING"
STATUS_SUCCESS: str = "SUCCESS"
STATUS_FAILED_MAX_RETRIES: str = "FAILED_MAX_RETRIES"

# ── Node Names (used as graph node IDs) ───────────────────
NODE_PLANNER: str = "planner"
NODE_CODER: str = "coder"
NODE_REVIEWER: str = "reviewer"

# ── Routing Targets ───────────────────────────────────────
ROUTE_END_SUCCESS: str = "end_success"
ROUTE_END_FAILURE: str = "end_failure"
ROUTE_RETRY: str = "retry"
