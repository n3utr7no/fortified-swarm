"""
GoT Engine — Conditional Routing Logic.

Pure function that evaluates state after the Reviewer node
and determines the next graph destination.
"""

from __future__ import annotations

from got_engine.config import (
    MAX_RETRIES,
    ROUTE_END_FAILURE,
    ROUTE_END_SUCCESS,
    ROUTE_RETRY,
)
from got_engine.state import AgentState


def check_status(state: AgentState) -> str:
    """Conditional routing function for the Reflexion loop.

    Evaluated after the Reviewer node to decide the next step.

    Decision tree:
        1. exit_code == 0               → ROUTE_END_SUCCESS  (done, patch works)
        2. iteration_count >= MAX_RETRIES → ROUTE_END_FAILURE (exhausted budget)
        3. Otherwise                     → ROUTE_RETRY       (loop back to Planner)

    Args:
        state: Current graph state after the Reviewer has written
               execution_results and incremented iteration_count.

    Returns:
        One of: "end_success", "end_failure", "retry".
    """
    exit_code: int = state["execution_results"]["exit_code"]
    iteration_count: int = state["iteration_count"]

    # ── Condition 1: Patch succeeded ──────────────────────
    if exit_code == 0:
        return ROUTE_END_SUCCESS

    # ── Condition 2: Retry budget exhausted ───────────────
    if iteration_count >= MAX_RETRIES:
        return ROUTE_END_FAILURE

    # ── Condition 3: Retry — loop back to Planner ─────────
    return ROUTE_RETRY
