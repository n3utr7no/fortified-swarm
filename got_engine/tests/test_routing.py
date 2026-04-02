"""
Tests for the conditional routing logic.
"""

from got_engine.config import (
    MAX_RETRIES,
    ROUTE_END_FAILURE,
    ROUTE_END_SUCCESS,
    ROUTE_RETRY,
    STATUS_PENDING,
)
from got_engine.routing import check_status
from got_engine.state import AgentState, ExecutionResult


def _make_state(
    exit_code: int,
    iteration_count: int,
    status: str = STATUS_PENDING,
) -> AgentState:
    """Helper to build a minimal state for routing tests."""
    return AgentState(
        user_request="test bug",
        file_context=[],
        generated_code="",
        execution_results=ExecutionResult(
            exit_code=exit_code,
            stdout="",
            stderr="some error" if exit_code != 0 else "",
        ),
        iteration_count=iteration_count,
        status=status,
    )


class TestCheckStatus:
    """Routing decision tests — verify all three branches."""

    # ── Condition 1: Success ──────────────────────────────

    def test_success_on_first_try(self):
        state = _make_state(exit_code=0, iteration_count=1)
        assert check_status(state) == ROUTE_END_SUCCESS

    def test_success_on_last_retry(self):
        state = _make_state(exit_code=0, iteration_count=MAX_RETRIES)
        assert check_status(state) == ROUTE_END_SUCCESS

    def test_success_takes_priority_over_max_retries(self):
        """Even at max retries, exit_code=0 should route to success."""
        state = _make_state(exit_code=0, iteration_count=MAX_RETRIES + 1)
        assert check_status(state) == ROUTE_END_SUCCESS

    # ── Condition 2: Failure (max retries) ────────────────

    def test_failure_at_max_retries(self):
        state = _make_state(exit_code=1, iteration_count=MAX_RETRIES)
        assert check_status(state) == ROUTE_END_FAILURE

    def test_failure_over_max_retries(self):
        state = _make_state(exit_code=1, iteration_count=MAX_RETRIES + 5)
        assert check_status(state) == ROUTE_END_FAILURE

    # ── Condition 3: Retry ────────────────────────────────

    def test_retry_on_first_failure(self):
        state = _make_state(exit_code=1, iteration_count=1)
        assert check_status(state) == ROUTE_RETRY

    def test_retry_just_before_max(self):
        state = _make_state(exit_code=1, iteration_count=MAX_RETRIES - 1)
        assert check_status(state) == ROUTE_RETRY

    def test_retry_with_nonzero_exit_code(self):
        """Any non-zero exit code (not just 1) should trigger retry."""
        state = _make_state(exit_code=137, iteration_count=1)
        assert check_status(state) == ROUTE_RETRY

    # ── Edge cases ────────────────────────────────────────

    def test_zero_iterations_with_failure_triggers_retry(self):
        """iteration_count=0 means we haven't reviewed yet — should retry."""
        state = _make_state(exit_code=1, iteration_count=0)
        assert check_status(state) == ROUTE_RETRY
