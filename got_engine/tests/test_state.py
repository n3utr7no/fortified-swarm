"""
Tests for the AgentState schema and initialization.
"""

from got_engine.config import STATUS_PENDING
from got_engine.state import AgentState, ExecutionResult, make_initial_state


class TestExecutionResult:
    """ExecutionResult TypedDict structure tests."""

    def test_creation(self):
        result = ExecutionResult(exit_code=0, stdout="ok", stderr="")
        assert result["exit_code"] == 0
        assert result["stdout"] == "ok"
        assert result["stderr"] == ""

    def test_failure_result(self):
        result = ExecutionResult(
            exit_code=1,
            stdout="",
            stderr="NameError: name 'x' is not defined",
        )
        assert result["exit_code"] == 1
        assert "NameError" in result["stderr"]


class TestAgentState:
    """AgentState TypedDict structure tests."""

    def test_make_initial_state_defaults(self):
        state = make_initial_state("Fix the login bug")

        assert state["user_request"] == "Fix the login bug"
        assert state["file_context"] == []
        assert state["generated_code"] == ""
        assert state["execution_results"]["exit_code"] == -1
        assert state["execution_results"]["stdout"] == ""
        assert state["execution_results"]["stderr"] == ""
        assert state["iteration_count"] == 0
        assert state["status"] == STATUS_PENDING

    def test_state_is_plain_dict(self):
        """AgentState should be a plain dict — no Pydantic, no magic."""
        state = make_initial_state("test task")
        assert isinstance(state, dict)

    def test_state_fields_mutable(self):
        """Nodes update state by returning a dict. Verify mutability."""
        state = make_initial_state("test")
        state["iteration_count"] = 5
        state["status"] = "SUCCESS"
        assert state["iteration_count"] == 5
        assert state["status"] == "SUCCESS"

    def test_all_required_fields_present(self):
        """Verify the state schema has all six required fields."""
        state = make_initial_state("test")
        required = {
            "user_request",
            "file_context",
            "generated_code",
            "execution_results",
            "iteration_count",
            "status",
        }
        assert required.issubset(set(state.keys()))
