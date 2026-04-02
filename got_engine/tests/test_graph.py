"""
Tests for the full Graph-of-Thought state machine.

Tests the compiled graph end-to-end with stub nodes.
"""

from got_engine.config import STATUS_FAILED_MAX_RETRIES, STATUS_SUCCESS
from got_engine.graph import compile_graph, run
from got_engine.state import make_initial_state


class TestGraphExecution:
    """End-to-end graph execution tests."""

    def test_graph_compiles(self):
        """Graph should compile without errors."""
        app = compile_graph()
        assert app is not None

    def test_full_run_reaches_terminal_state(self):
        """A full run should terminate with either SUCCESS or FAILED_MAX_RETRIES."""
        final_state = run("Fix the login bug where users get 500 error")

        assert final_state["status"] in (STATUS_SUCCESS, STATUS_FAILED_MAX_RETRIES)
        assert final_state["iteration_count"] > 0

    def test_stub_succeeds_on_second_iteration(self):
        """With stub nodes, the reviewer succeeds on iter 2 (by design)."""
        final_state = run("Fix the auth middleware crash")

        assert final_state["status"] == STATUS_SUCCESS
        assert final_state["iteration_count"] == 2
        assert final_state["execution_results"]["exit_code"] == 0

    def test_state_preserves_user_request(self):
        """user_request should be unchanged through the entire loop."""
        task = "Refactor the payment gateway timeout handling"
        final_state = run(task)

        assert final_state["user_request"] == task

    def test_generated_code_not_empty(self):
        """The coder should produce some code output."""
        final_state = run("Fix broken import in utils.py")

        assert len(final_state["generated_code"]) > 0

    def test_file_context_populated(self):
        """The planner should populate file_context with at least 1 chunk."""
        final_state = run("Null pointer exception in data pipeline")

        assert len(final_state["file_context"]) > 0

    def test_invoke_with_initial_state(self):
        """Direct invocation with make_initial_state should work."""
        app = compile_graph()
        initial = make_initial_state("Test direct invocation")
        result = app.invoke(initial)

        assert result["status"] in (STATUS_SUCCESS, STATUS_FAILED_MAX_RETRIES)
