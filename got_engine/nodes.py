"""
GoT Engine — Node Functions (Agents).

Three atomic node functions, each takes AgentState, performs one action,
and returns a dict containing ONLY the fields it updated.

Currently in stub mode — no real LLM or VectorDB calls.
Swap the stub logic for real integrations when ready.
"""

from __future__ import annotations

import logging
from typing import Any

from got_engine.config import STATUS_FAILED_MAX_RETRIES, STATUS_SUCCESS, MAX_RETRIES
from got_engine.state import AgentState, ExecutionResult

logger = logging.getLogger("got_engine.nodes")


# ═══════════════════════════════════════════════════════════
#  NODE 1: PLANNER
# ═══════════════════════════════════════════════════════════

def node_planner(state: AgentState) -> dict[str, Any]:
    """Retrieve relevant code context for the bug-fixing task.

    Reads:
        - user_request: The original bug report.
        - execution_results: Previous stderr (if this is a retry).

    Updates:
        - file_context: List of retrieved code chunks.

    Behavior:
        - First pass: Uses user_request as the VectorDB search query.
        - Retry pass: Incorporates stderr from the failed execution
          to refine the search (error-aware retrieval).
    """
    user_request: str = state["user_request"]
    stderr: str = state["execution_results"]["stderr"]
    iteration: int = state["iteration_count"]

    # ── Build the search query ────────────────────────────
    if iteration == 0 or not stderr:
        search_query = user_request
    else:
        # On retry, augment the query with the error context
        search_query = (
            f"{user_request}\n\n"
            f"Previous attempt failed with error:\n{stderr}"
        )

    logger.info(
        "Planner [iter=%d] querying context for: %s",
        iteration,
        search_query[:120],
    )

    # ── STUB: Simulated VectorDB retrieval ────────────────
    # Replace this block with a real VectorDB query:
    #   chunks = vector_db.similarity_search(search_query, k=5)
    file_context = [
        f"# [STUB] Retrieved chunk for query: {search_query[:80]}",
        "def buggy_function():\n    return None  # TODO: fix this",
        "# Related test case:\n# assert buggy_function() == 42",
    ]

    logger.info("Planner retrieved %d code chunks", len(file_context))

    return {"file_context": file_context}


# ═══════════════════════════════════════════════════════════
#  NODE 2: CODER
# ═══════════════════════════════════════════════════════════

def node_coder(state: AgentState) -> dict[str, Any]:
    """Generate a code patch based on the retrieved context.

    Reads:
        - user_request: The original bug report.
        - file_context: Code chunks from the Planner.
        - execution_results: Previous execution feedback (if retry).

    Updates:
        - generated_code: The proposed fix / patch.

    Behavior:
        - Synthesizes a fix from the file_context.
        - On retry, incorporates stderr as negative feedback to
          avoid repeating the same mistake.
    """
    user_request: str = state["user_request"]
    file_context: list[str] = state["file_context"]
    stderr: str = state["execution_results"]["stderr"]
    iteration: int = state["iteration_count"]

    logger.info(
        "Coder [iter=%d] generating patch from %d chunks",
        iteration,
        len(file_context),
    )

    # ── Build the prompt context ──────────────────────────
    context_block = "\n---\n".join(file_context)
    retry_hint = ""
    if iteration > 0 and stderr:
        retry_hint = (
            f"\n\n# PREVIOUS ATTEMPT FAILED:\n"
            f"# stderr: {stderr}\n"
            f"# Adjust your approach to avoid this error.\n"
        )

    # ── STUB: Simulated code generation ───────────────────
    # Replace with a real LLM call:
    #   patch = llm.generate(prompt=f"Fix: {user_request}\nContext:\n{context_block}{retry_hint}")
    generated_code = (
        f"# Patch generated on iteration {iteration}\n"
        f"# Task: {user_request[:100]}\n"
        f"{retry_hint}"
        f"def buggy_function():\n"
        f"    return 42  # Fixed!\n"
    )

    logger.info("Coder produced %d bytes of code", len(generated_code))

    return {"generated_code": generated_code}


# ═══════════════════════════════════════════════════════════
#  NODE 3: REVIEWER
# ═══════════════════════════════════════════════════════════

def node_reviewer(state: AgentState) -> dict[str, Any]:
    """Execute (or mock-execute) the generated code and evaluate results.

    Reads:
        - generated_code: The patch from the Coder.
        - iteration_count: Current iteration number.

    Updates:
        - execution_results: Contains exit_code, stdout, stderr.
        - iteration_count: Incremented by 1.
        - status: Set to terminal value if this is the final iteration.

    Behavior:
        - Runs the generated code in a sandbox (or mocks it).
        - ALWAYS increments iteration_count.
        - Sets status to SUCCESS or FAILED_MAX_RETRIES on terminal conditions.
    """
    generated_code: str = state["generated_code"]
    current_iteration: int = state["iteration_count"]
    new_iteration: int = current_iteration + 1

    logger.info(
        "Reviewer [iter=%d] evaluating %d bytes of code",
        new_iteration,
        len(generated_code),
    )

    # ── STUB: Simulated execution ─────────────────────────
    # Replace with real sandbox execution:
    #   result = sandbox.execute(generated_code)
    #
    # Stub behavior: succeed on the 2nd iteration to demonstrate
    # the retry loop, fail on iteration 1 with a descriptive error.
    if new_iteration >= 2:
        execution_results = ExecutionResult(
            exit_code=0,
            stdout="All tests passed. 1 test, 0 failures.",
            stderr="",
        )
    else:
        execution_results = ExecutionResult(
            exit_code=1,
            stdout="",
            stderr=(
                "AssertionError: buggy_function() returned None, expected 42\n"
                "  File 'test_fix.py', line 5, in test_bug\n"
                "    assert buggy_function() == 42"
            ),
        )

    # ── Determine terminal status ─────────────────────────
    if execution_results["exit_code"] == 0:
        status = STATUS_SUCCESS
    elif new_iteration >= MAX_RETRIES:
        status = STATUS_FAILED_MAX_RETRIES
    else:
        status = state["status"]  # Keep current (PENDING)

    logger.info(
        "Reviewer result: exit_code=%d, status=%s",
        execution_results["exit_code"],
        status,
    )

    return {
        "execution_results": execution_results,
        "iteration_count": new_iteration,
        "status": status,
    }
