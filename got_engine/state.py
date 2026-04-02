"""
GoT Engine — State Schema.

Strictly typed state definitions using TypedDict.
No generic dictionaries. No Pydantic. Pure LangGraph-native types.
"""

from __future__ import annotations

from typing import TypedDict

from got_engine.config import STATUS_PENDING


class ExecutionResult(TypedDict):
    """Output from the sandbox / code reviewer.

    Attributes:
        exit_code: Process return code. 0 = success, non-zero = failure.
        stdout: Standard output captured from execution.
        stderr: Standard error captured from execution.
    """

    exit_code: int
    stdout: str
    stderr: str


class AgentState(TypedDict):
    """Top-level state for the Graph-of-Thought reflexion loop.

    Every field is explicitly typed. Each node reads specific fields
    and returns a dict containing *only* the fields it updated.
    LangGraph merges the returned dict back into the full state.

    Attributes:
        user_request: The initial bug report or task description.
                      Set once at graph invocation, never mutated by nodes.
        file_context: Retrieved code chunks from the VectorDB.
                      Written by the Planner node.
        generated_code: The patch / code fix outputted by the Coder node.
                        Written by the Coder node.
        execution_results: Output from the sandbox execution.
                           Written by the Reviewer node.
        iteration_count: Hard counter to prevent infinite recursion.
                         Incremented by the Reviewer node.
        status: Terminal state indicator.
                One of: PENDING, SUCCESS, FAILED_MAX_RETRIES.
    """

    user_request: str
    file_context: list[str]
    generated_code: str
    execution_results: ExecutionResult
    iteration_count: int
    status: str


def make_initial_state(user_request: str) -> AgentState:
    """Create a fresh AgentState with safe defaults.

    Args:
        user_request: The bug report or task to process.

    Returns:
        A fully initialized AgentState ready for graph invocation.
    """
    return AgentState(
        user_request=user_request,
        file_context=[],
        generated_code="",
        execution_results=ExecutionResult(
            exit_code=-1,
            stdout="",
            stderr="",
        ),
        iteration_count=0,
        status=STATUS_PENDING,
    )
