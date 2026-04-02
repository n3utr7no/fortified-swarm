"""
GoT Engine — LangGraph StateGraph Assembly.

Wires up the nodes and edges to form the complete
Graph-of-Thought reflexion loop. Compiles into a runnable.
"""

from __future__ import annotations

import logging

from langgraph.graph import END, StateGraph

from got_engine.config import (
    NODE_CODER,
    NODE_PLANNER,
    NODE_REVIEWER,
    ROUTE_END_FAILURE,
    ROUTE_END_SUCCESS,
    ROUTE_RETRY,
)
from got_engine.nodes import node_coder, node_planner, node_reviewer
from got_engine.routing import check_status
from got_engine.state import AgentState, make_initial_state

logger = logging.getLogger("got_engine.graph")


def build_graph() -> StateGraph:
    """Construct the Graph-of-Thought state machine.

    Graph topology:
        START → planner → coder → reviewer → check_status
                ↑                                  │
                └──────── retry ───────────────────┘
                                  │
                          end_success / end_failure → END

    Returns:
        A compiled LangGraph runnable.
    """
    # ── 1. Initialize the StateGraph with our schema ──────
    graph = StateGraph(AgentState)

    # ── 2. Register nodes ─────────────────────────────────
    graph.add_node(NODE_PLANNER, node_planner)
    graph.add_node(NODE_CODER, node_coder)
    graph.add_node(NODE_REVIEWER, node_reviewer)

    # ── 3. Linear edges ──────────────────────────────────
    graph.set_entry_point(NODE_PLANNER)
    graph.add_edge(NODE_PLANNER, NODE_CODER)
    graph.add_edge(NODE_CODER, NODE_REVIEWER)

    # ── 4. Conditional edge (Reflexion router) ────────────
    graph.add_conditional_edges(
        NODE_REVIEWER,
        check_status,
        {
            ROUTE_END_SUCCESS: END,
            ROUTE_END_FAILURE: END,
            ROUTE_RETRY: NODE_PLANNER,
        },
    )

    logger.info("Graph-of-Thought state machine assembled")

    return graph


def compile_graph():
    """Build and compile the graph into a LangGraph runnable.

    Returns:
        A compiled graph that can be invoked with an AgentState dict.
    """
    graph = build_graph()
    compiled = graph.compile()

    logger.info("Graph-of-Thought compiled and ready")
    return compiled


def run(user_request: str) -> AgentState:
    """Convenience entry point: compile the graph and run a task.

    Args:
        user_request: The bug report or task description.

    Returns:
        The final AgentState after the graph completes.
    """
    app = compile_graph()
    initial_state = make_initial_state(user_request)

    logger.info("Running GoT loop for: %s", user_request[:120])
    final_state = app.invoke(initial_state)

    logger.info(
        "GoT loop finished: status=%s, iterations=%d",
        final_state["status"],
        final_state["iteration_count"],
    )
    return final_state
