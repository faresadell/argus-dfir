"""The ARGUS Agent & Tool Engine (Phase 23).

An orchestrator turns an investigation request into a DAG of tasks, selects agents by DECLARED capability, and an execution engine runs each task
attempt under explicit limits. Every tool call goes through the tool registry, which validates input, asks the policy (deny by default) and records
the decision before anything executes. State, events and consolidated results are persisted through the existing repository (migration 0010).

Nothing here forensically analyses anything by itself: analysis is done by registered tools (the existing, tested adapters, plus the small
deterministic engine-native tools). See docs/spec/ENGINE.md for what exists and what does not.
"""
