# ARGUS DFIR

Self-hosted, single-tenant Digital Forensics & Incident Response platform.
Goal: one official release covering all 21 agreed modules, each gated by real tests.

## Status

See [docs/STATUS.md](docs/STATUS.md). Nothing in this repository is claimed to work
unless STATUS.md lists the test that proved it. Capability claims come only from the
generated Capability Registry (see docs/spec/CAPABILITY_REGISTRY.md).

## Layout

| Path | Purpose |
|---|---|
| `apps/web` | Web UI (Next.js + TypeScript, AR/EN with RTL) |
| `services/api` | Starlette: auth, RBAC, cases, evidence, jobs, findings, reports |
| `services/worker` | Queue workers, pipeline orchestrator, sandbox runner |
| `packages/core` | Models, migrations, audit and custody hash chains, integrity |
| `packages/plugin_sdk` | Plugin contract, manifest validation, Plugin Test Kit |
| `packages/analyzers` | Analyzer plugins, one per forensic domain |
| `packages/correlation` | Versioned correlation rules and engine |
| `packages/reporting` | Report snapshot, templates, PDF/JSON/CSV generators |
| `tools/argus-acquire` | Standalone acquisition CLI (not part of the web app) |
| `sandbox` | Container images, seccomp profiles, per-tool runtime classes |
| `schemas` | JSON Schemas for artifacts and plugin manifests |
| `lab` | Ground-truth lab scenarios and capture procedures |
| `tests` | unit, integration, e2e, security, golden (parity) and fixtures |
| `docs` | ADRs, threat model, license matrix, specs |
| `deploy` | Docker Compose and deployment files |

## Hard rules

1. No mock data in runtime paths. Fixtures live under `tests/fixtures` and are marked `synthetic`.
2. Every artifact traces to evidence, job, tool, tool version and raw output.
3. No format or feature is documented as supported before a passing test proves it.
4. No LLM is used to extract or confirm forensic results or to create findings.
5. Originals are read-only; analysis never runs inside the API process.
