# ARGUS DFIR

Self-hosted, single-tenant Digital Forensics & Incident Response platform: evidence intake with hashing and chain of custody,
content-based classification, planned and executed investigations by specialist agents over real parsers and sandboxed tools,
findings with evidence references and analyst review, a normalised timeline, correlation that separates facts from what is
not established, and reproducible reports (JSON/HTML/PDF). No LLM decides any finding.

## Try it

**Docker (PostgreSQL, API, engine runner, web console, TLS between services):**

```sh
deploy/docker/init-secrets.sh
docker compose -f deploy/docker/compose.yaml up -d --build
cat deploy/docker/secrets/admin_password        # sign in at http://127.0.0.1:3000 as "admin"
```

Details, exposure behind a TLS proxy, backup and restore: [docs/DOCKER.md](docs/DOCKER.md). Synthetic demo evidence (labelled as such):
`python3 scripts/synthetic_evidence.py /tmp/demo`.

**Development:** first account `PYTHONPATH=packages/core ARGUS_AUTH=session python3 -m argus_core.cli bootstrap-admin --username admin`
(prompts for the password), API `PYTHONPATH=packages/core:services/api:services/runner:packages/client ARGUS_AUTH=session python3 -m argus_api`,
console `cd apps/web && npm ci && npm run dev` (talks to `http://127.0.0.1:8000`). Tests: `scripts/run_tests.sh` (Python) and
`scripts/e2e_web.sh` (starts a throwaway stack and drives the console in Chromium).

## Status

See [docs/STATUS.md](docs/STATUS.md). Nothing in this repository is claimed to work
unless STATUS.md lists the test that proved it. Capability claims come only from the
generated Capability Registry (see docs/spec/CAPABILITY_REGISTRY.md).

## Layout

| Path | Purpose |
|---|---|
| `apps/web` | Web console (Next.js + TypeScript, EN/AR with RTL, dark/light); server-side proxy to the API |
| `services/api` | Starlette: auth, RBAC, cases, evidence, jobs, findings, reports |
| `services/worker` | Sandboxed analyzer worker (runc) |
| `services/runner` | Engine runner: executes investigations as their requester |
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
| `deploy` | Docker Compose stack, systemd units, PostgreSQL roles and grants |

## Hard rules

1. No mock data in runtime paths. Fixtures live under `tests/fixtures` and are marked `synthetic`.
2. Every artifact traces to evidence, job, tool, tool version and raw output.
3. No format or feature is documented as supported before a passing test proves it.
4. No LLM is used to extract or confirm forensic results or to create findings.
5. Originals are read-only; analysis never runs inside the API process.

## Product direction

Commercial packaging (subscriptions, an offline workstation edition for Windows/Linux/macOS, a curated open-source tool suite and a download
site) is planned in [docs/ROADMAP.md](docs/ROADMAP.md). None of it is claimed as built until STATUS.md says so.
