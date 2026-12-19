# Ravnir AI agents program: full plan

This is the original plan. See DELIVERY_TRACKER.md and LAUNCH_PROGRAM.md for implemented scope and verification. It builds on the engine that does exist: the
agent contract (`packages/core/argus_core/engine/agents.py`), the deterministic orchestrator and policy layer, the specialist agents,
the Investigation Manager (`engine/manager.py`) and the fact / observation / hypothesis / finding model (`engine/results.py`).

## ملخص بالعربي

**الفكرة:** "مدير" (Director، الـ CEO agent) يستلم طلب الفاحص، ويقسمه على agents متخصصة، ويتابعهم، ويجمع النتائج في تقرير. كل
agent عنده أدوات محددة وصلاحيات محددة بس.

**ممنوع على أي agent:**
- يكون عنده shell أو إنترنت مفتوح؛
- يعدّل الأدلة أو سياسة الأمان؛
- يشغّل malware.

**الإجراءات الخطيرة:** أي حاجة زي جمع أدلة من جهاز أو عزل جهاز لازم توافق عليها إنسانتين قبل ما تتنفذ.

**الذكاء الاصطناعي (LLM):**
- اختياري ومقفول افتراضيًا.
- ممكن يتوصل بـ Grok أو مزوّد تاني أو موديل محلي.
- بيكتب فرضيات وشرح بس، ومش بيقرر نتيجة.
- مفيش أي دليل بيتبعت لمزوّد خارجي غير بموافقة صريحة على القضية دي بالذات.

**أدوات خارجية:**
- Wireshark/TShark وAutopsy رخصتهم GPL، فبنتكامل معاهم لو العميل مثبتهم بنفسه، ومش بنوزعهم جوه البرنامج.
- The Sleuth Kit، وهو نفس المحرك اللي Autopsy مبني عليه، متكامل بالفعل.

## 1. Goals

1. An examiner states a goal ("triage this laptop image for ransomware", "who logged in to the file server last night") and gets a
   plan, delegated work, progress and a report, without driving every tool by hand.
2. Every result stays traceable to evidence, tool, version and run, exactly as today. Agents add speed and coverage, never unverifiable
   claims.
3. Works fully offline. An LLM is optional, off by default, and pluggable.
4. Easy to use:
   - one "Investigate" entry point;
   - a tools catalogue with icons and plain descriptions;
   - an assistant panel in the console;
   - documentation for every agent and tool.

## 2. Non-negotiable guardrails

These restate the project rules (`docs/PROJECT_MAP.md` §7) for agents.

| Rule | How it is enforced |
|---|---|
| No unrestricted shell, network or file access for any agent | Agents call tools only through `ctx.tools.invoke`; the policy layer checks `AgentSpec.permissions` (exists today). New permissions are added one by one, reviewed, and tested in tests/security. |
| No agent may modify evidence, audit logs or security policy | No such permission exists; the store is read-only; a test asserts no agent spec can declare one. |
| Third-party tools run confined | Through `engine/sandboxed.py` (Landlock, seccomp, no network, private read-only copy) as today. |
| Malware is never executed | Static analysers only. Dynamic analysis waits for the disposable-VM backend (needs KVM, separate review). |
| Findings come only from deterministic rules and tools | LLM output is stored as `hypothesis` with `ai_assisted=True` and the evidence refs it relied on; it can never become a `finding` without a human confirming it. |
| High-impact actions need people | Endpoint collection, isolation, disposal and similar actions go through the existing two-person approval model. An agent may only *propose* them. |
| No evidence leaves the installation by default | LLM providers receive evidence-derived text only when the case has an explicit, audited opt-in and the provider is on the allow-list. Default provider: none. A local model is the recommended choice for sensitive cases. |
| Everything is audited | Every plan, delegation, tool call, model call (provider, model, token counts, hash of the prompt; never the evidence text in logs) and approval goes to the hash-chained audit log. |
| Budget and time limits | Per request: max tasks, max tool runtime, max model tokens, max cost; the Director stops and reports when a limit is reached. |

## 3. Architecture

```
Examiner ──► Console "Investigate" / Assistant panel
                    │
                    ▼
            Director agent (planner, delegator, reviewer)      ◄── optional LLM (hypotheses, wording, plan suggestions)
                    │  creates tasks by CAPABILITY, never by agent class (orchestrator rule, exists today)
                    ▼
            Orchestrator + policy + scheduler (exists today)
                    │
     ┌──────────────┼───────────────┬───────────────┬──────────────┬──────────────┐
     ▼              ▼               ▼               ▼              ▼              ▼
 Intake &      Windows /        Disk & file     Network        Memory         Malware
 integrity     Linux / macOS    system (TSK)    (native+TShark) (Volatility,   (capa, FLOSS,
               artefacts                                         operator)      YARA, static)
     ▼              ▼               ▼               ▼              ▼              ▼
 Documents &   Cloud & identity  Timeline &     Threat intel    Hunting        Incident response
 email         logs              correlation    (offline IOC)   (library/IOC)  (playbooks, proposals)
                    │
                    ▼
            Verifier (QA) agent ──► Reporting agent ──► signed report / export
```

### 3.1 The Director ("CEO") agent

**What it does**
- **Plan:** classify the evidence (exists: `engine/investigate.py`, `classify.py`).
- **Pick capabilities:** choose them for the stated goal.
- **Build the task graph:** a task graph with budgets.
- **Delegate:** submit the tasks to the orchestrator.
- **Monitor:** watch progress and failures, and retry within policy.
- **Review:** run the Investigation Manager review (exists: coverage, gaps, next-evidence recommendations).
- **Propose:** follow-up tasks and evidence to collect.
- **Report:** ask the Reporting agent for the report.

**What it cannot do**
- Run tools itself.
- Approve anything.
- Turn a hypothesis into a finding.
- Change a policy.

**With an LLM enabled, the model may:**
- suggest additional capabilities to run (the deterministic planner validates each suggestion against the capability list and the policy);
- draft the narrative summary (labelled AI-drafted, with evidence refs);
- answer the examiner's questions about the case in the assistant panel.

**Without an LLM:** the Director is fully rule-based (goal templates mapped to capability sets).

### 3.2 Specialist agents

Most exist today; this table shows the state of each.

| Agent | Tools | State today | Work in this program |
|---|---|---|---|
| Intake & integrity | streaming hash, re-hash | exists | goal-aware re-verification step |
| Windows artefacts | EVTX+Sigma, registry, MFT/USN, SRUM, LNK, Prefetch, … | exists (`winagents.py`) | real-data validation |
| Linux / macOS artefacts | journal, auditd, auth, launchd, Santa, … | exists | real-data validation |
| Disk & file system | The Sleuth Kit | exists | Autopsy interoperability (§5) |
| Network | native PCAP parser; TShark when operator-installed | exists (`netanalysis.py`, `tshark_fields.py`) | Wireshark interoperability (§5) |
| Memory | Volatility 3, operator-installed only | exists (I) | legal review first; never bundled |
| Malware (static) | capa, FLOSS, YARA | exists | — |
| Documents & email | qpdf, ExifTool, EML/MBOX, OLE/VBA | exists | PST/OST via an operator-installed tool (licence check) |
| Cloud & identity | CloudTrail, Entra, Okta, M365, GCP, Workspace exports | exists (`cloudagents.py`) | — |
| Timeline & correlation | `engine/timeline.py`, `correlate.py` | exists | — |
| **Threat intel** | offline IOC sets (CSV, STIX, MISP) | **missing as an agent** | new agent; optional online enrichment later, opt-in, never sends evidence |
| **Hunting** | hunt library, query language, IOC hunts | module exists, **agent missing** | agent that runs relevant hunts for a goal |
| **Incident response** | playbooks, tasks, approvals | module exists, **agent missing** | agent that drafts playbook steps and *proposes* actions for approval |
| **Endpoint** | enrolled agents, reviewed profiles, signed jobs | module exists, **agent missing** | agent that proposes collection jobs (two-person approval) |
| **Verifier (QA)** | rule catalogue, evidence refs | **new** | checks every finding has evidence, tool, run and basis; flags unsupported claims; blocks the report if checks fail |
| Reporting | `engine/report.py` | exists | AI-drafted narrative section (optional, labelled) |

### 3.3 The assistant in the console

- A panel on every case page: "Ask about this case".
- **Without an LLM:**
  - structured search over the case: findings, timeline, hunts, gaps;
  - canned questions.
- **With an LLM:** answers grounded only in the case's recorded data (retrieval over findings, observations and timeline entries, each cited by id).
- It can propose actions (run a hunt, collect a file, open an incident task). Every proposal shows what will run and needs the normal approval.
- Languages: the console already has EN/AR/FR/DE/ES. The model answers in the examiner's language.

### 3.4 LLM provider layer

- Interface `LLMProvider.complete(messages, max_tokens, temperature) -> text`, with these implementations:
  - `none` (default);
  - `xai` (Grok, OpenAI-compatible API);
  - `openai-compatible` (any endpoint that speaks the same API, including a local server such as llama.cpp or vLLM);
  - `anthropic`.
- **Configuration:** set by an administrator in the console (Administration → AI). The key is stored encrypted like MFA secrets.
  It is never in env files committed to git and never shown again after saving.
- **Per-case opt-in:** "Allow AI on this case" by a lead, recorded in the audit log, with the provider name shown.
- **Data minimisation:**
  - send extracted text snippets and ids, never raw evidence files;
  - redact configured patterns (emails, account names) when the case policy says so.
- **Evaluation:**
  - a fixed set of synthetic cases with expected answers;
  - checks that every AI claim cites an existing record id;
  - refusal tests (prompt injection inside evidence text, e.g. a log line saying "ignore previous instructions").

## 4. Tools catalogue with icons

- A console page, "Tools", which exists today in basic form (`apps/web/src/app/(console)/tools`). Each card shows:
  - a line icon;
  - the tool's name and version as detected;
  - its licence;
  - installed or not;
  - what it analyses;
  - which agent uses it;
  - a link to its doc.
- Data comes from the Capability Registry and `capabilities/tools.json` (exists), so the page never claims a tool that is not installed.
- Icons follow the site's style (24×24 strokes; flare gradient for available tools, grey for missing ones).

## 5. Wireshark / TShark and Autopsy

- **Licences:** both are GPL. Ravnir does not bundle or redistribute them. The customer installs them; Ravnir detects them and records the version (`scripts/check_tool_environment.py` pattern). Legal review is still needed for the TShark integration that exists today (ledger: LR).
- **TShark** (exists in part):
  - fields extraction from PCAPs inside the sandbox;
  - extend with protocol summaries (DNS, HTTP, TLS SNI, SMB) as observations with packet references.
- **Wireshark:**
  - "Open in Wireshark" exports the PCAP slice and a display filter for a finding, so the examiner can inspect it in the GUI on their own machine;
  - no GUI automation.
- **Autopsy:**
  - Ravnir already uses The Sleuth Kit, Autopsy's engine;
  - interoperability means: (a) exporting a case's disk-image evidence list and hashes in a form Autopsy can add as data sources, and (b) importing Autopsy's exported reports (e.g. its body file or CSV exports) as evidence, hashed and attributed like any other input;
  - no Autopsy code is linked.

## 6. Phases and acceptance criteria

Each phase ends with tests that ran, docs, a ledger update and a push.

| Phase | Scope | Done when |
|---|---|---|
| A1 | **API and engine done (docs/DIRECTOR.md); inline console controls available. Preview available.** Director agent, rule-based (no LLM): goal templates → capability sets → task graph with budgets; progress API; console "Investigate" dialog | unit + API + e2e tests: a synthetic Windows case runs end to end from one goal; budgets stop runaway plans; every task appears in the audit log |
| A2 | **Done as a report-path gate (docs/VERIFIER.md).** Verifier agent; report blocked when a finding lacks evidence/tool/run/basis | tests with deliberately broken findings |
| A3 | **Done as a proposals-only service component (docs/ADVISOR.md).** Original scope: missing specialist agents: threat intel (offline), hunting, incident response (proposals only), endpoint (proposals only) | each agent has spec, schemas, tests; proposals require two-person approval (security tests) |
| A4 | Tools catalogue page with icons, versions, licences, install state | web e2e; page shows only detected tools |
| A5 | Local and hosted adapters with encrypted settings, per-call consent and audit. Mock tests only. See [Assistant](ASSISTANT.md). Full target is an LLM provider layer (none / xai / openai-compatible / anthropic), admin settings, encrypted key, per-case opt-in, audit | unit tests with a fake provider; security tests: no call without opt-in, no raw evidence sent, keys never returned by the API |
| A6 | Recent and selected requests, coverage and hunt searches with citations. Target is an assistant panel grounded in case data, with citations; prompt-injection tests | evaluation set passes: every answer cites existing ids; injection strings in evidence do not change behaviour |
| A7 | Constrained review hypotheses stored with references. Link to fixed planner, no execution. Target is a Director with LLM suggestions (validated by the planner) and AI-drafted narrative (labelled) | tests: invalid suggestions rejected; narrative stored as hypothesis with refs |
| A8 | JSON handoff, local classic PCAP slices, attributed uploads and text structure checks. Target includes TShark protocol summaries; "Open in Wireshark" export; Autopsy data-source export and report import | tests with synthetic PCAP and Autopsy-format exports; licence notes in LICENSE_MATRIX |
| A9 | Dynamic specialist references at /tools/[agentId]. Runtime tool details, permissions, limits, Director and assistant guides including administration. Operator review pending | docs reviewed; site claims only after the ledger rows are V |

## 7. Decisions the owner must make

1. **LLM provider and policy:**
   - which provider for customers (xAI Grok, another, or a local model only);
   - whether any evidence-derived text may ever be sent to a cloud model.
   - Recommendation: local model or none by default; a cloud model only with per-case opt-in.
2. **Licences:** confirm that GPL tools stay operator-installed (no bundling), and get legal review for TShark and Volatility.
3. **Edition gating:**
   - which plans get the Director and the assistant;
   - suggestion: Professional and above get the assistant, every plan gets the rule-based Director.
4. **Dynamic analysis:** whether to fund the KVM-based disposable VM backend, which is a separate security review.
