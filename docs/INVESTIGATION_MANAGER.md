# Investigation Manager, explanations and verified/inferred labels

L6 adds three things to every finished investigation:
- a **review** of what was and was not examined;
- an **explanation record** for every finding;
- explicit **verified / inferred** labels on every link between pieces of evidence.

All three are deterministic: no model is consulted, nothing is guessed, and nothing is collected or run.

## Investigation review (`manager_review` in the report)

The Investigation Manager is the second pass over a finished request (`engine/manager.py`). It reads only what the report builder already
holds: evidence rows with their per-task outcomes, findings, correlations and timeline counts.

### Coverage

The review gives one row per evidence item:

| Status | Meaning |
|---|---|
| `analysed` | Every applicable specialist task completed |
| `partially_analysed` | Some applicable specialist tasks did not complete; the reason is listed |
| `not_analysed` | Integrity did not verify, the format was not recognised, no specialist handles the type (archives, for example), or every applicable specialist failed |

- Branches whose condition did not apply (a PDF task for a log file, for example) are listed as `not_applicable`, never as failures.
- `rule_findings` counts findings that carry a rule id. The integrity check is not counted.
- `gaps` restates every item that is not `analysed`, in one sentence each.

### Recommendations

Recommendations are suggestions for the examiner, **not findings**. Each one names the findings or evidence that motivate it. A
recommendation is not made when the case already contains the evidence it would ask for. For example, shell history is not requested when
it is already in scope.

| Kind | When |
|---|---|
| `manual_review` | Format not recognised; integrity mismatch; timeline events without a time zone |
| `rerun` | A specialist task failed; the recorded reason is quoted |
| `collect` | An archive (ARGUS does not open archives) |
| `collect` | Login after failures (Linux): shell history and persistence (endpoint profiles `linux_shell_history`, `linux_persistence`) |
| `collect` | Logon after failures (Windows): Prefetch, registry hives, Sysmon and PowerShell logs |
| `collect` | Cloud sign-in attacks: the identity provider's audit log and the accounts' activity |
| `collect` | Static analysis flagged an executable: memory (if no memory image is in scope) and network data (if no capture is in scope) |
| `collect` | Logging cleared or disabled: an independent copy covering the gap |
| `collect` | Mail forwarding: mailbox audit (MailItemsAccessed) and message trace |
| `collect` | Network patterns with no endpoint evidence in scope: endpoint artefacts from the internal hosts |

### Pivots

A pivot is a literal value that appears in findings from **two or more evidence items**: an address, account, hash or host. The equality
is a fact about the records. Whether it is the same actor, host or event is **not established**, and each pivot says so. Hashes and host
names are compared case-insensitively. The review lists at most 50 pivots.

## Explanation record (`findings[].explanation`)

Every finding in the report carries:

| Field | Content |
|---|---|
| `method` | `deterministic_rule`, or `deterministic_check` for findings without a rule id (the integrity check) |
| `rule`, `rule_entry` | The rule's catalog entry: what it checks, thresholds, benign causes, limits |
| `nature_meaning` | Whether the rule states a record fact, a pattern, a correlation or a third-party rule match |
| `link` | For correlations: `verified` (exact hash identity) or `inferred` |
| `produced_by` | Agent, task node and task id, plus other tasks that produced the same claim |
| `tools` | The tools and versions recorded in that task's provenance |
| `evidence` | Evidence id, SHA-256 and locator (lines, records, sections) for each basis |
| `severity_basis` | Severity and confidence are fixed by the rule; they are not measured probabilities |
| `review_status` | The analyst's latest decision |

The catalog is `engine/rule_catalog.py`. `tests/unit/test_rule_catalog.py` scans the engine source for every rule id it can emit and
fails if one has no entry, so an unexplained finding cannot ship. Dynamic families such as `history_<class>` are resolved for every
pattern class.

The HTML and PDF reports render the review ("Investigation review", "Recommended next steps (not findings)", "Shared values across evidence")
and a table "How each finding was produced". The console report tab shows the review card and a "How this was produced" panel under each
finding.

## Verified and inferred links

| Where | Label | Source |
|---|---|---|
| Graph relationships (`/v1/cases/{id}/relationships`, `/v1/relationships/{id}`, case report) | `epistemic`: `verified`, `inferred` or `conflict` | the relationship's `assurance`: `exact_identity` → verified, `bounded_inference` → inferred |
| Graph entity memberships (`/v1/entities/{id}`) | `epistemic` | the assurance its rule declares; an unknown rule is never called verified |
| Engine correlations (consolidated result, report, console) | `link`: `verified` or `inferred` | the rule catalog; only `amcache_hash_matches_executable` and `deleted_file_matches_executable` (exact hash) are verified |

`verified` means an exact identity key matched (the same SHA-256, the same listing key). It is a statement about the records, not about
causation. `inferred` means a rule's documented conditions matched, which is circumstantial.

## AI assistance

No language model is integrated. The agent contract supports `ai_assisted` agents, whose output is limited to hypotheses that can never
become findings. None is registered, and this is off by default. Integrating a provider is a separate decision: it would need an explicit
opt-in per deployment, because evidence must never be sent to an external service without authorisation.

## Not built

- **Dynamic analysis / VM detonation interface.** ARGUS never executes evidence. A sandbox interface would hand a sample to an isolated,
  operator-run VM service and import its report. It needs:
  - its own isolation design;
  - a way to verify the isolation;
  - legal review of the sandbox product.

  Until then the review recommends memory and network collection instead.
- Recommendations are rule-based. There is no learning, no ranking by likely value and no automatic collection, and they are not linked to
  endpoint collection requests (an examiner starts those).
- Coverage is per request. It does not track gaps across all investigations of a case.
