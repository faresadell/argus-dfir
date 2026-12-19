# Ravnir delivery tracker

Read this alongside [the full launch ledger](LAUNCH_PROGRAM.md), [the handoff](CODEX_HANDOFF.md), [the report](FINAL_REPORT.md) and [the agent plan](AI_AGENTS_PLAN.md). Those documents retain the detailed inventories and acceptance criteria. A partial row stays open until its acceptance checks pass.

| Scope | Current delivery | Open verification and work |
| --- | --- | --- |
| T1 / A1 · intake and Director | Optional full triage after upload, manual scope and goals, budget refusal, read-only plan preview, eligible specialists, dependencies, task status and skip reasons | Single HTTP intake and submission with separate commits. Recovery across a process crash between commits remains open |
| T2 / A2–3 · review | Verifier explanations, Advisor proposals, offline IOC CSV, correlation run provenance | Confirmed hunt creation tested. Verify incident, collection and IOC controls with full deployment profiles. Old unsupported reports remain blocked |
| T3 · executive and specialists | Executive dispatch, four read-only review agents and executive summary inside a single request | Optional per-case model coordinator delegates up to two cited reviews. Cross-case delegation and quality evaluation remain open. No unrestricted autonomous actions |
| T4 / A4 · inventory | Search by tool, capability, specialist and exact state. Live status, permissions, dependencies, licence details when known. Browser check for missing tools | Complete detection metadata, per-tool missing-state tests and documentation. Registry versions can differ from installed binary versions |
| T5 / A5 · providers | Disabled by default. Local loopback, OpenAI, xAI and Anthropic adapters, encrypted administrator settings, named per-call consent and audit | Live evaluation, deployment governance and configurable data minimization |
| T6 / A6 · assistant | Cited recent or selected investigations, coverage gaps and case hunts. Synthetic authorization and injection checks | Individual hunt rows, additional language and quality evaluation |
| T7 / A7 · AI Director | Model selects a fixed goal, citation and review focus. Constrained narrative stored as AI hypothesis in case audit. Goal link opens Director without selecting evidence | Independent review and quality evaluation on licensed cases |
| T8 / A8 · external tools | TShark frame references and SMB counts, Local PCAP 2.4 slices with hashes and frame map. Autopsy source list, attributed uploads and advisory CSV/body checks | Live dissector validation, PCAPNG slices, semantic import validation and legal review. No third-party binaries bundled |
| T9 / A9 · guides | Dynamic agent pages, [Director](DIRECTOR.md) and [assistant and model setup](ASSISTANT.md) | Per-agent examples and operator review of the settings guide |
| T10 · tests | See results below | Full reference runs and real-data validation, release attestation, tool drift and client installation checks from handoff |
| T11 · commercial | Existing preview site, billing tests, workstation CI | Production Paddle configuration and validation of paid entitlement delivery, hosted portal, SBOM, signing, release gates and production deployment |
| Console and website | Three.js operations room, rotatable activity graph and reduced-motion support, plan table, case search, bilingual website guidance | Full interactive visualization, ATT&CK matrix, accessibility and multilingual review, real customer reviews with consent |
| Windows, macOS and Linux | Workstation build and smoke workflow. [Earlier branch run](https://github.com/faresadell/Ravnir/actions/runs/50458149369) | Verify each new commit. Unsigned bundles are previews. Endpoint builds, native confinement, signed updates and platform acceptance remain separate work |

## Additional engineering in FINAL_REPORT section 6b

- Validate parser coverage with licensed real datasets and measure false positives and negatives beyond Sigma.
- Review live memory acquisition and containment design. Keep approval requirements for collection and response.
- Add role-specific MFA enforcement, extended roles, WebAuthn, SAML, SCIM and live identity provider tests.
- Evaluate trusted timestamps, HSM/KMS signing, rootless runc and a separate KVM analysis environment.
- Test shared portal rate limits and deployment with Caddy and Docker.

## Deployment dependencies

Keep private keys outside the repository. Owner-controlled items in CODEX_HANDOFF section 3 and FINAL_REPORT section 6a remain tracked there. They include legal and seller verification, branding and optional ad changes, support mailbox testing, optional website AI credentials, provider and plan decisions, real customer reviews, certificate provisioning, Paddle, hosting, TLS, SMTP and licensing keys. Site changes here are source changes only.

## Integration checks

- Integration with 569a29b retained the portal configuration, vendor services and checkout work. The combined local regression run passed 348 tests and 555 subtests. It skipped 17 checks requiring external tools, isolation or IDS samples. The isolated email/network rerun after test worker cleanup passed 19 with four dependency skips. The runner restart test passed separately after a timeout in the informational CI suite.

- The consolidated console passed 49 Chromium steps. These cover server-side triage, team navigation, a narrow viewport, reduced motion, context-loss fallback, verifier, proposals, capture slices, intake and local TOTP QR. A synthetic loopback provider received exactly three calls for one approved review, returning two cited hypotheses. No quality claim for live inference.
- Focused assistant, Director, verifier and access checks passed 96 tests and 551 subtests. Two real runner tests exercised synthetic Suricata and forwarded Wazuh records and existing fast-log inputs. The portal, billing, website and platform regression run passed 79 tests. Node ran six interop tests.
- Windows x64, macOS Intel and Apple Silicon, and Linux x64 passed launcher and compatibility checks in [the eb4ad43 build](https://github.com/faresadell/Ravnir/actions/runs/50482295852). Confirm the artifact commit before use. That revision predates the model review batch and merged portal changes.
- The portal supports Paddle checkout and paid licence delivery in source. Production billing remains off pending configuration. The launch offer date follows site/site.json.

## Earlier diagnostic checks

- Production console build and draft site build completed. The focused Python run passed 170 tests and 547 subtests. Nine integration checks skipped because qpdf or TSK were unavailable. This run included the authorization matrix, API roles, synthetic evidence, preview, assistant, portal and site.
- Local provider tests used a fake model and mocked HTTP. The packet tests used synthetic field rows. The UI handoff test used a synthetic capture. No production evidence or external inference was used.
- Wider diagnostic runs in this environment, before installing local filesystem tools, reported billing 12 passed, Python e2e 19 passed and 2 skipped, and integration 152 passed, 464 skipped, 6 failures and 6 setup errors. Dependency trace tests require working external binaries and isolation. The focused real-filesystem rerun used relocated Debian e2fsprogs. It does not clear the full integration failures.
- Worker checks reported 8 passed and 384 skipped. All 293 graph checks skipped. The performance harness skipped SQLite because network namespaces were unavailable and PostgreSQL because psycopg was absent. No throughput claim. The standalone reference scripts in tests/tools need separate oracle environments and datasets. Pytest discovery alone does not run them.
- Chromium ran 47 checks against the production console build, API and runner with synthetic evidence. All passed, including preview, linked search, capture reference and attributed CSV intake.
