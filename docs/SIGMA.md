# Sigma in ARGUS: exact supported feature set and validation

ARGUS evaluates Sigma rules **natively** (`packages/core/argus_core/engine/sigma.py`, ARGUS-authored from the public Sigma specification) over events
decoded by its **own** EVTX parser (`engine/parsers/evtx.py`). No third-party detection code runs in the product. A rule is either evaluated exactly
as written or **refused with a recorded reason**. It is never half-evaluated, and a refused rule is never reported as having run.

## Supported (and nothing else)

| Area | Supported | Semantics |
|---|---|---|
| Rule file | one YAML document per file, at most 256 KiB, at most 5,000 rules per run | multi-document collections are refused |
| logsource | `product: windows`; the `service` values in `SERVICES` and the `category` values in `CATEGORIES` (sigma.py) | a rule only sees events of its channel(s) and, for a category, its EventIDs; `process_creation` = Sysmon 1 **and** Security 4688 |
| Detection | map = AND; list of maps = OR; list of values = OR; keyword list (any EventData/UserData value contains a keyword) | |
| Values | strings with `*` `?` wildcards; `\` escapes `*`, `?` and `\` (any other `\` is literal, including a trailing one); numbers; booleans; `null` | |
| Case | string matching is **case-insensitive** (spec), numbers compare exactly | `Initiated: 'true'` matches Sysmon's `True` |
| `null` | matches an **absent** field **or an empty** `<Data/>` element | Sysmon writes "no value" as an empty element (for example `StartModule` of a thread that starts outside any module). SigmaHQ writes that concept both as `null` and as `''`, and ARGUS matches both |
| Modifiers | `contains` `startswith` `endswith` `all` `re` (with `i` `m` `s`) `cidr` `windash` `lt` `lte` `gt` `gte` `exists` | wildcards are added structurally, never by string concatenation |
| `windash` | as pySigma: every **switch-leading** `-` or `/` (`\B[-/]\b`) becomes each of `-` `/` U+2013 U+2014 U+2015, independently (all combinations) | a dash inside a word (`lsass-dump`) is not expanded; more than 3 switch positions in one value is refused, as in pySigma |
| Conditions | `and` `or` `not` parentheses, `1 of x*`, `all of x*`, `1 of them`, `all of them`; a list of conditions = OR | |
| Field mapping | Security 4688: `Image`←`NewProcessName`, `ParentImage`←`ParentProcessName`, `User`←`SubjectUserName`, `ProcessId`←`NewProcessId`; system fields `EventID` `Channel` `Provider_Name` `Computer` `Level` `EventRecordID` | other field names are looked up exactly, then case-insensitively, in EventData / flattened UserData |

## Refused (reported per rule with the reason, never evaluated)

aggregations (`| count()` ...), `near`, `timeframe`, correlation rules, the modifiers `base64` `base64offset` `utf16*` `wide` `fieldref` `expand`,
unmapped logsource services or categories, rules for other products (counted as *not applicable*), malformed YAML, files with no condition, a
condition naming no selection, invalid regular expressions or CIDRs.

On SigmaHQ `rules/windows` @ `9688134` (2,427 rule files), ARGUS compiles **2,335** and refuses **92**: 48 unmapped service, 33 unmapped category,
7 `base64offset`, 3 `fieldref`, 1 file too large.

## Validation against a reference implementation

The reference is **pySigma 2.3.0 + pysigma-backend-sqlite 2.3.0** (LGPL). It is test-only: it lives in its own virtualenv
(`tests/tools/requirements-reference.txt`), runs as a separate process (`tests/tools/sigma_oracle.py`), and is never part of the product.
The oracle's table uses `COLLATE NOCASE`: the backend renders plain strings as `field='value'`, which SQLite compares case-sensitively,
and that would contradict the spec. A field no event carries is added as NULL ("absent"), so the rule is still compared.

| Comparison | Events | Result |
|---|---|---|
| Generated (`tests/tools/sigma_differential.py`, `test_sigma_reference`) | positives built from each selection's own values, one negative per field | **2,300 / 2,300** rules agree; 1,987 reference matches; 4 rules the oracle cannot convert (keyword rules need a full-text column) |
| **Real** (`tests/tools/sigma_realdata.py`, `test_realdata_windows`) | 37,364 real records from EVTX-ATTACK-SAMPLES, decoded by ARGUS | **2,275** rules compared; 337 rules match 1,211 real events; **2,274** agree under each `null` convention (a different single rule differs in each) and **every** rule agrees under at least one |

Before this comparison ran on real data, it found two ARGUS defects. Both are fixed and have regression tests:
1. **`windash` did not expand `/`.** SigmaHQ `proc_creation_win_renamed_sysinternals_procdump` (`' /accepteula'`) therefore missed
   `procdump.exe -accepteula -ma lsass.exe` in an Atomic Red Team log: a false negative. The old code also expanded dashes inside words.
2. **A wildcard appended to a value ending in `\` was escaped by that backslash.** This showed up as 124 disagreements on generated events.

The two `null`-convention rules are `create_remote_thread_win_hktl_cactustorch` (`StartModule: null`) and
`create_remote_thread_win_susp_password_dumper_lsass` (`StartModule: ''`). In both cases the event has an empty `StartModule`. ARGUS reports
both detections, an Office process injecting into SysWOW64 and meterpreter hashdump injecting into lsass. pySigma's SQLite backend reports one or
the other, depending on how empty values are stored.

Run locally:

    python3 -m venv /tmp/ref && /tmp/ref/bin/pip install -r tests/tools/requirements-reference.txt
    ARGUS_SIGMA_ORACLE_PYTHON=/tmp/ref/bin/python ARGUS_REFERENCE_PYTHON=/tmp/ref/bin/python \
    ARGUS_SIGMA_REFERENCE_RULES=<sigma>/rules/windows ARGUS_EVTX_DATASET=<EVTX-ATTACK-SAMPLES> \
      python3 -m pytest -s tests/integration/test_sigma_reference.py tests/integration/test_realdata_windows.py

CI runs both in the gating `reference-validation` job, which fetches the pinned commits and fails on any skip.

## Limits that remain

- Keyword rules match EventData/UserData values only. The rendered event message is not available, because message DLLs are not rendered.
- Field mapping beyond 4688 (for example the Windows audit-policy field names used by other backends) is not implemented. Such rules are evaluated
  on the raw field names, so a rule written for a differently named field silently finds nothing. This is a coverage limit, not a wrong match.
- The `null` convention above is a deliberate choice for EVTX data and is documented here.
