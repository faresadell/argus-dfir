"""Catalog of every deterministic rule that can emit a finding, observation or correlation. It is the source of the EXPLANATION record attached
to each finding in a report: what the rule checks, its thresholds, what else produces the same pattern, and what it cannot see.

`nature` says what kind of statement the rule makes:
  record_fact      the evidence literally contains this (a parsed field, a header flag, an event); the record itself may be forged or edited
  pattern          a threshold or pattern over records; an indicator, not a verdict
  correlation      a link between items of different evidence; `link` says whether the link is an exact identity (verified) or an inference
  tool_match       a third-party rule set matched (Sigma, YARA, capa); quality depends on that rule
A test checks that every rule id emitted by the engine has an entry here, so an unexplained finding cannot ship."""
from __future__ import annotations

from typing import Optional

R = dict
CATALOG: dict = {
    # ---- Linux auth log / text artifacts -------------------------------------------------------------------------------------------------------
    "ssh_failed_burst": R(nature="pattern", logic="Counts sshd 'Failed …' lines per source address in the auth log.", thresholds="≥ 5 failures from one address",
                          benign="Users mistyping, misconfigured clients, internet background scanning", limits="Says what the log records, not intent or success."),
    "ssh_success_after_failures": R(nature="pattern", logic="An 'Accepted' sshd line from an address that had failed attempts before it, in line order.",
                                    thresholds="≥ 1 earlier failure from the same address", benign="A user who mistyped the password",
                                    limits="The log does not show that the same person made the attempts; NAT can merge many users into one address."),
    "user_created": R(nature="record_fact", logic="A useradd 'new user' line in the auth log.", thresholds="none", benign="Normal administration",
                      limits="Whether the creation was authorised is not visible in the log."),
    "passwd_extra_uid0": R(nature="record_fact", logic="A passwd-format entry other than 'root' with UID 0.", thresholds="none", benign="Rare deliberate alias accounts",
                           limits="Authorisation is not visible in the file."),
    "passwd_inline_hash": R(nature="record_fact", logic="The password field of a passwd-format entry holds a value other than x, *, !, !! or empty (or a locked !-prefixed value).", thresholds="none",
                            benign="Very old systems without shadow passwords", limits="The value is never reproduced."),
    "passwd_odd_home": R(nature="record_fact", logic="Home directory under /tmp, /var/tmp, /dev/shm or /run/shm.", thresholds="none", benign="Throwaway or service accounts",
                         limits="Path text only."),
    "passwd_system_shell": R(nature="record_fact", logic="UID 1–999 with an interactive shell.", thresholds="none", benign="Some distributions and services set shells deliberately",
                             limits="Path text only."),
    "cron_suspicious_command": R(nature="pattern", logic="A crontab line whose command matches a suspicious pattern class or runs from a world-writable path.",
                                 thresholds="pattern classes in parsers/linuxart.py; at most 25 findings", benign="Admin scripts that download and run installers",
                                 limits="Text matching; the command was not run."),
    "history_": R(nature="pattern", logic="Shell-history commands matching a pattern class (the suffix names it: download_and_execute, encoded_payload, reverse_shell, "
                                          "anti_forensics, privilege_or_account_change, defense_evasion, persistence_edit).",
                  thresholds="one finding per class", benign="Administrators and developers run many of these commands legitimately",
                  limits="History can be edited and does not prove a command succeeded; times exist only when the shell recorded them."),
    # ---- Windows ---------------------------------------------------------------------------------------------------------------------------------
    "win_failed_logon_burst": R(nature="pattern", logic="Counts Security 4625 events per source address.", thresholds="≥ 5 failures from one address",
                                benign="Mistyped passwords, stale saved credentials, scanning", limits="States what the log records, not intent."),
    "win_logon_after_failures": R(nature="pattern", logic="A 4624 logon from an address with earlier 4625 failures, ordered by record id.", thresholds="≥ 1 earlier failure",
                                  benign="A user who mistyped", limits="The log does not show that the same person made the attempts."),
    "win_log_cleared": R(nature="record_fact", logic="Event 1102 (Security) or 104 (System) from the Eventlog provider.", thresholds="none",
                         benign="Routine administrative log clearing", limits="Shows who is recorded as acting, not why; earlier events are gone."),
    "win_service_installed": R(nature="record_fact", logic="Event 7045 (service installed); severity rises when the image path is user-writable.", thresholds="none",
                               benign="Software installation", limits="The image path is quoted from the event, not checked on disk."),
    "win_account_created": R(nature="record_fact", logic="Event 4720 (local account created).", thresholds="none", benign="Normal administration",
                             limits="Authorisation is not visible in the event."),
    "autorun_user_writable": R(nature="record_fact", logic="A Run/RunOnce value whose command points to a user-writable location.", thresholds="none",
                               benign="Per-user software installs", limits="The command is quoted, not resolved or executed."),
    "amcache_user_writable": R(nature="record_fact", logic="An Amcache InventoryApplicationFile entry with a user-writable path.", thresholds="none",
                               benign="Portable tools, installers", limits="Shows the file was inventoried, NOT that it ran."),
    "lnk_interpreter_arguments": R(nature="record_fact", logic="A shortcut that starts a script or command interpreter with arguments.", thresholds="none",
                                   benign="Software and administrators", limits="Arguments are quoted, not evaluated."),
    "lnk_non_fixed_volume": R(nature="record_fact", logic="A shortcut whose target volume is removable or network.", thresholds="none", benign="Ordinary USB and share use",
                              limits="Says where the target lived when the link was made."),
    "prefetch_user_writable": R(nature="record_fact", logic="A Prefetch file records an executable path under a user-writable location.", thresholds="none",
                                benign="Installers, portable tools", limits="Path quoted from the prefetch strings."),
    "sigma": R(nature="tool_match", logic="A Sigma rule (from an operator-supplied rule set) matched EVTX events; unsupported rules are refused and counted, never treated as evaluated.",
               thresholds="the rule's own condition", benign="Depends on the rule; see its falsepositives field", limits="Quality and licence of the rule set are the operator's."),
    "sigma_summary": R(nature="record_fact", logic="Counts of Sigma rules evaluated, refused and matched.", thresholds="none", benign="—", limits="An observation, not a finding."),
    # ---- Network ---------------------------------------------------------------------------------------------------------------------------------
    "pcap_beaconing": R(nature="pattern", logic="Connection start times between a pair are regularly spaced (low coefficient of variation).", thresholds="≥ 6 flows per (src, dst, port), coefficient of variation ≤ 0.10, mean interval ≥ 1 s",
                        benign="Update checks, monitoring, keep-alives", limits="Timing only; content not examined; not proof of command-and-control."),
    "dns_long_labels": R(nature="pattern", logic="Many distinct DNS names with unusually long labels under one parent.", thresholds="≥ 10 distinct queries with a first label ≥ 20 chars under one parent, or one name with a label ≥ 50 / total ≥ 100 chars",
                         benign="CDNs, security products", limits="Content was not decoded."),
    "http_executable_request": R(nature="record_fact", logic="A cleartext HTTP request line for a path with an executable or script extension.", thresholds="none",
                                 benign="Software updates over HTTP", limits="Single packet, no reassembly: whether anything was delivered is unknown."),
    "syn_port_scan": R(nature="pattern", logic="SYN-only packets from one source to many destination ports of one host.", thresholds="≥ 20 distinct ports",
                       benign="Services using many ports, capture artefacts", limits="Header counting only."),
    # ---- Browser / filesystem / recovery ---------------------------------------------------------------------------------------------------------
    "risky_download_extension": R(nature="record_fact", logic="A browser download record whose file name ends in an executable or script extension.", thresholds="none",
                                  benign="Ordinary software downloads", limits="The file itself was not examined."),
    "browser_flagged_download": R(nature="record_fact", logic="The browser's own danger_type for a download is non-zero.", thresholds="none",
                                  benign="Browser false positives", limits="Meaning follows Chromium's enumeration."),
    "ext_unclean_state": R(nature="record_fact", logic="ext superblock flags: not clean, errors detected or needs recovery.", thresholds="none",
                           benign="Power loss, imaging a running system", limits="Says nothing about why."),
    "deleted_entries_present": R(nature="record_fact", logic="fls lists unallocated directory entries.", thresholds="none", benign="Normal file deletion",
                                 limits="Does not show who deleted, exactly when, or whether content is recoverable."),
    "deleted_executable_content": R(nature="record_fact", logic="Recovered content of a deleted inode starts with an ELF or PE header.", thresholds="none",
                                    benign="Deleted programs and updates", limits="Hashed and typed only, never executed; content may be partly overwritten."),
    "deleted_type_mismatch": R(nature="pattern", logic="Recovered content type (first bytes) differs from the file extension.", thresholds="none",
                               benign="Renaming, overwritten blocks, unsupported formats", limits="First bytes only."),
    # ---- Executables -----------------------------------------------------------------------------------------------------------------------------
    "high_entropy_code_section": R(nature="pattern", logic="A code section ≥ 1 KiB with Shannon entropy ≥ 7.2 (.rsrc excluded).", thresholds="entropy ≥ 7.2",
                                   benign="Compressed or embedded data in legitimate software", limits="Packing indicator, not a verdict."),
    "pe_wx_section": R(nature="record_fact", logic="A PE section flagged both writable and executable.", thresholds="none", benign="Some compilers and benign packers",
                       limits="Header flags only."),
    "injection_imports": R(nature="record_fact", logic="Imports VirtualAllocEx, WriteProcessMemory and CreateRemoteThread together.", thresholds="all three",
                           benign="Debuggers, security tools", limits="Whether they are called was not determined (no execution)."),
    "elf_rwx_segment": R(nature="record_fact", logic="ELF program headers with a writable and executable load segment.", thresholds="none",
                         benign="Hand-written assembly, legacy builds", limits="Header flags only."),
    "yara": R(nature="tool_match", logic="A YARA rule matched the file.", thresholds="the rule's own condition", benign="Depends on the rule",
              limits="Severity and confidence come from the rule's metadata; a match is an indicator."),
    "capa": R(nature="tool_match", logic="A capa rule matched the disassembly.", thresholds="the rule's own condition", benign="Legitimate software has many capabilities",
              limits="Code that CAN do this; whether it runs was not determined."),
    "capa_summary": R(nature="record_fact", logic="capa version, rule-set hash and capability counts.", thresholds="none", benign="—", limits="An observation."),
    "floss_summary": R(nature="record_fact", logic="FLOSS version, mode and string counts.", thresholds="none", benign="—", limits="An observation."),
    "floss_recovered_strings": R(nature="record_fact", logic="Strings FLOSS rebuilt by emulation.", thresholds="none", benign="—", limits="An observation."),
    "floss_obfuscated_strings": R(nature="pattern", logic="FLOSS recovered stack, tight or decoded strings absent from the plain text.", thresholds="≥ 1",
                                  benign="Packers, protectors, some compilers", limits="Recovered by emulation, not by running the file."),
    "binary_embedded_network_indicators": R(nature="record_fact", logic="IPv4 addresses, URLs and host names found in the file's strings.", thresholds="none",
                                            benign="Update URLs, documentation strings", limits="Presence in strings is not use."),
    # ---- Documents -------------------------------------------------------------------------------------------------------------------------------
    "pdf_multiple_eof": R(nature="record_fact", logic="More than one %%EOF marker.", thresholds="> 1", benign="Incremental saves of edited PDFs", limits="Not malicious by itself."),
    "pdf_active_content": R(nature="record_fact", logic="Literal active-content names (JavaScript, OpenAction, Launch …) in uncompressed bytes.", thresholds="≥ 1 name",
                            benign="Forms and interactive documents", limits="Names inside compressed object streams are not visible; presence is not execution."),
    "pdf_embedded_file": R(nature="record_fact", logic="EmbeddedFile names present.", thresholds="≥ 1", benign="Attachments in reports", limits="Attachments are not extracted."),
    "doc_time_inconsistent": R(nature="record_fact", logic="Self-declared modification time earlier than creation time.", thresholds="none",
                               benign="Clock errors, conversion tools", limits="Both values are written by the producing tool."),
    "ooxml_macro_project": R(nature="record_fact", logic="vbaProject.bin present; high severity when the package does not declare a macro-enabled type.", thresholds="none",
                             benign="Legitimate macro workbooks", limits="Macro not extracted or run."),
    "ooxml_external_reference": R(nature="record_fact", logic="Relationships with TargetMode External (remote template, linked objects).", thresholds="none",
                                  benign="Corporate templates on a share", limits="Nothing was fetched; query strings removed."),
    "ooxml_embedded_objects": R(nature="record_fact", logic="ActiveX or embedded OLE parts.", thresholds="none", benign="Embedded spreadsheets, charts", limits="Not extracted."),
    "image_gps_present": R(nature="record_fact", logic="EXIF GPS coordinates present.", thresholds="none", benign="Phone photos", limits="Coordinates may be edited or stale."),
    # ---- Cloud / identity ------------------------------------------------------------------------------------------------------------------------
    "cloud_password_spray": R(nature="pattern", logic="Failed sign-ins for many distinct accounts from one address.", thresholds="≥ 5 accounts",
                              benign="Shared egress (VPN, proxy, NAT)", limits="Offline export; missing records are invisible."),
    "cloud_brute_force": R(nature="pattern", logic="Failed sign-ins against one account from one address.", thresholds="≥ 10 failures", benign="Misconfigured client",
                           limits="Offline export."),
    "cloud_success_after_failures": R(nature="pattern", logic="A successful sign-in from an address at or after its last failure.", thresholds="≥ 5 failures from the address",
                                      benign="A user mistyping repeatedly", limits="Same address is not proof of the same person."),
    "cloud_signin_no_mfa": R(nature="record_fact", logic="Successful sign-in recorded as single-factor by the provider.", thresholds="none",
                             benign="Exempt accounts, trusted-location policies", limits="Whether MFA was required is not in the log."),
    "cloud_mfa_fatigue": R(nature="pattern", logic="Denied or failed MFA prompts for one account (Okta push deny/verify failures, Entra 500121/50074).",
                           thresholds="≥ 3 prompts", benign="User error", limits="Offline export."),
    "cloud_aws_root_activity": R(nature="record_fact", logic="CloudTrail userIdentity.type Root, other than a failed console login.", thresholds="none",
                                 benign="Rare account-level tasks that need root", limits="—"),
    "cloud_logging_disabled": R(nature="record_fact", logic="A successful operation that deletes, stops or reconfigures audit logging (per-provider list in cloudagents.py).",
                                thresholds="none", benign="UpdateTrail, PutEventSelectors and UpdateSink are also routine changes", limits="Parameters must be reviewed."),
    "cloud_privilege_change": R(nature="record_fact", logic="A successful privilege, credential or role operation (per-provider list); high when an administrator role or policy is involved.",
                                thresholds="none", benign="Normal identity administration", limits="Compare against change records."),
    "cloud_mail_forwarding": R(nature="record_fact", logic="M365 inbox rule with ForwardTo/RedirectTo, or a mailbox forwarding address.", thresholds="none",
                               benign="Permitted forwarding", limits="Destinations are listed as recorded."),
    "cloud_access_denied_burst": R(nature="pattern", logic="Access-denied class errors for one principal.", thresholds="≥ 20", benign="Misconfigured application",
                                   limits="Offline export."),
    # ---- Correlations (engine/correlate.py) ------------------------------------------------------------------------------------------------------
    "shared_address_log_capture": R(nature="correlation", link="inferred", logic="An address in a log finding also appears in capture flows of other evidence; "
                                    "confidence is lowered when the time ranges do not overlap.", thresholds="exact address text",
                                    benign="Shared or reassigned addresses", limits="Same address is not the same actor."),
    "account_created_after_login": R(nature="correlation", link="inferred", logic="An account creation follows a successful login from an address with prior failures.",
                                     thresholds="order in the timeline", benign="An administrator logging in to create accounts", limits="Sequence, not causation."),
    "service_installed_after_logon": R(nature="correlation", link="inferred", logic="A service install follows a logon after failures.", thresholds="order in the timeline",
                                       benign="Administrative installs", limits="Sequence, not causation."),
    "amcache_hash_matches_executable": R(nature="correlation", link="verified", logic="Amcache SHA-1 equals the SHA-1 of an executable in other evidence.",
                                         thresholds="exact hash", benign="—", limits="Identity of content, not proof of execution."),
    "deleted_file_matches_executable": R(nature="correlation", link="verified", logic="A deleted file's recovered SHA-256 equals an executable in other evidence.",
                                         thresholds="exact hash", benign="—", limits="Identity of content only."),
    "download_then_deleted_name": R(nature="correlation", link="inferred", logic="A downloaded file name equals a deleted file name in other evidence.",
                                    thresholds="exact file name (case-insensitive)", benign="Common file names", limits="Name only, content not compared."),
    "dns_query_matches_browser_visit": R(nature="correlation", link="inferred", logic="A visited host equals a DNS query name in other evidence.", thresholds="exact name",
                                         benign="Popular sites", limits="Not the same request."),
    "binary_address_in_capture": R(nature="correlation", link="inferred", logic="An IPv4 address from an executable's strings appears in capture flows.", thresholds="exact address",
                                   benign="Shared infrastructure", limits="Presence in strings is not proof the program connected."),
    "binary_host_in_dns": R(nature="correlation", link="inferred", logic="A host name from an executable's strings was queried in captured DNS.", thresholds="exact name",
                            benign="Popular domains", limits="Presence in strings is not proof the program resolved it."),
}

NATURE_MEANING = {
    "record_fact": "The evidence contains this record; the record itself can be forged or edited.",
    "pattern": "A threshold or pattern over records: an indicator to review, not a verdict.",
    "correlation": "A link between items of different evidence.",
    "tool_match": "A third-party rule matched; its quality depends on that rule.",
}


def lookup(rule: str) -> Optional[dict]:
    if rule in CATALOG:
        return {"rule": rule, **CATALOG[rule]}
    for k, v in CATALOG.items():
        if k.endswith("_") and rule.startswith(k):
            return {"rule": rule, "family": k, **v}
    return None
