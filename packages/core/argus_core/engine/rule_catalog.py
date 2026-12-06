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
    "net_shell_external_connection": R(nature="pattern", logic="A socket with an external peer whose owning process is a shell or relay (sh, bash, nc, "
                                       "socat, ...). External = outside private, CGNAT, loopback, link-local, multicast and reserved ranges.",
                                       thresholds="none", benign="Interactive administrator sessions tunnelled through a shell", limits="Point-in-time /proc/net snapshot of one network namespace: short connections are missed; unowned sockets (no root) are not judged; a kernel rootkit can hide sockets."),
    "net_suspicious_executable_socket": R(nature="pattern", logic="A socket with an external peer, or a listener on all interfaces, owned by a process whose "
                                          "executable is deleted, memfd-backed or under /tmp, /var/tmp, /dev/shm or /run/shm.", thresholds="none",
                                          benign="Services whose package was upgraded while running; test builds", limits="Point-in-time /proc/net snapshot of one network namespace: short connections are missed; unowned sockets (no root) are not judged; a kernel rootkit can hide sockets."),
    "recycle_executable_deleted": R(nature="record_fact", logic="A Recycle Bin $I file whose original path ends in an executable or script extension; "
                                    "medium severity when the path is user-writable.", thresholds="none", benign="Users deleting installers and scripts",
                                    limits="One $I file per evidence item; the deleting account (folder SID) and the $R content are not read."),
    "task_user_writable_command": R(nature="record_fact", logic="A scheduled task Exec action whose command is under a user-writable folder (Users\\*\\AppData, "
                                    "Downloads, Desktop, Documents, Temp, ProgramData, Public) or starts with %TEMP%, %APPDATA%, %LOCALAPPDATA%, %PUBLIC%, %USERPROFILE%, %PROGRAMDATA%.",
                                    thresholds="none", benign="Per-user updaters (browsers, chat and meeting clients)", limits="The command is read as written; environment variables are not expanded."),
    "task_script_host_suspicious_args": R(nature="pattern", logic="A scheduled task that starts a script host or LOLBin (PowerShell, cmd, mshta, wscript, cscript, rundll32, regsvr32, "
                                          "certutil, bitsadmin, msiexec) with encoded commands, hidden windows, download calls or URLs in its arguments.", thresholds="none",
                                          benign="Management and monitoring agents", limits="Arguments are matched after redaction of secrets; obfuscation beyond these markers is not decoded."),
    "task_hidden": R(nature="record_fact", logic="Settings/Hidden is true in the task definition.", thresholds="none", benign="Several built-in Windows tasks",
                     limits="Says nothing about what the task does."),
    "jumplist_admin_share": R(nature="record_fact", logic="A Jump List path (DestList entry, or custom destinations link target) on another host's administrative share (\\\\host\\C$, ADMIN$, IPC$).",
                              thresholds="none", benign="Administrators working on remote hosts", limits="Records that an item was opened through an application, not by whom; the application (AppID) is not known from content."),
    "jumplist_user_writable_executable": R(nature="record_fact", logic="A Jump List path (DestList entry, or custom destinations link target) to an executable or script under a user-writable folder.", thresholds="none",
                                           benign="Portable tools and installers", limits="The path is as recorded; the file may since have moved or been deleted."),
    "jumplist_link_script_host_args": R(nature="pattern", logic="A custom destinations Jump List link whose target is a script host or LOLBin (as for "
                                        "task_script_host_suspicious_args) with encoded commands, hidden windows, download calls or URLs in its arguments.",
                                        thresholds="none", benign="Applications that offer scripted taskbar tasks",
                                        limits="Arguments are matched after redaction of secrets; the link runs only when the user clicks it, which the file does not record."),
    "pshist_credential_access": R(nature="pattern", logic="A PowerShell PSReadLine history command matching: LSASS dump tools or comsvcs MiniDump, procdump of lsass, reg save of SAM/SECURITY/SYSTEM, ntdsutil, shadow copy creation, Mimikatz/Rubeus/Kerberoast/DCSync command names. One finding per class, at its first line, with the count; severity high.", thresholds="1 command", benign="Authorised red-team or backup work", limits="History records what was typed, not that it ran or succeeded; no time, user or host in the file; matched on redacted text."),
    "pshist_anti_forensics": R(nature="pattern", logic="A PowerShell PSReadLine history command matching: wevtutil cl, Clear-EventLog/Remove-EventLog, Clear-History, deleting ConsoleHost_history, HistorySaveStyle SaveNothing, shadow copy or backup deletion, USN journal deletion, auditpol /clear. One finding per class, at its first line, with the count; severity high.", thresholds="1 command", benign="Lab cleanup and test machines", limits="History records what was typed, not that it ran or succeeded; no time, user or host in the file; matched on redacted text."),
    "pshist_defense_evasion": R(nature="pattern", logic="A PowerShell PSReadLine history command matching: Defender settings disabled or exclusions added, AMSI tampering strings, firewall turned off, WinDefend stopped, execution policy set to Bypass/Unrestricted. One finding per class, at its first line, with the count; severity high.", thresholds="1 command", benign="Administrators troubleshooting or deploying software", limits="History records what was typed, not that it ran or succeeded; no time, user or host in the file; matched on redacted text."),
    "pshist_in_memory_execution": R(nature="pattern", logic="A PowerShell PSReadLine history command matching: Invoke-Expression/IEX or reflective Assembly.Load. One finding per class, at its first line, with the count; severity medium (high on the same line as a download).", thresholds="1 command", benign="Installers and admin one-liners", limits="History records what was typed, not that it ran or succeeded; no time, user or host in the file; matched on redacted text."),
    "pshist_download": R(nature="pattern", logic="A PowerShell PSReadLine history command matching: WebClient, DownloadString/File/Data, Invoke-WebRequest/RestMethod, Start-BitsTransfer, certutil -urlcache, bitsadmin /transfer. One finding per class, at its first line, with the count; severity medium (high on the same line as IEX).", thresholds="1 command", benign="Routine downloads by administrators", limits="History records what was typed, not that it ran or succeeded; no time, user or host in the file; matched on redacted text."),
    "pshist_encoded_command": R(nature="pattern", logic="A PowerShell PSReadLine history command matching: -EncodedCommand with a base64 run of 20+ characters, or FromBase64String. One finding per class, at its first line, with the count; severity medium.", thresholds="1 command", benign="Management tooling", limits="History records what was typed, not that it ran or succeeded; no time, user or host in the file; matched on redacted text."),
    "pshist_lateral_movement": R(nature="pattern", logic="A PowerShell PSReadLine history command matching: Invoke-Command -ComputerName, Enter-/New-PSSession, PsExec, WMI/CIM Win32_Process creation, wmic /node:, winrs. One finding per class, at its first line, with the count; severity medium.", thresholds="1 command", benign="Remote administration", limits="History records what was typed, not that it ran or succeeded; no time, user or host in the file; matched on redacted text."),
    "pshist_persistence": R(nature="pattern", logic="A PowerShell PSReadLine history command matching: Register-/New-ScheduledTask, schtasks /create, New-Service, sc create, Run key writes. One finding per class, at its first line, with the count; severity medium.", thresholds="1 command", benign="Software deployment", limits="History records what was typed, not that it ran or succeeded; no time, user or host in the file; matched on redacted text."),
    "pshist_account_change": R(nature="pattern", logic="A PowerShell PSReadLine history command matching: net user /add, New-LocalUser, Add-LocalGroupMember, net localgroup administrators /add, Add-ADGroupMember. One finding per class, at its first line, with the count; severity medium.", thresholds="1 command", benign="Account administration", limits="History records what was typed, not that it ran or succeeded; no time, user or host in the file; matched on redacted text."),
    "pshist_discovery": R(nature="pattern", logic="A PowerShell PSReadLine history command matching: net group/user/localgroup with /domain or admins, nltest, Get-AD* cmdlets, SharpHound/BloodHound, whoami /all|/priv|/groups. One finding per class, at its first line, with the count; severity low.", thresholds="1 command", benign="Administrators and helpdesk", limits="History records what was typed, not that it ran or succeeded; no time, user or host in the file; matched on redacted text."),
    "shellbag_admin_share": R(nature="record_fact", logic="A ShellBags (BagMRU) folder path on another host's administrative share (\\\\host\\C$, ADMIN$, IPC$): the user's Explorer showed it.",
                              thresholds="none", benign="Administrators working on remote hosts", limits="Shows a folder was displayed, not which files were opened; one finding per share."),
    "ole_vba_macros": R(nature="record_fact", logic="A compound file (legacy Office) holding a VBA project with at least one module containing code "
                        "beyond Attribute lines; the source is decompressed per MS-OVBA, never run.", thresholds="1 module with code",
                        benign="Business templates and workbooks with macros", limits="P-code is not read; a stomped project's source may not match what runs."),
    "ole_vba_autoexec": R(nature="pattern", logic="A VBA procedure named like an auto-run entry point (AutoOpen, Document_Open, Workbook_Open, Auto_Close, ...); high "
                          "severity when the same module matches a risky call.", thresholds="none", benign="Templates that set up the document on open",
                          limits="Procedure names are matched in source text; event procedures on other objects are not resolved."),
    "ole_vba_suspicious_calls": R(nature="pattern", logic="VBA source matching shell or process creation, download objects, PowerShell, API declarations or "
                                  "Chr()/StrReverse/Base64 obfuscation markers.", thresholds="1 match per indicator",
                                  benign="Automation macros that call other programs", limits="Text matching on source; heavier obfuscation is not decoded."),
    "utmp_failed_login_burst": R(nature="pattern", logic="Five or more LOGIN_PROCESS records with the same remote source (the records the login stack writes "
                                 "to btmp for failed logins).", thresholds="5 records per source, whole file",
                                 benign="A user mistyping a password repeatedly; monitoring probes", limits="btmp keeps what PAM/sshd chose to log; rotation drops older records; no time window is applied."),
    "utmp_root_remote_login": R(nature="record_fact", logic="A USER_PROCESS record for root with a remote address or host name.", thresholds="none",
                                benign="Administrators who log in as root by policy", limits="Host names are what the login stack recorded, not resolved."),
    "utmp_zeroed_records": R(nature="pattern", logic="All-zero 384-byte records between the first and last valid record.", thresholds="1 record",
                             benign="A crash while a record was being written", limits="Zeros at the end (preallocation) are not reported; a careful wiper that removes records and compacts the file leaves no gap."),
    "utmp_time_reversal": R(nature="pattern", logic="A record more than an hour older than the record before it, outside recorded clock changes (NEW_TIME/OLD_TIME).",
                            thresholds="3600 s", benign="Clock corrections not recorded as NEW_TIME/OLD_TIME (NTP stepping at boot, VM restore)",
                            limits="Edits that keep time order are not detected."),
    "proc_memfd_executable": R(nature="record_fact", logic="A process whose /proc exe link points to an anonymous memory file ('/memfd:').", thresholds="none",
                               benign="Container runtimes (runc) and some packers", limits="Point-in-time /proc snapshot: short-lived processes are missed; a kernel rootkit can hide processes; unreadable links (no root) are not judged."),
    "proc_deleted_executable": R(nature="record_fact", logic="A process whose /proc exe link ends in ' (deleted)'.", thresholds="none",
                                 benign="A package upgrade replaced the binary of a running service", limits="Point-in-time /proc snapshot: short-lived processes are missed; a kernel rootkit can hide processes; unreadable links (no root) are not judged."),
    "proc_world_writable_executable": R(nature="record_fact", logic="A process whose executable is under /tmp, /var/tmp, /dev/shm or /run/shm.", thresholds="none",
                                        benign="Build, test and installer jobs", limits="Point-in-time /proc snapshot: short-lived processes are missed; a kernel rootkit can hide processes; unreadable links (no root) are not judged."),
    "proc_kernel_thread_masquerade": R(nature="pattern", logic="argv[0] in brackets like a kernel thread name while the parent PID is neither 0 nor 2 (kthreadd).",
                                       thresholds="none", benign="Rare; some daemons rename themselves for display", limits="Point-in-time /proc snapshot: short-lived processes are missed; a kernel rootkit can hide processes; unreadable links (no root) are not judged."),
    "proc_shell_under_service": R(nature="pattern", logic="A shell or network relay (sh, bash, nc, socat, ...) whose parent is a web, database, mail or similar "
                                  "service process.", thresholds="none", benign="Applications that run helper scripts through a shell", limits="Point-in-time /proc snapshot: short-lived processes are missed; a kernel rootkit can hide processes; unreadable links (no root) are not judged."),
    "proc_suspicious_cmdline": R(nature="pattern", logic="A process command line matching the shell-history pattern classes (reverse shell, download and "
                                 "execute, encoded payload, anti-forensics, ...).", thresholds="none", benign="Administrators and deployment scripts", limits="Point-in-time /proc snapshot: short-lived processes are missed; a kernel rootkit can hide processes; unreadable links (no root) are not judged."),
    "usn_executable_deleted": R(nature="record_fact", logic="A $UsnJrnl record with the FILE_DELETE reason for a name with an executable or script extension.",
                                thresholds="none", benign="Installers, updaters and cleanup of temporary files",
                                limits="Names and directory record numbers only (no full path without the $MFT); the journal is circular."),
    "usn_mass_rename_extension": R(nature="pattern", logic="Within one 5-minute window, RENAME_NEW_NAME records whose new names share one extension that is "
                                   "not in a common-extension list.", thresholds="≥ 100 renames in a fixed 5-minute window",
                                   benign="Sync, backup and media tools renaming in bulk", limits="Fixed windows can split a burst; only the part of the "
                                   "journal that was read and not yet purged is seen."),
    "usn_mass_deletion": R(nature="pattern", logic="Within one 5-minute window, FILE_DELETE records counted once each (on their CLOSE record).",
                           thresholds="≥ 500 deletions in a fixed 5-minute window", benign="Windows updates, cache cleaners, builds",
                           limits="Fixed windows can split a burst; weak on its own."),
    "mft_timestomp_si_before_fn": R(nature="pattern", logic="An $MFT file record whose $STANDARD_INFORMATION creation time is more than one second earlier "
                                    "than its $FILE_NAME creation time.", thresholds="> 1 s difference",
                                    benign="Installers, archive tools and copy utilities that restore original times on new files",
                                    limits="$FN times change on rename/move; the comparison uses the preferred (Win32) name only; not proof of tampering."),
    "mft_si_zero_subsecond": R(nature="pattern", logic="All four $STANDARD_INFORMATION times of a file have no sub-second part while its $FILE_NAME times do.",
                               thresholds="all four $SI times end in .0000000", benign="Files copied from FAT/exFAT; some archive extractors",
                               limits="One coincidental zero is ignored; only the full set triggers. Weak on its own."),
    "mft_deleted_user_writable_executable": R(nature="record_fact", logic="A no-longer-in-use $MFT record whose name has an executable or script extension "
                                              "and whose rebuilt path is in a user-writable location.", thresholds="none",
                                              benign="Removed installers, updater leftovers, cleaned temporary files",
                                              limits="The record keeps its last state until reused; the deletion time is not recorded; the path is rebuilt "
                                                     "from parent references and is marked <orphan> when a parent was reused."),
    "mft_internet_zone_executable": R(nature="record_fact", logic="A file with an executable or script extension whose resident Zone.Identifier stream "
                                      "says ZoneId 3 (Internet) or 4 (Restricted).", thresholds="ZoneId ≥ 3", benign="Software the user downloaded on purpose",
                                      limits="Only resident Zone.Identifier streams are read; some tools strip or never write the mark; URLs lose their "
                                             "query strings."),
    "shimcache_user_writable": R(nature="record_fact", logic="An AppCompatCache (ShimCache) entry of the current control set whose path is in a user-writable "
                                 "location (Downloads, AppData, Desktop, Documents, Temp, ProgramData, Public, Recycle Bin).", thresholds="none",
                                 benign="Per-user installers and updaters", limits="Presence only: not proof of execution; the time is the file's "
                                 "last-modified time; entries since the last shutdown are absent."),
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
                             benign="Legitimate macro workbooks", limits="The VBA source is read (MS-OVBA) when vbaProject.bin is readable, never run; p-code is not read."),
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
    # ---- Email (emailagents.py) ------------------------------------------------------------------------------------------------------------------
    "email_auth_failure": R(nature="record_fact", logic="The topmost Authentication-Results header records spf=fail/softfail, dkim=fail or dmarc=fail; high when DMARC failed.",
                            thresholds="none", benign="Forwarding and mailing lists break SPF/DKIM for legitimate mail",
                            limits="Only the topmost header is used: lower ones can be written by the sender. Whose system added it is shown (authserv-id)."),
    "email_display_name_spoof": R(nature="record_fact", logic="The From display name contains an address or domain other than the sending address's domain.",
                                  thresholds="none", benign="Delegated sending, some ticketing systems", limits="The From header itself is sender-written."),
    "email_reply_to_mismatch": R(nature="record_fact", logic="Reply-To domain differs from the From domain.", thresholds="none",
                                 benign="Mailing lists, ticketing, marketing platforms", limits="Both headers are sender-written."),
    "email_link_text_mismatch": R(nature="record_fact", logic="An HTML link whose visible text is a host name or URL for a different host than its href.",
                                  thresholds="none", benign="Click-tracking and link-protection services", limits="Links were not visited; redirects are not followed."),
    "email_risky_attachment": R(nature="record_fact", logic="An attachment with executable content (PE/ELF), a code-running or mountable extension, a double extension, "
                                "content that contradicts its extension, an Office macro project, an encrypted archive or risky archive members.",
                                thresholds="none; high for executable content, double extensions and type mismatches",
                                benign="Legitimate software distribution, macro workbooks", limits="Identified by signature and name only; not opened, unpacked or run."),
    # ---- Network logs (netlogagents.py) ---------------------------------------------------------------------------------------------------------
    "netlog_vpn_password_spray": R(nature="pattern", logic="Failed VPN logins for many distinct accounts from one address.", thresholds="≥ 5 accounts",
                                   benign="Shared egress (NAT, proxy)", limits="Only what the exported log recorded."),
    "netlog_vpn_brute_force": R(nature="pattern", logic="Failed VPN logins for one account from one address.", thresholds="≥ 10 failures", benign="Stale saved password",
                                limits="Only what the exported log recorded."),
    "netlog_vpn_success_after_failures": R(nature="pattern", logic="A successful VPN login from an address at or after its last failure, ordered by the log's own times.",
                                           thresholds="≥ 5 failures from the address", benign="A user mistyping repeatedly",
                                           limits="Same address is not proof of the same person; times without a zone are only ordered within this log."),
    "netlog_vpn_multiple_sources": R(nature="pattern", logic="Successful VPN logins for one account from several public addresses within a window.",
                                     thresholds="≥ 3 addresses within 60 minutes", benign="Mobile networks, roaming", limits="No location lookup is made."),
    "netlog_port_scan": R(nature="pattern", logic="Denied or unanswered connection attempts from one source to many ports of one host.", thresholds="≥ 20 ports",
                          benign="Vulnerability scanners, monitoring", limits="Only logged attempts are visible."),
    "netlog_host_sweep": R(nature="pattern", logic="Denied or unanswered connection attempts from one source to one port on many hosts.", thresholds="≥ 20 hosts",
                           benign="Inventory and monitoring tools", limits="Only logged attempts are visible."),
    "netlog_inbound_admin_allowed": R(nature="record_fact", logic="An allowed connection from a public address to an administration port (SSH, RDP, SMB, WinRM, VNC, "
                                      "Telnet, database ports) on a non-public address.", thresholds="none", benign="Deliberately exposed services",
                                      limits="Whether the service answered or a login followed is not in a connection log."),
    "netlog_large_outbound": R(nature="pattern", logic="Bytes sent from an internal address to one external destination, summed over the log.", thresholds="≥ 100 MiB",
                               benign="Backups, cloud sync, uploads", limits="Only sources that record bytes sent (Zeek conn/http, FortiGate)."),
    "netlog_beaconing": R(nature="pattern", logic="Allowed connections or proxy requests from one source to one destination at regular intervals (engine/parsers/netheur.py).",
                          thresholds="≥ 6 connections, coefficient of variation ≤ 0.10, mean ≥ 1 s", benign="Update checks, telemetry, monitoring",
                          limits="Times without a zone are only compared within this log."),
    "netlog_dns_tunnel_pattern": R(nature="pattern", logic="Many long distinct subdomains of one parent domain, or very long names (engine/parsers/netheur.py).",
                                   thresholds="≥ 10 distinct names with a first label ≥ 20 chars, or a label ≥ 50 / name ≥ 100 chars",
                                   benign="CDNs, security products", limits="The parent is the last two labels; public suffixes are not consulted."),
    "netlog_dns_nxdomain_burst": R(nature="pattern", logic="NXDOMAIN answers for one client over many distinct names.", thresholds="≥ 50 answers, ≥ 30 names",
                                   benign="Typos, search suffixes, misconfiguration", limits="Requires a log that records the response code."),
    "netlog_proxy_ip_host": R(nature="record_fact", logic="A web request that names a public IP address as its host and was not denied.", thresholds="none",
                              benign="Appliances and APIs addressed by IP", limits="Query strings are not kept."),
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
