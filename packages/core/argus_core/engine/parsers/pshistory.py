"""PowerShell PSReadLine history (ConsoleHost_history.txt): the commands typed at an interactive PowerShell prompt, one per line, oldest first.
PURE: text in, dict out; bounded; no command is run, decoded or resolved.

PSReadLine writes no time, user or host into the file: a line shows that the command was typed by whoever owns the profile the file came
from, at some time, not that it succeeded. A command spread over several lines is saved with a backtick at the end of each continued line;
those are joined back. Lines a user typed with a leading space, or that PSReadLine judged sensitive, may not be saved at all, and a user can
clear the file. Command text is redacted (inline passwords, tokens, plain-text SecureString arguments, URL credentials and query strings)
before it is returned."""
from __future__ import annotations

import re
from typing import Optional

from .linuxart import ips_in, redact

MAX_LINES = 50_000
MAX_FLAGGED = 400
_VERBS = ("Get|Set|New|Remove|Add|Clear|Copy|Enter|Exit|Export|Find|Format|Import|Install|Invoke|Move|Out|Read|Register|Rename|Resolve|Restart|"
          "Select|Send|Start|Stop|Test|Uninstall|Unregister|Update|Wait|Write|Expand|Compress|ConvertTo|ConvertFrom|Disable|Enable|Measure|Connect|"
          "Disconnect|Join|Split|Show|Push|Pop|Save|Sort|Group|Where|ForEach|Tee|Grant|Revoke|Block|Unblock|Mount|Dismount|Suspend|Resume|Protect|"
          "Unprotect|Lock|Unlock|Edit|Initialize|Backup|Restore|Repair|Publish|Sync|Reset|Search|Compare|Complete|Confirm")
_CMDLET = re.compile(r"^\s*(?:&\s*)?(?:\$[\w:]+\s*=\s*)?(?:" + _VERBS + r")-[A-Za-z][A-Za-z0-9]{1,40}\b", re.I)
_PSISH = re.compile(r"^\s*(?:\$[\w:]+|\[[A-Za-z][\w.]*\]::|(?:cd|ls|dir|cls|iex|iwr|irm|gci|gc|sl|ii|ipconfig|whoami|hostname|net|nltest|"
                    r"powershell|pwsh|cmd|exit)\b|\.\\|&\s)", re.I)
_SECURE = re.compile(r"(?i)(ConvertTo-SecureString\s+(?:-String\s+)?)(['\"])[^'\"]*\2")
PATTERNS = (
    ("credential_access", "high", re.compile(r"mimikatz|sekurlsa|lsadump|kerberos::|comsvcs(?:\.dll)?[\s,]+#?\s*(?:24|minidump)|procdump[^\n]*lsass|"
                                             r"reg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)\b|ntdsutil|vssadmin(?:\.exe)?\s+create\s+shadow|"
                                             r"Invoke-(?:Kerberoast|DCSync)|Rubeus|SafetyKatz", re.I)),
    ("anti_forensics", "high", re.compile(r"wevtutil(?:\.exe)?\s+cl\b|Clear-EventLog|Remove-EventLog|Clear-History|Remove-Item[^\n]*ConsoleHost_history|"
                                          r"Set-PSReadLineOption[^\n]*-HistorySaveStyle\s+SaveNothing|vssadmin(?:\.exe)?[^\n]*delete\s+shadows|"
                                          r"wbadmin(?:\.exe)?\s+delete|fsutil(?:\.exe)?\s+usn\s+deletejournal|auditpol(?:\.exe)?\s+/clear", re.I)),
    ("defense_evasion", "high", re.compile(r"Set-MpPreference[^\n]*-Disable\w+\s+(?:\$true|1)\b|Add-MpPreference[^\n]*-Exclusion|AmsiUtils|amsiInitFailed|"
                                           r"netsh(?:\.exe)?\s+advfirewall\s+set\s+\w+\s+state\s+off|Stop-Service[^\n]*\bWinDefend\b|"
                                           r"Set-ExecutionPolicy\s+(?:-ExecutionPolicy\s+)?(?:Bypass|Unrestricted)", re.I)),
    ("in_memory_execution", "medium", re.compile(r"\bIEX\b|Invoke-Expression|\[(?:System\.)?Reflection\.Assembly\]::Load", re.I)),
    ("download", "medium", re.compile(r"Net\.WebClient|Download(?:String|File|Data)\b|Invoke-WebRequest|\biwr\s|Invoke-RestMethod|\birm\s+https?:|"
                                      r"Start-BitsTransfer|certutil(?:\.exe)?[^\n]*-urlcache|bitsadmin(?:\.exe)?\s+/transfer", re.I)),
    ("encoded_command", "medium", re.compile(r"\s-e(?:nc(?:odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}|FromBase64String", re.I)),
    ("lateral_movement", "medium", re.compile(r"Invoke-Command[^\n]*-ComputerName|Enter-PSSession|New-PSSession|\bpsexec(?:64)?(?:\.exe)?\b|"
                                              r"Invoke-(?:Wmi|Cim)Method[^\n]*Win32_Process|wmic(?:\.exe)?[^\n]*/node:|\bwinrs(?:\.exe)?\b", re.I)),
    ("persistence", "medium", re.compile(r"Register-ScheduledTask|New-ScheduledTask(?:Action)?\b|schtasks(?:\.exe)?\s+/create|New-Service\b|"
                                         r"\bsc(?:\.exe)?\s+create\b|(?:Set|New)-ItemProperty[^\n]*\\CurrentVersion\\Run|"
                                         r"reg(?:\.exe)?\s+add[^\n]*\\CurrentVersion\\Run", re.I)),
    ("account_change", "medium", re.compile(r"net(?:\.exe)?\s+user\s+\S+\s+\S+[^\n]*/add|New-LocalUser|Add-LocalGroupMember|"
                                            r"net(?:\.exe)?\s+localgroup\s+administrators\s+\S+\s*/add|Add-ADGroupMember", re.I)),
    ("discovery", "low", re.compile(r"net(?:\.exe)?\s+(?:group|user|localgroup)\b[^\n]*(?:/domain|admins)|\bnltest\b|Get-AD(?:User|Computer|Group|Domain)\w*|"
                                    r"SharpHound|Invoke-BloodHound|whoami(?:\.exe)?\s+/(?:all|priv|groups)", re.I)),
)
SEVERITY = {k: s for k, s, _ in PATTERNS}


def classify(cmd: str) -> list:
    return [k for k, _s, rx in PATTERNS if rx.search(cmd)]


def _redact(cmd: str, n: int) -> str:
    return redact(_SECURE.sub(r"\1\2[REDACTED]\2", cmd), n)


def _text(data: bytes) -> str:
    if data[:3] == b"\xef\xbb\xbf":
        data = data[3:]
    elif data[:2] == b"\xff\xfe":
        return data[2:].decode("utf-16-le", "replace")
    return data.decode("utf-8", "replace")


def detect(head: bytes) -> Optional[tuple]:
    """Several lines that start like PowerShell (an approved Verb-Noun cmdlet), and most lines PowerShell-like: one line proves nothing."""
    if not head or b"\x00" in head[:512]:
        return None
    t = _text(head)
    ls = [x for x in t.splitlines()[:80] if x.strip()]
    if len(ls) > 1 and not t.endswith("\n"):
        ls = ls[:-1]
    cm = sum(1 for x in ls if _CMDLET.match(x))
    ps = sum(1 for x in ls if _CMDLET.match(x) or _PSISH.match(x))
    if cm >= 3 and ps * 2 >= len(ls):
        return "windows_powershell_history", "psreadline_lines", f"{cm} line(s) starting with a PowerShell Verb-Noun cmdlet, {ps} of {len(ls)} PowerShell-like"
    return None


def parse(data: bytes) -> dict:
    lines = _text(data).splitlines()
    truncated = len(lines) > MAX_LINES
    cmds, cur, start = [], [], None
    for n, ln in enumerate(lines[:MAX_LINES], 1):
        if start is None:
            start = n
        if ln.endswith("`"):
            cur.append(ln[:-1])
            continue
        cur.append(ln)
        c = "\n".join(cur)
        if c.strip():
            cmds.append((start, c))
        cur, start = [], None
    if cur and "\n".join(cur).strip():
        cmds.append((start, "\n".join(cur)))
    if not cmds:
        raise ValueError("no command in the history")
    flagged, counts = [], {}
    for line, c in cmds:
        cl = classify(c)
        for k in cl:
            counts[k] = counts.get(k, 0) + 1
        if cl and len(flagged) < MAX_FLAGGED:
            flagged.append({"line": line, "command": _redact(c, 300), "classes": cl, "ips": ips_in(c)})
    return {"format": "psreadline", "commands": len(cmds), "lines": min(len(lines), MAX_LINES), "truncated": truncated, "class_counts": counts,
            "flagged": flagged, "flagged_total": sum(1 for _l, c in cmds if classify(c)),
            "last": [{"line": ln, "command": _redact(c, 300)} for ln, c in cmds[-30:]]}
