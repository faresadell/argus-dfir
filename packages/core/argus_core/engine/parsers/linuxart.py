"""Linux text artifacts, in process and bounded: /etc/passwd-style account files, crontab/cron.d files, and shell history (bash `#epoch` or zsh extended format).
Pure text parsing; no command is run and nothing is resolved. Secrets are never copied out: password hashes are not returned (only that one is present), and command text is passed through
`redact()` (inline passwords/tokens/Authorization headers/URL credentials) and truncated before it can reach a finding. Hostile input raises ValueError only."""
from __future__ import annotations

import re
from typing import Optional

MAX_LINES = 20000
_PASSWD = re.compile(r"^([A-Za-z_][A-Za-z0-9_.-]{0,31}):([^:\n]{0,200}):(\d{1,10}):(\d{1,10}):([^:\n]{0,200}):(/[^:\n]{0,200}|):([^:\n]{0,100})$")
_CRON5 = re.compile(r"^\s*((?:[\d*/,\-A-Za-z?]+\s+){4}[\d*/,\-A-Za-z?]+)\s+(.+)$")
_CRON_AT = re.compile(r"^\s*(@(?:reboot|yearly|annually|monthly|weekly|daily|midnight|hourly))\s+(.+)$")
_HIST_BASH_TS = re.compile(r"^#(\d{9,11})$")
_HIST_ZSH = re.compile(r"^: (\d{9,11}):\d+;(.*)$")
_SECRET = (
    (re.compile(r"(\b[a-z][a-z0-9+.-]*://[^\s?#'\"|;&]+)\?[^\s'\"|;&]*"), r"\1?[QUERY]"),       # URL query strings often carry keys
    (re.compile(r"(?i)(authorization:\s*(?:bearer|basic)\s+)\S+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(--?(?:password|passwd|pass|token|secret|api[-_]?key)[= ])\S+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b((?:password|passwd|token|secret|api[-_]?key)=)\S+"), r"\1[REDACTED]"),
    (re.compile(r"(://[^/\s:@]+:)[^@/\s]+@"), r"\1[REDACTED]@"),
    (re.compile(r"(\s-p)\S{3,}"), r"\1[REDACTED]"),
)
WRITABLE = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/")
_PATTERNS = (
    ("download_and_execute", re.compile(r"(?:curl|wget)\b[^|;&\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|(?:curl|wget)\b[^;&\n]*(?:-O|-o)\s*\S+[;&\s]+(?:chmod\s+\+x|sh\b|bash\b)")),
    ("encoded_payload", re.compile(r"base64\s+(?:-d|--decode)[^|\n]*\|\s*(?:ba|z|da)?sh\b|echo\s+[A-Za-z0-9+/=]{40,}\s*\|\s*base64")),
    ("reverse_shell", re.compile(r"/dev/tcp/|\bnc(?:at)?\b[^\n]*\s-e\s|\bbash\s+-i\b[^\n]*>&|socat\b[^\n]*exec:")),
    ("anti_forensics", re.compile(r"\bhistory\s+-[cw]\b|unset\s+HISTFILE|HISTFILE=/dev/null|rm\s+(?:-\w+\s+)*\S*(?:\.bash_history|\.zsh_history|/var/log/\S+)|\bshred\b|\bchattr\s+\+i\b")),
    ("privilege_or_account_change", re.compile(r"\buseradd\b|\badduser\b|\busermod\s+[^\n]*-aG\s*(?:sudo|wheel|root)|\bchmod\s+(?:u\+s|[0-7]?[4-7][0-7]{3}\b|\+s)|\bvisudo\b|NOPASSWD")),
    ("defense_evasion", re.compile(r"iptables\s+-F|ufw\s+disable|setenforce\s+0|systemctl\s+(?:stop|disable)\s+(?:auditd|rsyslog|apparmor|firewalld)")),
    ("persistence_edit", re.compile(r"\bcrontab\s+-|/etc/cron\.|/etc/rc\.local|systemctl\s+enable|\.ssh/authorized_keys")),
)


def redact(cmd: str, n: int = 160) -> str:
    for rx, rep in _SECRET:
        cmd = rx.sub(rep, cmd)
    cmd = "".join(c if 32 <= ord(c) < 127 else "?" for c in cmd)
    return cmd[:n] + ("..." if len(cmd) > n else "")


_IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")


def ips_in(cmd: str) -> list:
    out: list = []
    for m in _IPV4.findall(cmd):
        if m not in out:
            out.append(m)
    return out[:5]


def classify_cmd(cmd: str) -> list:
    return [name for name, rx in _PATTERNS if rx.search(cmd)]


def _lines(text: str) -> list:
    if "\x00" in text[:4096]:
        raise ValueError("binary content, not a text artifact")
    ls = text.splitlines()
    if len(ls) > MAX_LINES:
        ls = ls[:MAX_LINES]
    return ls


def parse_passwd(text: str) -> dict:
    ents, bad = [], 0
    for n, ln in enumerate(_lines(text), 1):
        if not ln.strip() or ln.startswith("#"):
            continue
        m = _PASSWD.match(ln)
        if not m:
            bad += 1
            continue
        pw = m.group(2)
        ents.append({"line": n, "user": m.group(1), "uid": int(m.group(3)), "gid": int(m.group(4)), "gecos": m.group(5)[:60], "home": m.group(6), "shell": m.group(7),
                     "inline_hash": pw not in ("x", "*", "!", "!!", "") and not pw.startswith("!")})       # the value itself is never returned
    if not ents:
        raise ValueError("no passwd-style entries")
    return {"format": "passwd", "entries": ents, "unmatched_lines": bad}


def parse_crontab(text: str) -> dict:
    ents, env, bad = [], 0, 0
    for n, ln in enumerate(_lines(text), 1):
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        if re.match(r"^[A-Z_][A-Z0-9_]*=", s):
            env += 1
            continue
        m = _CRON_AT.match(s) or _CRON5.match(s)
        if not m:
            bad += 1
            continue
        cmd = m.group(2).strip()
        ents.append({"line": n, "schedule": m.group(1)[:60], "command": redact(cmd), "ips": ips_in(cmd), "classes": [c for c in classify_cmd(cmd) if c != "persistence_edit"], "writable_path": any(w in cmd for w in WRITABLE),
                     "at_reboot": m.group(1) == "@reboot"})
    if not ents and not env:
        raise ValueError("no cron entries")
    return {"format": "crontab", "entries": ents, "env_lines": env, "unmatched_lines": bad}


def parse_history(text: str) -> dict:
    cmds: list = []
    pending: Optional[int] = None
    bad = 0
    for n, ln in enumerate(_lines(text), 1):
        z = _HIST_ZSH.match(ln)
        if z:
            cmds.append({"line": n, "epoch": int(z.group(1)), "command": z.group(2)})
            continue
        b = _HIST_BASH_TS.match(ln)
        if b:
            pending = int(b.group(1))
            continue
        if not ln.strip():
            continue
        cmds.append({"line": n, "epoch": pending, "command": ln})
        pending = None
    out = []
    for c in cmds:
        cmd = str(c["command"])
        cl = classify_cmd(cmd)
        out.append({"line": c["line"], "epoch": c["epoch"], "command": redact(cmd), "classes": cl, "ips": ips_in(cmd) if cl else []})
    if not out:
        raise ValueError("no history entries")
    return {"format": "shell_history", "entries": out, "timestamped": sum(1 for c in out if c["epoch"]), "unmatched_lines": bad}


def detect(head: bytes) -> Optional[tuple]:
    """(evidence_type, signature, detail) from the first bytes, or None. Needs several consistent lines: a single line proves nothing."""
    if not head or b"\x00" in head[:512]:
        return None
    try:
        t = head.decode("utf-8")
    except UnicodeDecodeError:
        t = head.decode("utf-8", "ignore")
    ls = t.splitlines()[:60]
    if len(ls) > 1 and not t.endswith("\n"):
        ls = ls[:-1]                                               # the head may cut the last line
    if sum(1 for x in ls if _PASSWD.match(x)) >= 3:
        return "linux_passwd", "passwd_lines", "at least three '/etc/passwd'-style 7-field account lines"
    if sum(1 for x in ls if _HIST_BASH_TS.match(x)) >= 2 or sum(1 for x in ls if _HIST_ZSH.match(x)) >= 2:
        return "linux_shell_history", "history_timestamps", "bash '#epoch' or zsh ': epoch:0;' history records"
    if sum(1 for x in ls if _CRON_AT.match(x) or (_CRON5.match(x) and re.match(r"^\s*(?:[\d*/,\-?]+\s+){4}[\d*/,\-?]+\s", x))) >= 2:
        return "linux_crontab", "cron_lines", "at least two cron schedule lines"
    return None
