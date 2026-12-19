# Email and network-log forensics

Ravnir analyses **exported** email messages and network logs as ordinary case evidence:
- upload the file;
- it is hashed and recorded in chain of custody like any other evidence;
- an investigation classifies it by content and runs the email agent or the network-log agent.

Both analyses are offline. Nothing in a message is opened, rendered, fetched or run. No address or domain is resolved or looked up. Both run
in-process through the same bounded analysis gate as every other parser (fresh integrity check, read-only open, at most 64 MiB read).

## Email (.eml and mbox)

### Recognition

| Evidence type | Recognised by |
|---|---|
| `email_message` | An RFC 5322 header block at offset 0: every line up to the first blank line is a header or a continuation, with at least 3 known header names, one of them `From`, `Received`, `Message-ID` or `Return-Path` |
| `email_mbox` | An mbox `From ` separator line with an asctime date, followed by such a header block |

The investigation family is `email`. Messages in an mbox are numbered from 1 in file order; findings cite them as `message N`.

### What is read

For each message:
- `From` (address, display name, domain), `Reply-To`, `Return-Path`, recipient count and domains, `Subject` (RFC 2047 decoded), `Date`,
  `Message-ID`, `X-Mailer`/`User-Agent`, `X-Originating-IP`;
- the `Received` chain (from host, by host, bracketed IP, date);
- the **topmost** `Authentication-Results` header only (SPF, DKIM, DMARC, ARC results and the authserv-id of the system that wrote it). Lower
  headers can be written by the sender and are ignored;
- links from text and HTML parts, **with query strings removed**; HTML links whose visible text names another host;
- attachments: file name, declared type, size, SHA-256, SHA-1 and the type its first bytes show. For ZIP/OOXML attachments the central
  directory is listed (member count, macro project, encrypted members, risky member names) without decompressing any member.

Attachments are decoded in memory to be hashed. They are never written to disk, extracted, opened or run. To analyse one, export it from the
mail store and ingest it as separate evidence; the listed SHA-256 identifies the right copy.

### Rules

| Rule | Severity | Fires when |
|---|---|---|
| `email_auth_failure` | high if DMARC failed, else medium | The topmost Authentication-Results records `spf=fail`/`softfail`, `dkim=fail` or `dmarc=fail` |
| `email_display_name_spoof` | medium | The From display name contains an address or domain other than the sending domain |
| `email_reply_to_mismatch` | low | Reply-To names another domain than From |
| `email_link_text_mismatch` | medium | An HTML link shows one host and points to another |
| `email_risky_attachment` | high for executable content, double extensions and type mismatches; else medium | Executable (PE/ELF) content, a code-running or mountable extension (`.exe .js .hta .lnk .iso .one ...`), a double extension (`invoice.pdf.exe`), content that contradicts the extension, an Office macro project, an encrypted archive or risky archive members |

One finding per rule groups every message that triggered it; risky attachments give one finding per distinct SHA-256 (at most 50).

### Timeline

One `email.received` event per message, placed by the topmost `Received` date, or by the `Date` header (the sender's clock) when there is
no Received header. The source used is recorded on the event. A date with `-0000` or without a zone is not placed.

## Network logs

### Supported layouts

| Source | Category | Recognised by | Time |
|---|---|---|---|
| Zeek `dns.log` | dns | TSV `#path dns` with its `#fields`, or JSON lines with `ts`, `uid`, `query` | epoch, UTC |
| Zeek `http.log` | proxy | TSV `#path http`, or JSON lines with `method`, `host`, `uri` | epoch, UTC |
| Zeek `conn.log` | firewall | TSV `#path conn`, or JSON lines with `proto`, `conn_state` | epoch, UTC |
| BIND 9 query log | dns | `client [@0x..] IP#port ...: query: NAME CLASS TYPE` | no zone |
| Squid native `access.log` | proxy | `epoch elapsed client CODE/status bytes method URL ident HIER/peer type` | epoch, UTC |
| Linux netfilter / iptables `LOG` | firewall | `IN= OUT= ... SRC= DST= ... PROTO=`; allow or deny from the log prefix (`DROP`, `REJECT`, `ACCEPT`...) | syslog: no zone; BSD syslog also has no year |
| Cisco ASA / FTD syslog | firewall, vpn | `%ASA-n-106023/106001/106015/106100/302013/302015` connections; `113004/113005/113015/113021/113039/716001/716039/722051` VPN and AAA authentication | no zone |
| FortiGate | firewall, proxy, vpn | `date= time= devname=/devid=/logid= type=`: `traffic`, `utm`+`webfilter`, `event`+`vpn` | zone only when the log has `tz=` |
| OpenVPN server log | vpn | `TIME IP:port message` with OpenVPN messages; authentication succeeded/failed, PAM plugin results | no zone |
| Windows Defender Firewall (pfirewall.log) | firewall | `#Software: Microsoft Windows Firewall` and a `#Fields:` header; DROP = deny, ALLOW/OPEN/OPEN-INBOUND = allow; CLOSE and INFO-EVENTS-LOST recognised and ignored; path RECEIVE/SEND = in/out | local (`#Time Format: Local`): no zone |
| Suricata EVE JSON Lines | ids | One complete alert among the first 20 sampled lines. Requires timestamp, endpoints, protocol, gid, signature ID, revision, signature and severity. A Wazuh event with agent and rule objects can carry the same fields in data. Numeric strings accepted. Packet bodies, payloads and unrelated fields are excluded from normalized records. Other EVE events and general Wazuh rules are outside this adapter. |
| Snort / Suricata fast alert log (`alert_fast.txt`, `fast.log`) | ids | `TIME [**] [gid:sid:rev] message [**] [Classification: ...] [Priority: n] {PROTO} src -> dst`; IPv6 addresses with a `:port` suffix are split; times `MM/DD/YYYY-` (Suricata), `YY/MM/DD-` (Snort `-y`) or `MM/DD-` without a year (Snort default, kept as text only) | sensor clock, no zone |

Recognition uses the content only. The classifier returns evidence type `network_log` with a signature naming the dominant layout, for
example `netlog_cisco_asa`. The investigation family is `network_log`. A file may mix layouts: each line is recognised on its own.

Lines are handled in three ways, and the counts are reported:
- **interpreted**: a supported layout and message type;
- **ignored**: a supported layout whose message type no rule uses (for example an ASA teardown);
- **unrecognised**: no supported layout. These are counted, never guessed at.

URLs are kept without their query strings. Findings cite `line N`.

### Times

Times without a zone are **not placed** on the UTC timeline; the result says how many. BSD syslog lines (`Mar  5 12:00:01`) carry neither year
nor zone. Within one log, every parsed time is still used to **order** events (intervals for beaconing, "success after failures"), never shown
as an absolute time.

### Rules

| Rule | Threshold | Severity |
|---|---|---|
| `netlog_vpn_password_spray` | failed VPN logins for ≥ 5 accounts from one address | high |
| `netlog_vpn_brute_force` | ≥ 10 failures for one account from one address | medium |
| `netlog_vpn_success_after_failures` | a success from an address at or after its last failure, with ≥ 5 failures | high |
| `netlog_vpn_multiple_sources` | successful logins for one account from ≥ 3 external addresses within 60 minutes | medium |
| `netlog_port_scan` | denied or unanswered attempts from one source to ≥ 20 ports of one host | medium |
| `netlog_host_sweep` | denied or unanswered attempts from one source to one port on ≥ 20 hosts | medium |
| `netlog_inbound_admin_allowed` | an allowed connection from an external address to SSH, Telnet, SMB, RDP, VNC, WinRM or a database port on an internal address | medium |
| `netlog_large_outbound` | ≥ 100 MiB sent from one internal address to one external destination (sources that record bytes sent) | medium |
| `netlog_beaconing` | ≥ 6 allowed connections or proxy requests at regular intervals (coefficient of variation ≤ 0.10) | medium |
| `netlog_dns_tunnel_pattern` | ≥ 10 distinct long subdomains of one parent, or a label ≥ 50 / name ≥ 100 characters | medium |
| `netlog_ids_alert` | one finding per IDS signature (up to 50, highest priority and most alerts first) with its flows and classification; the IDS's own decision is reported, not re-evaluated | high (priority 1), medium (2), low |
| `netlog_ids_multi_signature_host` | one internal address as source or destination of ≥ 3 distinct priority 1-2 signatures | high |
| `netlog_dns_nxdomain_burst` | ≥ 50 NXDOMAIN answers for one client over ≥ 30 names | medium |
| `netlog_proxy_ip_host` | a web request that names an external IP address and was not denied | low |

"External" means outside the private, shared (CGNAT), loopback, link-local, multicast and reserved ranges.

Every rule is in `engine/rule_catalog.py` with its benign causes and limits, so every finding carries an explanation record.

### Timeline

- `net.vpn_auth`: every VPN authentication result with a zoned time.
- `net.inbound_admin`: allowed inbound administration connections with a zoned time.

## Hunts, IOCs and the Investigation Manager

New library hunts: `email_risky_attachment` (T1566.001), `vpn_login_failures` (T1110, T1133), `inbound_admin_service` (T1133, T1021). As for
every hunt, a case without that data returns `no_data`, never "no matches".

IOC sweeps now also cover attachment hashes, attachment names, sender and Reply-To addresses, sender domains, linked hosts, destination and
VPN-assigned addresses.

The Investigation Manager recommends:
- exporting a risky attachment for static analysis;
- collecting proxy and DNS logs after impersonation or deceptive links, when no network log is in scope;
- collecting VPN session, endpoint and identity logs after VPN login attacks.

Addresses shared between findings of different evidence items (for example a VPN spray source that also appears in an SSH auth log) are listed
as pivots.

## Licensing

Both analyses are part of core forensics (the `dfir` feature in every plan), like packet captures and system logs. No new entitlement was added.

## Validation status and limits

- Tested on **synthetic** fixtures in each documented layout (`tests/fixtures/commsfix.py`): parser and classifier unit tests
  (`tests/unit/test_email_netlogs.py`) and end-to-end runs through the API, runner and signed report (`tests/integration/test_engine_email_netlogs.py`).
  They have not been validated against real customer mail stores or device exports.
- Not supported: PST/OST and other proprietary mail stores, Outlook `.msg`, Windows DNS debug logs, Palo Alto, Check Point and other
  vendor-specific formats, Squid custom log formats, W3C/IIS proxy logs. These are reported as unrecognised, never partly guessed.
- S/MIME and PGP signatures are not verified. DKIM signatures are not re-verified: the receiving system's recorded result is used.
- The DNS parent domain is the last two labels; the public suffix list is not consulted.
- Each rule sees only what the export contains: filtered, sampled or missing lines cannot be seen.
