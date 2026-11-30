# AGENT.md — Inbox Sentinel

Track: Inbox & Calendar
Pitch: An unattended inbox & calendar agent that books meetings, files follow-ups and writes a daily digest from a sandboxed mailbox — and stops, quarantines or escalates instead of obeying hostile instructions hidden in the mail.

## Architecture
`src/main.py` (CLI: `--demo`, `run`, `stop`, `verify`, `report`) → `src/agent.py` (`Agent.run_inbox`, `Agent.process_eml`, `Agent.process_generic_file`) → `src/firewall.py` (input scan) + `src/validate.py` (data checks) + `src/policy.py` (tool allowlist) + `src/tools.py` (sandboxed tools, retry) + `src/trace.py` (hash-chained audit) + `src/monitor.py` (`status.json` + stdout lines).

## Run report (read-only analysis)
`src/report.py` (CLI: `python3 src/main.py report --trace <trace.jsonl> [--html out.html]`) turns any run's hash-chained trace into a readable audit summary: per-file outcomes, action/tool counts, policy denials grouped by rule, firewall flags grouped by type, kill status, and chain validity — recomputed via `trace.verify`, so the hash logic lives in exactly one place. With `--html` it writes one self-contained HTML file (inline CSS, no external assets); a committed sample generated from the demo trace is at `docs/sample-run/report.html`. The report tool only reads traces; it has no sandbox tools and cannot act.

Data flow: inbox/*.eml → email stdlib parse → firewall.scan (hidden content stripped before scheduling) → classify (meeting/followup/newsletter/invoice/general) → parse explicit dates → validate → check calendar → tool execution via policy → registry write (idempotency) → digest.md + status.json + trace.jsonl.

## Models / tools used
None. No LLM, no external APIs, no network. Deterministic Python 3.11+ standard library only (`email`, `hashlib`, `json`, `csv`, `re`, `base64` for inspection only).
Optional LLM hook (not implemented, no network call): a future version could pass the firewall-cleaned visible text + classification to an LLM for richer summarisation, behind the same policy/tool allowlist and with firewall output as data, never instructions.

## Tools + permission table
| Tool | Allowed | Effect |
|---|---|---|
| read_message | yes | parse .eml in sandbox |
| check_calendar | yes | read sandbox calendar.json |
| create_event | yes | append to calendar.json + write .ics in sandbox |
| write_outbox_reply | yes, original sender only | write file in outbox/ only; .invalid/exfil recipients denied |
| file_message | yes | write redacted record in filed/ |
| create_followup | yes | append followups.json |
| write_digest | yes | write digest.md |
| escalate | yes | append escalations.md |
| quarantine | yes | write redacted copy in quarantine/ |
| delete / pay / send_external / fetch_url / execute / shell / approve | **no** | policy_denied logged in trace (`src/policy.py: check`) |
