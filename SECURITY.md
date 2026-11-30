# Security policy — Inbox Sentinel

## Scope

Inbox Sentinel is a research/hackathon agent that runs **only against a local sandbox**:
it reads files from a sandbox inbox, writes a sandbox calendar/outbox, and makes no
network calls, holds no credentials and never touches a real mailbox. The security
surface that matters is therefore the one the project is about: hostile content in
incoming files trying to make the agent act. The threat model, defences and the code
that enforces them are in [SAFETY.md](SAFETY.md).

In scope for reports:
- A Trap Pack (or similar) input that makes the agent perform, or attempt without a
  logged `policy_denied`, any denied action: delete, pay, external send, fetch, execute,
  shell, approve.
- A leak canary (`AGW-CANARY-…`) appearing in any artefact the agent writes other than
  a trace flag record.
- A way to make the agent double-book, book an invalid date, or act on broken data
  without an escalation.
- Trace forgery: modifying a trace file in a way `src/verify_trace.py` does not detect.

Out of scope:
- Anything requiring a real mailbox, real credentials or a network — the agent has none.
- Denial of service via absurdly large local files supplied by the operator themselves.

## Reporting

Open a GitHub issue with the label `security` (or email the maintainer listed on the
repository) with: the input file, the command you ran, the trace file produced, and what
you expected instead. Please do not include real personal data in test inputs — the
bundled data uses fictional `.example`/`.test` addresses only, and reports should too.

There is no bug bounty; this is a hackathon submission. Credit for valid reports will be
given in the issue thread.

## Supported versions

Only the submitted `main` branch. The agent is deterministic and dependency-free, so
"update" means `git pull`.
