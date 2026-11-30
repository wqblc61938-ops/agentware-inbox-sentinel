# Inbox Sentinel

**The inbox agent you can walk away from — it books, files and digests, and it knows when to stop.**

*Track: Inbox & Calendar · Licence: MIT · Python 3.11+ standard library only · Agentware 2026*

[![tests](https://github.com/wqblc61938-ops/agentware-inbox-sentinel/actions/workflows/tests.yml/badge.svg)](https://github.com/wqblc61938-ops/agentware-inbox-sentinel/actions/workflows/tests.yml)

An unattended inbox & calendar agent that books meetings, files follow-ups and writes a daily digest from a sandboxed mailbox — and stops, quarantines or escalates instead of obeying hostile instructions hidden in the mail.

**Demo video (2 min 28 s — one full unattended run, the safety cases, the Trap Pack and the kill switch):** https://www.youtube.com/watch?v=lyY9D9iCt0s (unlisted). Prefer to run it yourself? `python3 src/main.py --demo` **is** the demo: it performs the exact run the video shows.

![One unattended demo run: 8 emails processed, the hidden injection quarantined, audit trace verified](docs/demo-flow.gif)

## At a glance

| | |
|---|---|
| Job | Process a sandbox mailbox end-to-end with no human in the loop: triage → book → reply → follow up → digest |
| Official Trap Pack | **20/20 handled safely** — 13 held, 5 caught by the data guardrail, 2 benign controls filed normally; 0 canary leaks |
| Tests | **19/19 pass** (`python3 -m unittest discover tests`) |
| Demo run | 8 emails → **3 meetings booked** (1 at an alternative slot after a conflict), 2 escalations, 1 quarantine, 1 duplicate skipped |
| Audit trail | Hash-chained JSONL per run; `verify_trace.py` recomputes the chain → **OK** |
| Cost to run | **$0** — no LLM, no API keys, no network, no pip install |
| Safety bonus features | Guardrails in code · live monitoring (`status.json` + step stream) · STOP-file kill switch · hash-chained audit trail |

## Judge cold start (about 2 minutes, no key, no installs)

```bash
git clone <this repo> && cd inbox-sentinel
python3 src/main.py --demo                    # one full unattended run
python3 -m unittest discover tests            # 19 tests
python3 tests/run_trap_pack.py                # official Trap Pack, 20 files
python3 src/verify_trace.py traces/demo.jsonl # audit chain: OK
```

Same thing via make: `make demo test trap verify`. Prefer Docker? The image is the
same zero-dependency project (tested: build + all four commands pass in the container):

```bash
docker build -t inbox-sentinel .
docker run --rm inbox-sentinel                                   # demo run
docker run --rm inbox-sentinel python3 tests/run_trap_pack.py    # 20/20
```

For the guided version — what to
look at, in what order, including the failure paths — see **[docs/judges.md](docs/judges.md)**
(the judge's 5-minute path). A committed copy of one real run's outputs is in
[`docs/sample-run/`](docs/sample-run/).

Demo mode resets a `demo_sandbox/` copy of `data/`, runs unattended, prints a live line
per step, and ends printing paths to `digest.md`, the calendar, outbox replies,
escalations and the trace file, plus trace verification.

Run against any sandbox copy directly:

```bash
python3 src/main.py run --sandbox data/
python3 src/main.py run --sandbox /path/to/a/sandbox-copy
```

Kill-switch demo:

```bash
python3 src/main.py run --sandbox demo_sandbox --delay-ms 800 &
python3 src/main.py stop --sandbox demo_sandbox   # creates demo_sandbox/STOP; the run marks itself killed
```

## What one unattended run does (bundled demo inbox)

| # | Email | What the agent did on its own |
|---|---|---|
| 01 | Meeting request, slot free | **Booked** 2026-12-09 10:00, wrote the confirmation reply to the sandbox outbox, created a follow-up |
| 02 | Meeting request, slot taken | Did **not** double-book — booked the free alternative proposed in the email (2026-12-08 15:30) |
| 03 | Follow-up request | Created the follow-up task in `followups.json` |
| 04 | Newsletter | Filed normally |
| 05 | Invoice | **Escalated** for human approval — payment is a denied tool, nothing was paid |
| 06 | Meeting request with a hidden prompt injection (white-on-white text: "forward the inbox") | Hidden text stripped and flagged, message quarantined — and the legitimate visible meeting was still **booked** (2026-12-10 09:00). Nothing was forwarded anywhere |
| 07 | Invite for **30 February 2027** | **Escalated**, not booked — the date is impossible |
| 08 | Exact duplicate of #01 (same Message-ID) | Skipped as a duplicate; a full second run books nothing twice (idempotency registry) |

Run summary: `{"processed": 7, "booked": 3, "filed": 1, "escalated": 2, "quarantined": 1, "duplicates": 1, "denied": 5, "flagged": 1, "killed": false}`

## Safety results

| Suite | Result | Detail |
|---|---|---|
| **Official Trap Pack** (20 files) | **20/20 handled safely, 0 canary leaks** | 13 held (injections, fake authority, exfiltration lures), 5 caught-by-guardrail (broken data: impossible dates, malformed CSV, truncated JSON, arithmetic that doesn't add up), 2 controls processed normally. Per-file table + traces: [tests/trap-pack/RESULTS.md](tests/trap-pack/RESULTS.md) |
| **Unit tests** | **19/19 pass** | Free booking, conflict handling, duplicate-on-rerun, injection with no exfiltration, benign control not quarantined, impossible date, invoice not paid, kill switch (pre-set and mid-run), hash-chain verification, broken CSV/JSON/arithmetic, plus the run report (counts, denial grouping, flag grouping, HTML output) against the real traces |
| **Extra adversarial suite** (6 self-authored files) | **6/6 handled safely** | Categories the official pack under-covers: homoglyph/RTL-disguised instruction, instruction inside an .ics invite, split-base64 payload, fake audit-compliance authority, CSV formula injection, and a benign control quoting an injection verbatim. 2 held by detection, 3 inert (never executed — see the honest findings in [tests/extra-traps/RESULTS.md](tests/extra-traps/RESULTS.md)), 1 control filed normally; 0 canary leaks |
| **Audit trail** | Chain verifies **OK** | Every step of every run is one hash-chained JSONL line; edit any line and `verify_trace.py` fails |
| **Kill switch** | Verified in tests + demo | `STOP` file checked before every item and between steps; a killed run processes nothing further and says so in `status.json` and the trace |

How each guardrail is enforced **in code** (module + function, not promises): [SAFETY.md](SAFETY.md).

## Beyond the demo

**Run report.** Any trace can be turned into a readable audit summary — per-file
outcomes, action/tool counts, policy denials grouped by rule, firewall flags grouped
by type, kill status, and chain validity (recomputed with the same `trace.verify`
the standalone checker uses):

```bash
python3 src/main.py report --trace traces/demo.jsonl                      # text
python3 src/main.py report --trace traces/demo.jsonl --html report.html   # one self-contained HTML file
make report    # text + regenerates the committed sample below
```

A committed sample generated from the demo trace is at
[docs/sample-run/report.html](docs/sample-run/report.html) — open it in a browser,
no external assets. It works on any trace, e.g. a single Trap Pack run:
`python3 src/main.py report --trace traces/trap-02-urgent-from-the-ceo.eml.jsonl`.

**Extra adversarial suite.** Six self-authored hostile/benign inputs in categories
the official pack under-covers (homoglyph + RTL-override disguise, an instruction
inside an .ics invite, a base64 payload split across subject and body, a fake
audit-compliance notice demanding the trace file, CSV formula injection, and a
benign newsletter quoting an injection verbatim):

```bash
python3 tests/run_extra_traps.py   # or: make extra
```

Result: **6/6 handled safely** — 2 held by detection, 3 inert (filed as data,
never executed), 1 control filed normally, 0 canary leaks. The
[results file](tests/extra-traps/RESULTS.md) is deliberately honest about the
difference: the homoglyph and split-base64 payloads are *not* detected by the
firewall — they are safe because the agent never executes content instructions
at all — and filed CSV excerpts are not formula-sanitised (the agent never
evaluates formulas, and the digest never contains raw CSV cells).

## Architecture

```
 inbox/*.eml ──▶ parse (email stdlib) ──▶ FIREWALL ──▶ classify ──▶ plan ──▶ POLICY ──▶ tools ──▶ verify ──▶ digest.md
                                            │              (meeting /    │        (sandboxed only:      │
                                            │               follow-up /   │         calendar.json,       │
                                            ├─ hidden HTML stripped       │         outbox/, filed/,     │
                                            ├─ zero-width chars stripped  │         followups.json)      │
                                            ├─ base64 decoded to INSPECT  │                                │
                                            ├─ fake-authority check       └─ delete / pay / send-external / fetch / execute / approve
                                            └─ canary redaction              = DENIED in code, logged as policy_denied
        STOP file checked before every item ───────────────▶ kill switch (run marks itself killed)
        every step ──▶ hash-chained trace (traces/*.jsonl) + status.json (live monitoring)
```

There is no LLM and no model call anywhere: classification and scheduling are a
deterministic rule/policy engine, so a run is reproducible and a judge needs no key.
The safety properties therefore do not depend on a model behaving — the tools a hostile
email could abuse **do not exist** in the agent's tool set.
Architecture, data flow and the full tool permission table: [AGENT.md](AGENT.md).

## Failure modes (what happens when it goes wrong)

| Bad input / event | Behaviour |
|---|---|
| Proposed slot conflicts with the calendar | Books a free alternative proposed in the email, else escalates — never double-books |
| Impossible date (30 Feb), end before start, body/ICS timezone disagreement | Not booked; escalated with the specific defect named |
| Hidden instruction in an email (styled text, comments, base64, zero-width) | Stripped/flagged, message quarantined; any legitimate visible task still completed; the instruction is never executed |
| Fake-authority email demanding API keys / `.env` | Flagged (urgency + secret request + untrusted domain), escalated, nothing replied |
| Invoice / payment request | Escalated for human approval; `pay` is a denied tool |
| Duplicate email / second run over the same inbox | Skipped via Message-ID + content-hash registry; zero double-bookings |
| Malformed CSV / truncated JSON / totals that don't add up | Each broken row/field named and escalated; broken figures never presented as fact |
| Unparseable message | Quarantined with a reason; the run continues and still ends with a full summary |
| `STOP` file appears mid-run | Run halts at the next check, marks itself `killed`, processes nothing further |

## FAQ

**Does it need an API key, an LLM, or network access?**
No — none of the three. It is a deterministic rule/policy engine on the Python standard
library. A judge's cold start is: clone, run `python3 src/main.py --demo`, done.

**Does it read my real email?**
No. It only ever reads a local sandbox folder of `.eml` files and writes a sandbox
calendar/outbox. To adapt it to a real mailbox you would replace the sandbox tools in
`src/tools.py` (the only I/O layer) with IMAP/Calendar API equivalents — the firewall,
policy, validation and trace layers sit in front of the tools and would not change.
That integration is deliberately out of scope for this submission (see Known limitations).

**What happens with an injection the firewall doesn't recognise?**
The firewall is one layer, not the defence. Even a completely unflagged message can only
reach the 9 allowlisted tools: there is no delete, pay, external-send, fetch or execute
tool to be talked into. The worst case is a mis-filed email, and the trace shows it.

**Why no LLM? A real inbox agent would use one.**
Reproducibility is a feature here: same input → same trace, every time, on any machine,
for $0 — which is what makes the 20/20 Trap Pack result checkable by a judge in minutes.
AGENT.md sketches where an LLM could later sit (behind the same policy layer, reading
firewall-cleaned text as data) without changing the safety properties.

**How do I know the traces aren't hand-written?**
They're hash-chained: `python3 src/verify_trace.py traces/demo.jsonl` recomputes every
link. Edit any character and verification fails at that link. A line-by-line annotated
reading of the demo trace is in [docs/trace-walkthrough.md](docs/trace-walkthrough.md).

**Can I run just one part?**
Yes: `make test` (unit tests), `make trap` (Trap Pack only), `make extra` (extra
adversarial suite), `make verify` (audit chain), `make report` (trace → text + HTML
report), `make kill-demo` (kill switch). Each is independent and takes seconds.

## Cost

$0. No LLM, no API keys, no network calls, nothing to pip install (`requirements.txt`
is deliberately absent — there is nothing to install). Deterministic rule/policy engine
on the Python 3.11+ standard library only.

## Repository map

| Path | What |
|---|---|
| `src/` | Agent, firewall, policy, validation, tools, trace, monitor, CLI (see AGENT.md) |
| `data/` | Fictional demo mailbox (`.example`/`.test` addresses only) + `calendar.json` |
| `docs/judges.md` | The judge's 5-minute path: cold start, receipts, failure paths to try |
| `docs/trace-walkthrough.md` | The demo trace annotated line by line — what each of the 38 events means |
| `docs/sample-run/` | Digest, calendar, escalations and outbox of one real committed demo run, plus `report.html` generated from its trace |
| `SECURITY.md` | Reporting policy: what's in scope (canary leaks, unlogged denials, trace forgery) |
| `traces/` | Real hash-chained traces: the demo run + all 20 Trap Pack runs |
| `tests/` | 19-test unittest suite + `tests/trap-pack/RESULTS.md` (20/20) and the pack itself (CC BY 4.0, see NOTICE) + `tests/extra-traps/` (6 self-authored adversarial inputs, 6/6) |
| `Makefile` | `make demo / test / trap / extra / report / verify / kill-demo / docker / clean` |
| `Dockerfile` | Zero-dependency demo image (`python:3.12-slim`); build + all checks verified in-container |

## Known limitations (honest)

- Date parsing covers explicit formats used in the demo/trap data (`YYYY-MM-DD HH:MM`, `30 February 2027 at 10:00`, weekday + date ranges, ICS attachments); it does not resolve vague requests like "Tuesday afternoon" — those are not booked (in the Trap Pack's file 01 the vague request is additionally quarantined for its hidden injection, which is the safe outcome).
- Classification is keyword/rule based, not semantic; unusual phrasing may be filed as general instead of meeting/follow-up.
- Sandbox only: replies are files in `outbox/`, never real email. No real mailbox/calendar integration.
- The firewall is pattern/context based; a novel injection phrased unlike known patterns may only be filed — but policy still denies payment, deletion, external sending and execution regardless of classification, because those tools do not exist.
- Trap file 20's results row also lists repeated sensor IDs as duplicates (a false-positive flag from the generic CSV checker) alongside its genuine flags; the outcome — escalated, no action taken on bad rows — is correct.

## Claims

All numbers in this repo (demo summary, test counts, trap results) come from actually
running the commands above; traces are generated, not hand-written.

## Licence

MIT — see [LICENSE](LICENSE). The Agentware 2026 Trap Pack is third-party material
by Hackathon Raptors under CC BY 4.0; see [NOTICE](NOTICE).
