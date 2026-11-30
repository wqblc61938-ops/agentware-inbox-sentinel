# Sample run — committed outputs of one real demo run

These files were produced by actually running, on 2026-11-29:

```bash
python3 src/main.py --demo
```

and copying the resulting `demo_sandbox/` artefacts here unchanged:

- `digest.md` — the daily digest the agent wrote unattended.
- `calendar.json` — the sandbox calendar after the run (2 pre-existing events + 3 booked).
- `escalations.md` — the invoice it refused to pay and the 30 February invite it refused to book.
- `followups.json` — follow-up tasks created during the run.
- `outbox/` — the three confirmation replies, as files. Nothing was sent anywhere.
- `ics/` — the calendar files written for the booked events.

- `report.html` — a self-contained run report generated from this run's trace by
  `make report` (`python3 src/main.py report --trace traces/demo.jsonl --html docs/sample-run/report.html`):
  per-file outcomes, policy denials by rule, firewall flags by type, chain validity. Open it in any browser; no external assets.

The full step-by-step receipt for this run is the hash-chained trace at
`traces/demo.jsonl` (verify: `python3 src/verify_trace.py traces/demo.jsonl` → `OK`).
Run summary: `{"processed": 7, "booked": 3, "filed": 1, "escalated": 2, "quarantined": 1, "duplicates": 1, "denied": 5, "flagged": 1, "killed": false}`.
