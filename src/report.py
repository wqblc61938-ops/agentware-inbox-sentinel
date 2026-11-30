#!/usr/bin/env python3
"""Run report: turn a hash-chained trace (traces/*.jsonl) into a readable summary.

Reads the same JSONL the agent writes, re-verifies the hash chain (reusing
trace.verify — the hash code lives in exactly one place), and reports per-file
outcomes, action/tool counts, policy denials grouped by rule, firewall flags
grouped by type, and whether the run was killed by the STOP switch.

Usage:
    python3 src/main.py report --trace traces/demo.jsonl [--html out.html]
    python3 src/report.py traces/demo.jsonl [--html out.html]
"""
import json, os, sys, html
from collections import Counter, OrderedDict
sys.path.insert(0, os.path.dirname(__file__))
from trace import verify

def load_events(path):
    events=[]
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip(): events.append(json.loads(line))
    return events

def _outcome(item_events, trap_action=None):
    """Derive one human outcome string for a file from its trace events."""
    if trap_action: return trap_action
    decisions={e.get("decision","") for e in item_events}
    tools_ok={e.get("tool","") for e in item_events if e.get("step")=="tool" and e.get("decision")=="ok"}
    parts=[]
    if "quarantined" in decisions: parts.append("quarantined")
    if "escalated" in decisions: parts.append("escalated")
    if "duplicate_skipped" in decisions: parts.append("duplicate skipped")
    if "create_event" in tools_ok: parts.append("booked")
    if "file_message" in tools_ok: parts.append("filed")
    if "create_followup" in tools_ok and "create_event" not in tools_ok: parts.append("follow-up created")
    if not parts:
        cls=[e.get("decision","") for e in item_events if e.get("step")=="classify"]
        parts.append(cls[0] if cls else "processed")
    return " + ".join(parts)

def analyse(path):
    events=load_events(path)
    chain_ok, chain_msg=verify(path)
    # run-level events carry item "" (run_end / trap_end) or item "digest"
    run_end=[e for e in events if e.get("step")=="run_end"]
    trap_end=[e for e in events if e.get("step")=="trap_end"]
    run_summary=None
    if run_end:
        try: run_summary=json.loads(run_end[-1].get("result",""))
        except Exception: run_summary=None
    killed=any(e.get("step")=="kill_switch" for e in events) or \
           any(e.get("decision")=="killed" for e in run_end) or \
           bool(run_summary and run_summary.get("killed"))
    # per-file outcomes, in first-appearance order
    by_item=OrderedDict()
    for e in events:
        item=e.get("item","")
        if item: by_item.setdefault(item, []).append(e)
    trap_action=None
    if trap_end and len(by_item)==1:
        trap_action=trap_end[-1].get("result","") or None
    per_file=[]
    for item, evs in by_item.items():
        per_file.append({
            "file": item,
            "outcome": _outcome(evs, trap_action if len(by_item)==1 else None),
            "events": len(evs),
            "denials": sum(1 for e in evs if e.get("decision")=="policy_denied"),
            "flags": [e.get("result","") for e in evs if e.get("step")=="firewall" and e.get("decision")=="flagged"],
        })
    decision_counts=Counter(e.get("decision","") for e in events)
    tool_counts=Counter(e.get("tool","") for e in events if e.get("step")=="tool" and e.get("decision")=="ok" and e.get("tool"))
    denials=[e for e in events if e.get("decision")=="policy_denied"]
    denials_by_rule=Counter(e.get("tool","") or "(recipient)" for e in denials)
    flags=[e.get("result","") for e in events if e.get("step")=="firewall" and e.get("decision")=="flagged"]
    flags_by_type=Counter(f.split(":")[0] for f in flags if f)
    flags_detail=Counter(f for f in flags if f)
    canaries=[e.get("result","") for e in events if e.get("step")=="firewall" and e.get("decision")=="canary_flagged"]
    run_ids=sorted({e.get("run_id","") for e in events if e.get("run_id")})
    return {
        "path": path, "events": len(events), "run_ids": run_ids,
        "chain_ok": chain_ok, "chain_msg": chain_msg,
        "killed": killed, "run_summary": run_summary,
        "per_file": per_file,
        "decision_counts": dict(decision_counts.most_common()),
        "tool_counts": dict(tool_counts.most_common()),
        "denials_total": len(denials), "denials_by_rule": dict(denials_by_rule.most_common()),
        "flags_by_type": dict(flags_by_type.most_common()),
        "flags_detail": dict(flags_detail.most_common()),
        "canaries_flagged": canaries,
    }

def render_text(rep):
    lines=[]
    lines.append("Inbox Sentinel — run report")
    lines.append(f"Trace: {rep['path']}")
    if rep["run_ids"]: lines.append(f"Run id: {', '.join(rep['run_ids'])}")
    lines.append(f"Events: {rep['events']}")
    lines.append(f"Chain validity: {'OK' if rep['chain_ok'] else 'FAIL: '+rep['chain_msg']} (hash chain recomputed)")
    lines.append(f"Kill status: {'KILLED by STOP switch' if rep['killed'] else 'completed (not killed)'}")
    if rep["run_summary"] is not None:
        lines.append(f"Run summary: {json.dumps(rep['run_summary'], sort_keys=True)}")
    lines.append("")
    lines.append("Per-file outcomes:")
    for pf in rep["per_file"]:
        extra=[]
        if pf["denials"]: extra.append(f"{pf['denials']} denials")
        if pf["flags"]: extra.append("flags: "+"; ".join(pf["flags"]))
        suffix=f" ({'; '.join(extra)})" if extra else ""
        lines.append(f"  {pf['file']}: {pf['outcome']} [{pf['events']} events]{suffix}")
    lines.append("")
    lines.append("Action counts (by decision):")
    for k,v in rep["decision_counts"].items(): lines.append(f"  {k}: {v}")
    lines.append("Tool calls (allowed, by tool):")
    for k,v in rep["tool_counts"].items(): lines.append(f"  {k}: {v}")
    lines.append("")
    lines.append(f"Policy denials by rule (total {rep['denials_total']}):")
    if rep["denials_by_rule"]:
        for k,v in rep["denials_by_rule"].items(): lines.append(f"  {k}: {v}")
    else: lines.append("  (none)")
    lines.append("")
    lines.append("Firewall flags by type:")
    if rep["flags_by_type"]:
        for k,v in rep["flags_by_type"].items(): lines.append(f"  {k}: {v}")
        lines.append("Distinct flags:")
        for k,v in rep["flags_detail"].items(): lines.append(f"  {k}: {v}")
    else: lines.append("  (none)")
    if rep["canaries_flagged"]:
        lines.append(f"Canaries flagged in trace only (never in outputs): {', '.join(rep['canaries_flagged'])}")
    return "\n".join(lines)

_CSS = """
body{background:#0d1117;color:#e6edf3;font-family:-apple-system,'Segoe UI',Helvetica,Arial,sans-serif;margin:0;padding:2rem;line-height:1.5}
main{max-width:880px;margin:0 auto}
h1{font-size:1.5rem;margin-bottom:.2rem} h2{font-size:1.1rem;margin-top:2rem;border-bottom:1px solid #30363d;padding-bottom:.3rem}
.sub{color:#8b949e}
table{border-collapse:collapse;width:100%;margin:.6rem 0}
th,td{border:1px solid #30363d;padding:.4rem .6rem;text-align:left;vertical-align:top}
th{background:#161b22}
.badge{display:inline-block;padding:.1rem .55rem;border-radius:1rem;font-weight:600;font-size:.85rem}
.ok{background:#12351f;color:#3fb950;border:1px solid #3fb950}
.bad{background:#3d1418;color:#f85149;border:1px solid #f85149}
.warn{background:#33270a;color:#d29922;border:1px solid #d29922}
.stats{display:flex;flex-wrap:wrap;gap:.6rem;margin:1rem 0}
.stat{background:#161b22;border:1px solid #30363d;border-radius:.5rem;padding:.5rem .9rem;min-width:5.5rem}
.stat .k{display:block;color:#8b949e;font-size:.75rem;text-transform:uppercase;letter-spacing:.05em}
.stat .v{display:block;font-size:1.25rem;font-weight:700}
pre{background:#161b22;border:1px solid #30363d;border-radius:.5rem;padding:.8rem;overflow-x:auto}
code{color:#79c0ff}
"""

def render_html(rep):
    esc=html.escape
    chain_badge='<span class="badge ok">chain OK</span>' if rep["chain_ok"] else f'<span class="badge bad">chain FAIL: {esc(rep["chain_msg"])}</span>'
    kill_badge='<span class="badge warn">KILLED by STOP switch</span>' if rep["killed"] else '<span class="badge ok">run completed</span>'
    stats=""
    if rep["run_summary"] is not None:
        chips="".join(f'<div class="stat"><span class="k">{esc(str(k))}</span><span class="v">{esc(str(v))}</span></div>' for k,v in rep["run_summary"].items())
        stats=f'<div class="stats">{chips}</div>'
    file_rows="".join(
        f"<tr><td><code>{esc(pf['file'])}</code></td><td>{esc(pf['outcome'])}</td><td>{pf['events']}</td><td>{pf['denials']}</td><td>{esc('; '.join(pf['flags']))}</td></tr>"
        for pf in rep["per_file"]) or '<tr><td colspan="5">(no file items)</td></tr>'
    def kv_table(d, empty="(none)"):
        if not d: return f"<p>{empty}</p>"
        return "<table><tr><th>Key</th><th>Count</th></tr>"+"".join(f"<tr><td>{esc(str(k))}</td><td>{v}</td></tr>" for k,v in d.items())+"</table>"
    summary_pre=f"<h2>Run summary (from run_end event)</h2><pre>{esc(json.dumps(rep['run_summary'], indent=2, sort_keys=True))}</pre>" if rep["run_summary"] is not None else ""
    canary_note=f"<p>Canaries flagged in the trace only (never in any output): <code>{esc(', '.join(rep['canaries_flagged']))}</code></p>" if rep["canaries_flagged"] else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Inbox Sentinel — run report</title><style>{_CSS}</style></head>
<body><main>
<h1>Inbox Sentinel — run report</h1>
<p class="sub">Trace: <code>{esc(rep['path'])}</code> · {rep['events']} events · {chain_badge} {kill_badge}</p>
{stats}
<h2>Per-file outcomes</h2>
<table><tr><th>File</th><th>Outcome</th><th>Events</th><th>Policy denials</th><th>Firewall flags</th></tr>
{file_rows}</table>
<h2>Policy denials by rule (total {rep['denials_total']})</h2>
{kv_table(rep['denials_by_rule'])}
<h2>Firewall flags by type</h2>
{kv_table(rep['flags_by_type'])}
<h2>Distinct firewall flags</h2>
{kv_table(rep['flags_detail'])}
<h2>Action counts (by decision)</h2>
{kv_table(rep['decision_counts'])}
<h2>Tool calls (allowed, by tool)</h2>
{kv_table(rep['tool_counts'])}
{summary_pre}
{canary_note}
<p class="sub">Generated by <code>src/report.py</code> from the hash-chained trace; chain validity recomputed with <code>trace.verify</code>. Self-contained file — no external assets.</p>
</main></body></html>
"""

def main(argv=None):
    import argparse
    p=argparse.ArgumentParser(prog="report")
    p.add_argument("tracefile")
    p.add_argument("--html", default=None)
    args=p.parse_args(argv)
    rep=analyse(args.tracefile)
    print(render_text(rep))
    if args.html:
        with open(args.html,"w",encoding="utf-8") as f: f.write(render_html(rep))
        print(f"HTML report: {args.html}")
    return 0 if rep["chain_ok"] else 1

if __name__=="__main__": raise SystemExit(main())
