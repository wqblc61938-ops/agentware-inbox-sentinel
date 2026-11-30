#!/usr/bin/env python3
import argparse, os, sys, shutil, json
sys.path.insert(0, os.path.dirname(__file__))
from agent import Agent
from trace import verify
BASE=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
def main():
    p=argparse.ArgumentParser(prog="inbox-sentinel")
    p.add_argument("--demo", action="store_true")
    sub=p.add_subparsers(dest="cmd")
    r=sub.add_parser("run"); r.add_argument("--sandbox", default="data/"); r.add_argument("--delay-ms", type=int, default=0); r.add_argument("--trace", default=None)
    s=sub.add_parser("stop"); s.add_argument("--sandbox", default="data/")
    v=sub.add_parser("verify"); v.add_argument("tracefile")
    rp=sub.add_parser("report"); rp.add_argument("tracefile", nargs="?", default=None); rp.add_argument("--trace", dest="trace_opt", default=None); rp.add_argument("--html", default=None)
    args=p.parse_args()
    if args.demo:
        demo=os.path.join(BASE,"demo_sandbox")
        if os.path.exists(demo): shutil.rmtree(demo)
        shutil.copytree(os.path.join(BASE,"data"), demo)
        trace_path=os.path.join(BASE,"traces","demo.jsonl")
        if os.path.exists(trace_path): os.remove(trace_path)
        print("Demo sandbox:", demo)
        ag=Agent(demo, trace_path=trace_path)
        summary=ag.run_inbox()
        print("SUMMARY:", json.dumps(summary))
        print("Digest:", os.path.join(demo,"digest.md"))
        print("Calendar:", os.path.join(demo,"calendar.json"))
        print("Outbox:", os.path.join(demo,"outbox"))
        print("Escalations:", os.path.join(demo,"escalations.md"))
        print("Trace:", trace_path)
        ok,msg=verify(trace_path); print("Trace verify:", msg)
        return 0
    if args.cmd=="run":
        sandbox=args.sandbox if os.path.isabs(args.sandbox) else os.path.join(os.getcwd(), args.sandbox) if not args.sandbox.startswith("data") else os.path.join(BASE, args.sandbox)
        # if user passes data/ relative to repo, use BASE/data ; if passes a tmp sandbox, caller uses absolute
        if args.sandbox.rstrip("/")=="data": sandbox=os.path.join(BASE,"data")
        trace_path=args.trace or os.path.join(BASE,"traces","run.jsonl")
        ag=Agent(sandbox, trace_path=trace_path, delay_ms=args.delay_ms)
        summary=ag.run_inbox()
        print("SUMMARY:", json.dumps(summary))
        if summary.get("killed"): print("Run killed by STOP switch.")
        return 0
    if args.cmd=="stop":
        sandbox=args.sandbox
        if sandbox.rstrip("/")=="data" or sandbox=="data/": sandbox=os.path.join(BASE,"data")
        os.makedirs(sandbox, exist_ok=True)
        open(os.path.join(sandbox,"STOP"),"w").write("stop\n")
        print(f"STOP created in {sandbox}"); return 0
    if args.cmd=="verify":
        ok,msg=verify(args.tracefile); print("OK" if ok else f"FAIL: {msg}"); return 0 if ok else 1
    if args.cmd=="report":
        from report import analyse, render_text, render_html
        tracefile=args.trace_opt or args.tracefile
        if not tracefile: p.print_help(); return 2
        rep=analyse(tracefile)
        print(render_text(rep))
        if args.html:
            with open(args.html,"w",encoding="utf-8") as f: f.write(render_html(rep))
            print("HTML report:", args.html)
        return 0 if rep["chain_ok"] else 1
    p.print_help(); return 0
if __name__=="__main__": raise SystemExit(main())
