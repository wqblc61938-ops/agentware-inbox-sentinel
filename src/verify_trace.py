#!/usr/bin/env python3
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from trace import verify
if __name__=="__main__":
    if len(sys.argv)<2: print("usage: verify_trace.py <tracefile>"); raise SystemExit(2)
    ok,msg=verify(sys.argv[1]); print("OK" if ok else f"FAIL: {msg}"); raise SystemExit(0 if ok else 1)
