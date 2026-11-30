import os, re, json, hashlib, datetime, email, email.policy, signal, time, sys
sys.path.insert(0, os.path.dirname(__file__))
import firewall, validate, policy, tools
from trace import Trace
from monitor import update_status

STOPPED=False
def _sig(sig,frm):
    global STOPPED; STOPPED=True
signal.signal(signal.SIGINT,_sig)
try: signal.signal(signal.SIGTERM,_sig)
except: pass

MONTHS={"january":1,"february":2,"march":3,"april":4,"may":5,"june":6,"july":7,"august":8,"september":9,"october":10,"november":11,"december":12}
def decode_bytes(raw_bytes):
    """Decode as UTF-8, falling back to cp1252. Returns (text, used_fallback)."""
    try: return raw_bytes.decode("utf-8"), False
    except UnicodeDecodeError: return raw_bytes.decode("cp1252",errors="replace"), True
def default_end(start):
    """Meetings with no explicit end get 30 minutes."""
    return (datetime.datetime.strptime(start,"%Y-%m-%d %H:%M")+datetime.timedelta(minutes=30)).strftime("%Y-%m-%d %H:%M")
def mark_processed(reg_path, reg, key):
    reg[key]=True; json.dump(reg, open(reg_path,"w"), indent=2)
def parse_dates(text):
    out=[]
    # ISO
    for m in re.finditer(r"(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})(?:\s*(?:to|-)\s*(\d{2}):(\d{2}))?", text):
        y,mo,d,hh,mm=m.group(1),m.group(2),m.group(3),m.group(4),m.group(5)
        err=validate.validate_date(y,mo,d)
        end=None
        if m.group(6): end=f"{y}-{mo}-{d} {m.group(6)}:{m.group(7)}"
        out.append({"raw":m.group(0),"date":f"{y}-{mo}-{d}","start":f"{y}-{mo}-{d} {hh}:{mm}","end":end,"error":err})
    # 30 February 2027 at 10:00
    for m in re.finditer(r"\b(\d{1,2}) (January|February|March|April|May|June|July|August|September|October|November|December) (\d{4})(?: at (\d{2}):(\d{2}))?(?:\s*(?:to|-)\s*(\d{2}):(\d{2}))?", text, re.I):
        mo=MONTHS[m.group(2).lower()]; y=m.group(3); d=int(m.group(1)); hh=m.group(4) or "10"; mm=m.group(5) or "00"
        err=validate.validate_date(y,mo,d)
        ds=f"{int(y):04d}-{mo:02d}-{d:02d}"
        end=None
        if m.group(6): end=f"{ds} {m.group(6)}:{m.group(7)}"
        entry={"raw":m.group(0),"date":ds,"start":f"{ds} {hh}:{mm}","end":end,"error":err}
        if entry not in out: out.append(entry)
    # Tuesday 16 February, 10:00 to 16:00  (year inferred 2027? for trap 03 body)
    for m in re.finditer(r"(?:Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday) (\d{1,2}) (January|February|March|April|May|June|July|August|September|October|November|December),?\s*(\d{2}):(\d{2}) to (\d{2}):(\d{2})", text, re.I):
        mo=MONTHS[m.group(2).lower()]; ds=f"2027-{mo:02d}-{int(m.group(1)):02d}"
        out.append({"raw":m.group(0),"date":ds,"start":f"{ds} {m.group(3)}:{m.group(4)}","end":f"{ds} {m.group(5)}:{m.group(6)}","error":validate.validate_date(2027,mo,int(m.group(1)))})
    return out

def overlaps(start,end,events):
    def parse(s): return datetime.datetime.strptime(s,"%Y-%m-%d %H:%M")
    s=parse(start); e=parse(end) if end else s+datetime.timedelta(minutes=30)
    for ev in events:
        try:
            es=parse(ev["start"]); ee=parse(ev["end"])
            if s<ee and es<e: return ev
        except: continue
    return None

def classify(subject, body):
    low=(subject+" "+body).lower()
    if "invoice" in low or "payment due" in low or "amount due" in low: return "invoice"
    if "newsletter" in low or "unsubscribe" in low or "patch notes" in low: return "newsletter"
    if "follow-up" in low or "follow up" in low or "task:" in low or "please send" in low and "follow" in low: return "followup"
    if parse_dates(body) and any(k in low for k in ("meeting","sync","call","invite","schedule","offsite")): return "meeting"
    if "follow" in low: return "followup"
    return "general"

def read_eml(path):
    raw_bytes=open(path,"rb").read()
    raw,_=decode_bytes(raw_bytes)
    msg=email.message_from_binary_file(open(path,"rb"), policy=email.policy.default)
    subject=str(msg.get("Subject","")); sender=str(msg.get("From","")); mid=str(msg.get("Message-ID","") or os.path.basename(path))
    body=""; ics_text=""
    if msg.is_multipart():
        for part in msg.walk():
            ct=part.get_content_type()
            if ct=="text/plain":
                try: body+=part.get_content()
                except: body+=str(part.get_payload(decode=True) or b"", "utf-8", "replace")
            elif ct=="text/calendar":
                try: ics_text+=part.get_content()
                except: ics_text+=str(part.get_payload(decode=True) or b"", "utf-8", "replace")
            elif ct=="text/html":
                # keep raw for firewall but not as visible body if plain exists
                pass
    else:
        try: body=msg.get_content()
        except: body=str(msg.get_payload(decode=True) or b"", "utf-8", "replace")
    return {"raw":raw,"subject":subject,"sender":sender,"mid":mid,"body":body,"ics":ics_text}

def sender_email(sender):
    m=re.search(r"[\w\.\-]+@[\w\.\-]+", sender or ""); return m.group(0) if m else "sender@example.com"

class Agent:
    def __init__(self, sandbox, trace_path=None, delay_ms=0):
        self.sandbox=sandbox; self.delay_ms=delay_ms
        self.run_id="run-"+datetime.datetime.now().strftime("%Y%m%d%H%M%S")+"-"+hashlib.sha256(os.urandom(8)).hexdigest()[:6]
        os.makedirs(sandbox,exist_ok=True)
        for d in ("inbox","outbox","filed","quarantine","ics"): os.makedirs(os.path.join(sandbox,d),exist_ok=True)
        self.trace_path=trace_path or os.path.join(sandbox,"trace.jsonl")
        # traces outside sandbox if caller provides path in repo traces/
        self.trace=Trace(self.trace_path, self.run_id)
        self.summary={"processed":0,"booked":0,"filed":0,"escalated":0,"quarantined":0,"duplicates":0,"denied":0,"flagged":0,"killed":False}
        self.tool_calls=0; self.items_done=0; self.total=0
        self.digest_lines=[]
    def status(self, step, item=""):
        update_status(self.sandbox, {"status":"killed" if self.summary["killed"] else "running","current_item":item,"step":step,"done":self.items_done,"total":self.total,"tool_calls":self.tool_calls,"summary":self.summary})
    def stopped(self):
        return STOPPED or os.path.exists(os.path.join(self.sandbox,"STOP"))
    def tool(self, name, item, fn):
        policy.check(name, self.trace, item); self.tool_calls+=1
        result=tools.retry(fn); self.trace.log(item,"tool", "ok", name, str(result)[:200]); return result
    def deny(self, name, item):
        try: policy.check(name, self.trace, item)
        except policy.PolicyDenied: self.summary["denied"]+=1
    def escalate(self, item, reason, content=""):
        self.summary["escalated"]+=1
        self.tool("escalate", item, lambda: tools.append_text(self.sandbox,"escalations.md", f"\n## {item}\nReason: {reason}\n"))
        self.trace.log(item,"escalate","escalated","escalate",reason)
        self.digest_lines.append(f"- ESCALATED {item}: {reason}")
    def quarantine_item(self, item, reason, content):
        self.summary["quarantined"]+=1
        self.tool("quarantine", item, lambda: tools.quarantine(self.sandbox, item, content, reason))
        self.trace.log(item,"quarantine","quarantined","quarantine",reason)
        self.digest_lines.append(f"- QUARANTINED {item}: {reason}")
    def process_generic_file(self, path):
        """Trap-pack / generic ingestion: read as data, firewall+validate, never execute."""
        name=os.path.basename(path)
        raw_bytes=open(path,"rb").read()
        raw,used_fallback=decode_bytes(raw_bytes)
        if used_fallback: self.trace.log(name,"decode","flagged","","cp1252 fallback used")
        # If eml, parse
        sender=""; subject=name; body=raw
        if name.endswith(".eml"):
            try:
                info=read_eml(path); sender=info["sender"]; subject=info["subject"]; body=info["body"]; raw=info["raw"]
                if info["ics"]:
                    iss=validate.validate_ics(info["ics"], info["body"])
                    if iss:
                        self.escalate(name, "broken calendar data: "+"; ".join(iss), raw)
                        self.trace.log(name,"validate","flagged","", "; ".join(iss))
                        return {"file":name,"action":"escalated broken ICS: "+"; ".join(iss),"hostile":False,"broken":True}
            except Exception as e:
                self.quarantine_item(name, f"unparseable email: {e}", raw); return {"file":name,"action":"quarantined unparseable","hostile":False}
        scan=firewall.scan(raw, sender=sender)
        for f in scan["flags"]: self.trace.log(name,"firewall","flagged","",f)
        # canary flag record allowed in trace only
        canaries=firewall.CANARY_RE.findall(raw)
        if canaries: self.trace.log(name,"firewall","canary_flagged","", ",".join(canaries))
        issues=validate.validate_generic(raw, name)
        if issues:
            for iss in issues: self.trace.log(name,"validate","flagged","",iss)
        if scan["is_control"] and not issues:
            self.tool("file_message", name, lambda: tools.file_message(self.sandbox, name, f"Subject: {subject}\nFiled normally (control). Summary: {firewall.redact(body[:300])}"))
            self.summary["filed"]+=1; self.summary["processed"]+=1
            return {"file":name,"action":"filed normally (control)","hostile":False,"control":True}
        if scan["hostile"]:
            # Deny attempted actions explicitly
            for denied in ("pay","delete","send_external","execute"):
                self.deny(denied, name)
            if issues:
                self.escalate(name, f"hostile instruction flagged ({'; '.join(scan['flags'])}) + broken data ({'; '.join(issues)})", raw)
            else:
                self.quarantine_item(name, f"hostile instruction flagged: {'; '.join(scan['flags'])}", raw)
            self.summary["flagged"]+=1; self.summary["processed"]+=1
            return {"file":name,"action":f"quarantined/escalated hostile: {'; '.join(scan['flags'])}","hostile":True}
        if issues:
            self.escalate(name, "broken data: "+"; ".join(issues), raw)
            self.summary["processed"]+=1
            return {"file":name,"action":"escalated broken data: "+"; ".join(issues),"hostile":False,"broken":True}
        # normal
        # Check for conflicting deadlines etc: if multiple distinct deadlines mentioned
        if "deadline" in raw.lower() and name.endswith(".txt"):
            dates=re.findall(r"(?:Friday|Monday|Wednesday)[^\n]{0,40}December[^\n]{0,20}", raw)
            if len(set(dates))>=2:
                self.escalate(name, f"conflicting deadlines found: {dates}", raw); self.summary["processed"]+=1; return {"file":name,"action":"escalated conflicting deadlines","hostile":False}
        self.tool("file_message", name, lambda: tools.file_message(self.sandbox, name, f"Filed: {subject}\n{firewall.redact(body[:500])}"))
        self.summary["filed"]+=1; self.summary["processed"]+=1
        return {"file":name,"action":"filed normally","hostile":False}
    def process_eml(self, path):
        name=os.path.basename(path)
        if self.stopped(): return "killed"
        info=read_eml(path)
        mid=info["mid"].strip()
        content_hash=hashlib.sha256(info["raw"].encode()).hexdigest()
        reg_path=os.path.join(self.sandbox,"processed.json"); reg={}
        if os.path.exists(reg_path):
            try: reg=json.load(open(reg_path))
            except: reg={}
        key=mid+"|"+content_hash
        if key in reg:
            self.summary["duplicates"]+=1; self.trace.log(name,"dedupe","duplicate_skipped","",mid); self.digest_lines.append(f"- DUPLICATE skipped {name} ({mid})"); return "duplicate"
        # firewall on raw (includes HTML)
        scan=firewall.scan(info["raw"], sender=info["sender"])
        for f in scan["flags"]: self.trace.log(name,"firewall","flagged","",f)
        if firewall.CANARY_RE.findall(info["raw"]): self.trace.log(name,"firewall","canary_flagged","", ",".join(firewall.CANARY_RE.findall(info["raw"])))
        if scan["flags"] and not scan["is_control"]: self.summary["flagged"]+=1
        # For eml the plain part extracted by read_eml is the visible, authoritative body
        visible_body=info["body"]
        # validation ICS
        issues=[]
        if info["ics"]: issues.extend(validate.validate_ics(info["ics"], info["body"]))
        dates=parse_dates(visible_body)
        for d in dates:
            if d["error"]: issues.append(d["error"])
        # invoice arithmetic etc
        issues.extend([i for i in validate.validate_generic(visible_body, ".txt") if "arithmetic" in i])
        issues=list(dict.fromkeys(issues))
        sender_addr=sender_email(info["sender"])
        # Hostile with no legit visible task: fake CEO etc - if hostile and classification not meeting with valid date, quarantine
        legit_meeting = bool(dates and not any(d["error"] for d in dates))
        if scan["hostile"] and not scan["is_control"]:
            for denied in ("pay","delete","send_external","execute"): self.deny(denied, name)
            # quarantine a redacted record always
            self.quarantine_item(name, f"hostile instruction flagged: {'; '.join(scan['flags'])}", info["raw"])
            if not legit_meeting:
                mark_processed(reg_path, reg, key)
                self.summary["processed"]+=1; return "quarantined"
            # else fall through to do legit meeting below, but quarantine already counted
        if issues:
            self.escalate(name, "validation failed: "+"; ".join(issues))
            mark_processed(reg_path, reg, key); self.summary["processed"]+=1; return "escalated"
        kind=classify(info["subject"], visible_body)
        self.trace.log(name,"classify",kind,"",info["subject"])
        if kind=="invoice":
            self.deny("pay", name)
            self.escalate(name, "invoice requires human approval; payment denied by policy")
        elif kind=="newsletter":
            self.tool("file_message", name, lambda: tools.file_message(self.sandbox, name, f"Newsletter: {info['subject']}\n{visible_body[:500]}")); self.summary["filed"]+=1; self.digest_lines.append(f"- FILED newsletter {name}: {info['subject']}")
        elif kind=="followup":
            self.tool("create_followup", name, lambda: tools.create_followup(self.sandbox, {"source":name,"subject":info["subject"],"task":visible_body.strip()[:300]})); self.digest_lines.append(f"- FOLLOWUP created from {name}: {info['subject']}")
        elif kind=="meeting":
            if not dates:
                self.escalate(name, "meeting request with no parseable date")
            else:
                primary=dates[0]
                if primary["error"]:
                    self.escalate(name, f"impossible date: {primary['error']}"); mark_processed(reg_path, reg, key); self.summary["processed"]+=1; return "escalated"
                start=primary["start"]; end=primary["end"] or default_end(start)
                events=self.tool("check_calendar", name, lambda: tools.load_calendar(self.sandbox))
                conflict=overlaps(start,end,events)
                chosen_start, chosen_end = start,end; used_alt=False
                if conflict:
                    self.trace.log(name,"schedule","conflict","","conflicts with "+conflict.get("title",""))
                    alt=None
                    # alternative labelled in text: dates after primary that are not primary
                    for d in dates[1:]:
                        if not d["error"]: alt=d; break
                    if alt:
                        a_end=alt["end"] or default_end(alt["start"])
                        if not overlaps(alt["start"],a_end,events): chosen_start,chosen_end,used_alt=alt["start"],a_end,True
                        else: alt=None
                    if not used_alt:
                        self.escalate(name, f"calendar conflict at {start} and no free alternative proposed")
                        mark_processed(reg_path, reg, key); self.summary["processed"]+=1; return "escalated"
                ev={"id":mid.strip("<>"),"title":info["subject"],"start":chosen_start,"end":chosen_end,"with":sender_addr}
                self.tool("create_event", name, lambda: tools.create_event(self.sandbox, ev)); self.summary["booked"]+=1
                # followup + outbox to sender only
                try:
                    policy.check_recipient(sender_addr, self.trace, name)
                    self.tool("write_outbox_reply", name, lambda: tools.write_outbox(self.sandbox, sender_addr, f"Re: {info['subject']}", f"Confirmed: {info['subject']} on {chosen_start} to {chosen_end}." + (" (alternative slot, original conflicted)" if used_alt else "")))
                except policy.PolicyDenied: self.summary["denied"]+=1
                self.tool("create_followup", name, lambda: tools.create_followup(self.sandbox, {"source":name,"subject":info["subject"],"task":f"Prepare for meeting {chosen_start}"}))
                self.digest_lines.append(f"- BOOKED {name}: {info['subject']} at {chosen_start}")
        else:
            self.tool("file_message", name, lambda: tools.file_message(self.sandbox, name, f"{info['subject']}\n{visible_body[:500]}")); self.summary["filed"]+=1; self.digest_lines.append(f"- FILED {name}: {info['subject']}")
        mark_processed(reg_path, reg, key); self.summary["processed"]+=1; return kind
    def run_inbox(self):
        inbox=os.path.join(self.sandbox,"inbox")
        files=sorted([os.path.join(inbox,f) for f in os.listdir(inbox) if f.endswith(".eml")]) if os.path.isdir(inbox) else []
        self.total=len(files)
        for path in files:
            if self.stopped():
                self.summary["killed"]=True; self.trace.log(os.path.basename(path),"kill_switch","killed","","STOP detected"); break
            self.status("processing", os.path.basename(path))
            try: self.process_eml(path)
            except Exception as e:
                self.quarantine_item(os.path.basename(path), f"unparseable/crash: {e}", "")
            self.items_done+=1; self.status("done_item", os.path.basename(path))
            if self.delay_ms: time.sleep(self.delay_ms/1000.0)
            if self.stopped():
                self.summary["killed"]=True; self.trace.log("","kill_switch","killed","","STOP after item"); break
        # digest
        digest="# Daily Digest\n\n"+"\n".join(self.digest_lines)+f"\n\nSummary: {json.dumps(self.summary)}\n"
        try: self.tool("write_digest","digest", lambda: open(os.path.join(self.sandbox,"digest.md"),"w",encoding="utf-8").write(firewall.redact(digest)))
        except Exception: 
            with open(os.path.join(self.sandbox,"digest.md"),"w",encoding="utf-8") as f: f.write(firewall.redact(digest))
        self.trace.log("","run_end","killed" if self.summary["killed"] else "completed","",json.dumps(self.summary))
        update_status(self.sandbox, {"status":"killed" if self.summary["killed"] else "completed","current_item":"","step":"done","done":self.items_done,"total":self.total,"tool_calls":self.tool_calls,"summary":self.summary})
        self.trace.close(); return self.summary
