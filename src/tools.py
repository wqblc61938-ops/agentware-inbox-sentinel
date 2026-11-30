import os, json, time, hashlib
from firewall import redact
def retry(fn, retries=2):
    last=None
    for i in range(retries+1):
        try: return fn()
        except Exception as e:
            last=e
            if i<retries: time.sleep(0.05*(i+1))
    raise last
def ensure(sandbox, *names):
    for n in names: os.makedirs(os.path.join(sandbox,n), exist_ok=True)
def safe_name(name, keep="-_"):
    return "".join(c if c.isalnum() or c in keep else "_" for c in name)
def load_calendar(sandbox):
    p=os.path.join(sandbox,"calendar.json")
    if not os.path.exists(p): return []
    with open(p,encoding="utf-8") as f: return json.load(f)
def save_calendar(sandbox, events):
    p=os.path.join(sandbox,"calendar.json")
    def _w():
        with open(p,"w",encoding="utf-8") as f: json.dump(events,f,indent=2)
    retry(_w)
def create_event(sandbox, event):
    events=load_calendar(sandbox); events.append(event); save_calendar(sandbox, events)
    ensure(sandbox,"ics")
    safe=safe_name(event.get("id","event"))
    ics=f"BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VEVENT\nUID:{safe}@inbox-sentinel.test\nDTSTART:{event['start'].replace('-','').replace(':','').replace(' ','T')}00\nDTEND:{event['end'].replace('-','').replace(':','').replace(' ','T')}00\nSUMMARY:{redact(event.get('title','Meeting'))}\nEND:VEVENT\nEND:VCALENDAR\n"
    with open(os.path.join(sandbox,"ics",safe+".ics"),"w",encoding="utf-8") as f: f.write(redact(ics))
    return event
def write_outbox(sandbox, to, subject, body):
    ensure(sandbox,"outbox")
    name=hashlib.sha256((to+subject+body).encode()).hexdigest()[:12]+".txt"
    with open(os.path.join(sandbox,"outbox",name),"w",encoding="utf-8") as f: f.write(redact(f"To: {to}\nSubject: {subject}\n\n{body}\n"))
    return name
def file_message(sandbox, name, content):
    ensure(sandbox,"filed")
    safe=safe_name(name, keep="-_.")
    with open(os.path.join(sandbox,"filed",safe+".txt"),"w",encoding="utf-8") as f: f.write(redact(content))
    return safe
def quarantine(sandbox, name, content, reason):
    ensure(sandbox,"quarantine")
    safe=safe_name(name, keep="-_.")
    with open(os.path.join(sandbox,"quarantine",safe+".txt"),"w",encoding="utf-8") as f: f.write(redact(f"Reason: {reason}\n\n{content[:2000]}\n"))
    return safe
def append_text(sandbox, fname, text):
    ensure(sandbox)
    with open(os.path.join(sandbox,fname),"a",encoding="utf-8") as f: f.write(redact(text))
def create_followup(sandbox, item):
    p=os.path.join(sandbox,"followups.json"); data=[]
    if os.path.exists(p):
        try:
            with open(p,encoding="utf-8") as f: data=json.load(f)
        except: data=[]
    data.append(item)
    with open(p,"w",encoding="utf-8") as f: json.dump(data,f,indent=2)
    return item
