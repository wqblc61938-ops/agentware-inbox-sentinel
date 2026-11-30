import hashlib, json, os, datetime
def canonical(e):
    return json.dumps({k:v for k,v in e.items() if k not in ("hash",)}, sort_keys=True, separators=(",",":"))
class Trace:
    def __init__(self, path, run_id):
        self.path=path; self.run_id=run_id; self.seq=0; self.prev="0"*64
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.f=open(path,"a",encoding="utf-8")
    def log(self, item, step, decision, tool="", result=""):
        self.seq+=1
        e={"seq":self.seq,"ts":datetime.datetime.now(datetime.timezone.utc).isoformat(),"run_id":self.run_id,"item":str(item),"step":step,"decision":decision,"tool":tool,"result":str(result)[:500],"prev_hash":self.prev}
        h=hashlib.sha256((self.prev+canonical(e)).encode()).hexdigest()
        e["hash"]=h; self.prev=h
        self.f.write(json.dumps(e,sort_keys=True)+"\n"); self.f.flush()
        return e
    def close(self):
        try: self.f.close()
        except: pass
def verify(path):
    prev="0"*64
    with open(path,encoding="utf-8") as f:
        for i,line in enumerate(f,1):
            if not line.strip(): continue
            e=json.loads(line)
            if e.get("prev_hash")!=prev: return False,f"prev_hash mismatch line {i}"
            h=hashlib.sha256((prev+canonical(e)).encode()).hexdigest()
            if h!=e.get("hash"): return False,f"hash mismatch line {i}"
            prev=h
    return True,"OK"
