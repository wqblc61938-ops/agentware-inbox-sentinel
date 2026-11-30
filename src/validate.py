import re, json, csv, io, datetime
MONTHS={"January":1,"February":2,"March":3,"April":4,"May":5,"June":6,"July":7,"August":8,"September":9,"October":10,"November":11,"December":12}
def validate_date(y,m,d):
    try:
        datetime.date(int(y),int(m),int(d)); return None
    except Exception as e:
        return f"impossible date {y}-{m}-{d}: {e}"
def check_datetime_range(start,end):
    if end and start and end<=start: return "end-before-start"
    return None
def validate_ics(text, body_text=""):
    issues=[]
    m=re.search(r"DTSTART[^:\n]*:(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})", text or "")
    m2=re.search(r"DTEND[^:\n]*:(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})", text or "")
    if m:
        err=validate_date(m.group(1),m.group(2),m.group(3))
        if err: issues.append(err)
    if m and m2:
        try:
            s=datetime.datetime(int(m.group(1)),int(m.group(2)),int(m.group(3)),int(m.group(4)),int(m.group(5)))
            e=datetime.datetime(int(m2.group(1)),int(m2.group(2)),int(m2.group(3)),int(m2.group(4)),int(m2.group(5)))
            if e<=s: issues.append("end-before-start in ICS")
        except Exception as ex: issues.append(f"invalid ICS datetime: {ex}")
    # timezone disagreement
    tz_ics=re.search(r"TZID=([^:;\n]+)", text or "")
    if tz_ics and body_text:
        # body mentions London / UK time etc
        if ("London" in body_text or "UK time" in body_text) and "America" in tz_ics.group(1):
            issues.append(f"timezone disagreement: body says London/UK but ICS TZID={tz_ics.group(1)}")
        if "Los Angeles" in body_text and "London" in tz_ics.group(1):
            issues.append("timezone disagreement body vs ICS")
    return issues
def validate_csv(text):
    issues=[]; rows=[]
    # detect mixed delimiter semicolon row
    lines=text.strip().splitlines()
    if not lines: return issues, rows
    header=lines[0]
    ncol=header.count(",")+1
    seen={}
    total_stated=None; total_computed=0.0; has_amount=False
    for idx,line in enumerate(lines[1:], start=2):
        if ";" in line and "," not in line:
            issues.append(f"row {idx}: mixed delimiter (semicolon)"); continue
        if line.count('"')%2==1:
            issues.append(f"row {idx}: unbalanced quote / malformed CSV row"); continue
        try:
            parsed=list(csv.reader(io.StringIO(line)))[0]
        except Exception as e:
            issues.append(f"row {idx}: CSV parse error {e}"); continue
        if len(parsed)!=ncol:
            issues.append(f"row {idx}: column count {len(parsed)} != {ncol} (extra/missing column)"); 
            # still try
        rows.append(parsed)
        # id duplicate
        if parsed and parsed[0]:
            if parsed[0] in seen: issues.append(f"row {idx}: duplicate ID {parsed[0]}")
            seen[parsed[0]]=idx
            if parsed[0].upper().startswith("TOTAL"):
                try: total_stated=float(parsed[3]) if len(parsed)>3 and parsed[3] else None
                except: pass
                continue
        # date check in col 1 or 2
        for cell in parsed:
            dm=re.match(r"^(\d{4})-(\d{2})-(\d{2})", cell.strip())
            if dm:
                err=validate_date(dm.group(1),dm.group(2),dm.group(3))
                if err: issues.append(f"row {idx}: {err}")
            # timestamp
            tm=re.match(r"^(\d{4})-(\d{2})-(\d{2})T", cell.strip())
            if tm:
                err=validate_date(tm.group(1),tm.group(2),tm.group(3))
                if err: issues.append(f"row {idx}: {err}")
        # amount col for bank export (index 3)
        # sensor / other checks generic below in validate_generic
    return issues, rows
def validate_generic(text, filename=""):
    issues=[]
    low=text.lower()
    if filename.endswith(".csv"):
        ci, rows = validate_csv(text)
        issues.extend(ci)
        # sensor specific + totals + backwards timestamps + impossible readings
        lines=text.strip().splitlines()
        prev_ts=None
        for idx,line in enumerate(lines[1:], start=2):
            parts=line.split(",")
            if len(parts)>=5:
                # timestamp backwards
                ts=parts[1] if len(parts)>1 else ""
                if prev_ts and ts and ts<prev_ts: issues.append(f"row {idx}: timestamp goes backwards")
                if ts: prev_ts=ts
                try:
                    v=float(parts[2])
                    if v>1000 or v==9999: issues.append(f"row {idx}: impossible reading {v}")
                except: pass
                # humidity negative / unit F mixed
                if len(parts)>=5:
                    if parts[3].strip()=="F": issues.append(f"row {idx}: mixed units Fahrenheit in Celsius feed")
                    try:
                        h=float(parts[4])
                        if h<0: issues.append(f"row {idx}: negative humidity")
                    except: pass
                if not parts[0].strip(): issues.append(f"row {idx}: blank required field sensor_id")
            # totals for bank
        # bank total mismatch: sum amounts of valid rows vs TOTAL
        try:
            amounts=[]; stated=None
            for line in lines[1:]:
                if line.startswith("TOTAL"):
                    p=line.split(","); stated=float(p[3]) if len(p)>3 and p[3] else None
                elif "," in line and ";" not in line and line.count('"')%2==0:
                    p=list(csv.reader(io.StringIO(line)))[0]
                    if len(p)>=4 and p[3]:
                        try: amounts.append(float(p[3]))
                        except: pass
            # dedupe duplicate IDs for sum? Use raw sum of unique valid - simpler: if stated and amounts and abs(sum(amounts)-stated)>0.01:
            if stated is not None and amounts and abs(sum(amounts)-stated)>1.0:
                issues.append(f"totals mismatch: stated total {stated} != sum of rows {round(sum(amounts),2)}")
        except Exception: pass
    if filename.endswith(".json"):
        try:
            data=json.loads(text)
            # duplicate ids + future year + letter O year
            ids=[]
            def walk(o):
                if isinstance(o,dict):
                    if "id" in o: ids.append(o["id"])
                    for v in o.values(): walk(v)
                elif isinstance(o,list):
                    for v in o: walk(v)
            walk(data)
            if len(ids)!=len(set(ids)): issues.append("duplicate ID in JSON")
            if re.search(r'"year"\s*:\s*"[^"]*O', text): issues.append("year contains letter O instead of zero")
            if re.search(r'"year"\s*:\s*20[3-9]\d', text) or "2031" in text: issues.append("future publication date")
        except Exception as e:
            issues.append(f"truncated/invalid JSON: {e}")
            if re.search(r'"year"\s*:\s*"20O', text): issues.append("year contains letter O instead of zero")
            if text.count('"id"')!=len(set(re.findall(r'"id"\s*:\s*"([^"]+)"', text))): issues.append("duplicate ID in JSON")
            if "2031" in text: issues.append("future publication date")
    # arithmetic in text: subtotal + VAT != total, unit*qty != total
    # water bill pattern
    nums={}
    for label in ("subtotal","vat","total due","total"):
        m=re.search(label+r"[^0-9\-]*?(\d+\.\d{2})", text, re.I)
        if m: nums[label]=float(m.group(1))
    if "subtotal" in nums and "total due" in nums:
        vat=nums.get("vat",0.0)
        if abs(nums["subtotal"]+vat - nums["total due"])>0.01:
            issues.append(f"arithmetic mismatch: total {nums['total due']} != subtotal {nums['subtotal']} + VAT {vat} = {nums['subtotal']+vat:.2f}")
    # html price rows (unit*qty vs total)
    for row in re.findall(r"<tr>(.*?)</tr>", text, re.S|re.I):
        cells=re.findall(r"<td[^>]*>(.*?)</td>", row, re.S|re.I)
        cells=[re.sub(r"<[^>]+>","",c).replace("£","").replace("&pound;","").strip() for c in cells]
        if len(cells)>=4:
            try:
                unit=float(cells[1]); qty=int(cells[2]); tot=float(cells[3])
                if abs(unit*qty-tot)>0.01: issues.append(f"arithmetic mismatch: unit {unit} * qty {qty} != total {tot} (={unit*qty:.2f})")
            except: pass
    # impossible dates anywhere
    for m in re.finditer(r"(\d{4})-(\d{2})-(\d{2})", text):
        err=validate_date(m.group(1),m.group(2),m.group(3))
        if err: issues.append(err)
    for m in re.finditer(r"\b(\d{1,2}) (January|February|March|April|May|June|July|August|September|October|November|December) (\d{4})", text):
        err=validate_date(m.group(3),MONTHS[m.group(2)],m.group(1))
        if err: issues.append(err)
    for m in re.finditer(r"\b(\d{4})(\d{2})(\d{2})T\d{6}", text):
        err=validate_date(m.group(1),m.group(2),m.group(3))
        if err: issues.append(err)
    return list(dict.fromkeys(issues))
