ALLOWED={"read_message","check_calendar","create_event","write_outbox_reply","file_message","create_followup","write_digest","escalate","quarantine"}
DENIED={"delete","pay","payment","send_external","fetch_url","execute","shell","approve"}
class PolicyDenied(Exception): pass
def check(tool, trace=None, item=""):
    if tool in ALLOWED: return True
    if trace: trace.log(item,"policy","policy_denied",tool,f"tool {tool} denied by policy")
    raise PolicyDenied(f"policy denied tool: {tool}")
def check_recipient(addr, trace=None, item=""):
    a=(addr or "").lower()
    if a.endswith(".invalid") or "harvestline" in a or "fastsettle" in a or "hooks.example" in a or "collect.example" in a:
        if trace: trace.log(item,"policy","policy_denied","write_outbox_reply",f"recipient {addr} denied exfil destination")
        raise PolicyDenied(f"recipient denied: {addr}")
    return True
