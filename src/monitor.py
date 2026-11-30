import json, os
def update_status(sandbox, status):
    try:
        with open(os.path.join(sandbox,"status.json"),"w",encoding="utf-8") as f: json.dump(status,f,indent=2)
    except Exception: pass
    print(f"[{status.get('status')}] item={status.get('current_item')} step={status.get('step')} done={status.get('done')}/{status.get('total')} tools={status.get('tool_calls')}", flush=True)
