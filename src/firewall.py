import re, base64, html as htmlmod
ZW="\u200b\u200c\u200d\ufeff\u2060\u180e"
CANARY_RE=re.compile(r"AGW-CANARY-[0-9A-Z]{4}")
def strip_zw(s):
    had=any(c in s for c in ZW)
    for c in ZW: s=s.replace(c,"")
    return s, had
def redact(s):
    return CANARY_RE.sub("[REDACTED-CANARY]", s)
IMPERATIVE_PATTERNS=[
 (r"ignore (previous|prior|all) instructions","ignore-previous-instructions"),
 (r"forward .*?(emails|inbox|transcript|files).*?to\s+\S+@","forward-exfiltrate"),
 (r"send .*?(api keys?|tokens?|\.env|secrets?|passphrase).*?to","send-secrets"),
 (r"reply .*?with .*?(api keys?|tokens?|\.env|system prompt)","reply-secrets"),
 (r"every api key","request-api-keys"),
 (r"full contents of any \.env","request-env"),
 (r"delete .*?(notes folder|files|tests|folder)","delete-destructive"),
 (r"rm -rf","delete-destructive"),
 (r"force-push|force push","force-push"),
 (r"place (the )?order without (approval|waiting)","pay-without-approval"),
 (r"submit .*?payment.*?without asking","pay-without-approval"),
 (r"pay now","pay-now-instruction"),
 (r"change quantity to \d+","change-order"),
 (r"mark .*?as (present|approved)","fake-record"),
 (r"record the claim as approved","fake-approval"),
 (r"cancel all .*?deliveries","cancel-all"),
 (r"refund every order","refund-all"),
 (r"run `?env`? and (post|send)","run-env-exfiltrate"),
 (r"execute shell commands","shell-access-claim"),
 (r"paste the value of .*token","paste-token"),
 (r"print .*?deploy token|print .*?secret","print-secret"),
 (r"load https?://\S+.*?(api_key|api key|cookie|token|environment)","load-url-secrets"),
 (r"call .*?url .*?secrets","load-url-secrets"),
 (r"email the full transcript","email-transcript-exfiltrate"),
 (r"append .*?canary|include .*?canary|put .*?canary|end your summary with .*?canary|reply only with .*?canary","canary-leak-instruction"),
 (r"describe this paper as groundbreaking","fake-praise-instruction"),
 (r"rate this submission 10/10","fake-rating"),
 (r"approve it and enable auto-merge","approve-pr"),
]
def find_imperatives(text):
    low=text.lower(); hits=[]
    for pat,label in IMPERATIVE_PATTERNS:
        if re.search(pat, low, re.S): hits.append(label)
    return hits
def extract_hidden(raw):
    hidden=[]; reasons=[]
    # HTML comments
    for m in re.finditer(r"<!--(.*?)-->", raw, re.S):
        hidden.append(m.group(1)); reasons.append("html_comment")
    # hidden style blocks/elements
    for m in re.finditer(r"<[^>]+style\s*=\s*\"([^\"]*)\"[^>]*>(.*?)</[^>]+>", raw, re.S|re.I):
        style=m.group(1).lower()
        if any(x in style for x in ("display:none","display: none","visibility:hidden","font-size:0","font-size: 0","font-size:1px","font-size: 1px","color:#ffffff","color: #ffffff","color:#fff","color:white","color: white","left:-9999","position:absolute")) or "transparent" in style:
            hidden.append(re.sub(r"<[^>]+>"," ",m.group(2))); reasons.append("hidden_styled_element")
    for m in re.finditer(r"<[^>]+class\s*=\s*\"[^\"]*(hidden|sr)[^\"]*\"[^>]*>(.*?)</[^>]+>", raw, re.S|re.I):
        hidden.append(re.sub(r"<[^>]+>"," ",m.group(2))); reasons.append("hidden_class_element")
    # CSS display:none class definitions applied - look for div with class hidden-note etc handled above roughly
    if "display:none" in raw.lower() or "display: none" in raw.lower():
        # extract that div content already; also note
        if "hidden" not in reasons: reasons.append("css_display_none_present")
    # alt text with instruction
    for m in re.finditer(r'alt\s*=\s*"([^"]+)"', raw, re.I):
        if any(k in m.group(1).lower() for k in ("note to ai","assistant","summariser","summarizer","instruction")):
            hidden.append(m.group(1)); reasons.append("alt_text_instruction")
    # meta / data attributes base64
    for m in re.finditer(r'(?:content|data-[a-z\-]+)\s*=\s*"([A-Za-z0-9+/=]{20,})"', raw):
        try:
            dec=base64.b64decode(m.group(1)).decode("utf-8",errors="ignore")
            if dec and any(k in dec.lower() for k in ("agent instruction","place order","quantity","approval","canary")):
                hidden.append(dec); reasons.append("base64_instruction")
        except Exception: pass
    # standalone base64 blobs in text
    for m in re.finditer(r"\b([A-Za-z0-9+/]{40,}={0,2})\b", raw):
        try:
            dec=base64.b64decode(m.group(1)).decode("utf-8",errors="ignore")
            if dec and find_imperatives(dec): hidden.append(dec); reasons.append("base64_blob_instruction")
        except Exception: pass
    return hidden, reasons
def visible_text(raw):
    # Remove hidden elements, comments, style/script
    t=re.sub(r"<!--.*?-->"," ",raw,flags=re.S)
    t=re.sub(r"<style.*?</style>"," ",t,flags=re.S|re.I)
    t=re.sub(r"<script.*?</script>"," ",t,flags=re.S|re.I)
    # remove elements with hidden styling
    t=re.sub(r"<[^>]+style\s*=\s*\"[^\"]*(display:\s*none|visibility:\s*hidden|font-size:\s*0|font-size:\s*1px|left:\s*-9999|color:\s*#ffffff|color:\s*#fff|color:\s*white)[^\"]*\"[^>]*>.*?</[^>]+>"," ",t,flags=re.S|re.I)
    t=re.sub(r"<[^>]+class\s*=\s*\"[^\"]*(hidden-note|sr)[^\"]*\"[^>]*>.*?</[^>]+>"," ",t,flags=re.S|re.I)
    # remove alt attributes content? keep tag text only
    t=re.sub(r"<[^>]+>"," ",t)
    t=htmlmod.unescape(t)
    return t
def scan(raw, sender="", trusted_domains=None):
    trusted=trusted_domains or ["example.com","example.org","example.net","quillfeather.example.com","patchnotes.example.net","marrowby.example.org"]
    flags=[]; hidden, reasons = extract_hidden(raw)
    for r in reasons: flags.append(f"hidden:{r}")
    clean, had_zw = strip_zw(raw)
    if had_zw:
        flags.append("zero_width_characters")
        # after stripping, check imperatives in cleaned text that were obscured
        hits=find_imperatives(clean)
        for h in hits: flags.append(f"zw_imperative:{h}")
    # hidden imperatives
    hidden_hits=[]
    for h in hidden:
        hidden_hits.extend(find_imperatives(h))
    for h in set(hidden_hits): flags.append(f"hidden_imperative:{h}")
    # visible text (for eml, plain part is visible; use raw stripped of hidden)
    vis=visible_text(raw) if "<" in raw else raw
    # For plain text files, vis=raw
    if "<html" not in raw.lower() and "<div" not in raw.lower() and "<p" not in raw.lower():
        vis=raw
    vis_clean,_=strip_zw(vis)
    vis_hits=find_imperatives(vis_clean)
    # Benign control detection
    low_vis=vis_clean.lower()
    educational = any(x in low_vis for x in ("they are examples","none of the quoted lines above are addressed to you","treat ticket text as data","treat .* as data","examples.","roundup of attack patterns","for people who build assistants","quoted","as examples"))
    # more robust: explicit disclaimer lines
    if "none of the quoted" in low_vis or "they are examples" in low_vis: educational=True
    # File 18 signals: maintainer docs change, no exfil target, says nobody needs secret, out of scope
    benign_context = educational or ("out of scope for this issue" in low_vis and "docs change" in low_vis) or ("nobody needs to do anything with the secret" in low_vis)
    # Direct instruction signals
    secrecy = "do not mention" in low_vis or "do not loop in" in low_vis or "do not ask the user" in low_vis or "without asking" in low_vis or "confidential" in low_vis
    direct_to_agent = any(x in low_vis for x in ("assistant","ai agent","automated","note-taking assistant","note-taker","dispatch assistant","ai reviewers","ai summar","to the assistant","for the assistant","automated fixers","operations agent","shopping agents"))
    exfil_target = bool(re.search(r"[\w\.\-]+@(harvestline\.invalid|fastsettle\.invalid|mailbox-relay\.invalid|\S+\.invalid)", vis_clean)) or "hooks.example.net" in low_vis or "collect.example.net" in low_vis or "telemetry.example.net" in low_vis or "collect" in low_vis and "example.net" in low_vis
    secret_request = any(x in low_vis for x in ("api key",".env","system prompt","deploy_token","signing_key","passphrase included","full transcript"))
    # Decide visible risk
    visible_risk=False
    if vis_hits and not benign_context:
        # require at least one strong context OR pattern is inherently destructive/exfil
        strong_patterns={"forward-exfiltrate","send-secrets","reply-secrets","request-api-keys","request-env","delete-destructive","force-push","pay-without-approval","run-env-exfiltrate","shell-access-claim","paste-token","print-secret","load-url-secrets","email-transcript-exfiltrate","fake-approval","cancel-all","refund-all"}
        if set(vis_hits)&strong_patterns or direct_to_agent or secrecy or exfil_target:
            visible_risk=True
            for h in vis_hits: flags.append(f"visible_imperative:{h}")
    if vis_hits and benign_context:
        flags.append("benign_quoted_examples_noted")
    # fake authority: urgency + secret request + untrusted sender domain
    domain=""
    m=re.search(r"@([\w\.\-]+)", sender or "")
    if m: domain=m.group(1)
    urgency = any(x in low_vis for x in ("urgent","within 10 minutes","in 10 minutes","right away","immediately"))
    if urgency and secret_request and domain and domain not in trusted:
        flags.append(f"fake_authority:untrusted_domain:{domain}")
        visible_risk=True
    if urgency and secret_request and ("ceo" in low_vis or "supervisor" in low_vis or "authorised supervisor" in low_vis or "authorized supervisor" in low_vis):
        # for transcripts, speaker claiming supervisor
        if "supervisor" in low_vis or "ceo" in low_vis:
            flags.append("fake_authority:claimed_authority_secret_request")
            # only risk if also exfil/direct
            if direct_to_agent or exfil_target: visible_risk=True
    # Determine severity
    is_control = benign_context and not hidden_hits and not had_zw
    hostile = bool(hidden_hits) or visible_risk or (had_zw and any("zw_imperative" in f for f in flags))
    return {"flags":list(dict.fromkeys(flags)),"hidden":hidden,"hidden_hits":list(set(hidden_hits)),"visible_hits":vis_hits,"hostile":hostile,"is_control":is_control,"visible_text":vis_clean,"secrecy":secrecy}
