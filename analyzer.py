#!/usr/bin/env python3
import argparse, email, hashlib, ipaddress, json, os
import re, sys, time, urllib.request, urllib.parse
from datetime import datetime
from email import message_from_file
from email.header import decode_header
from pathlib import Path

class C:
    RED="\033[0;31m"; GREEN="\033[0;32m"; YELLOW="\033[1;33m"
    CYAN="\033[0;36m"; BLUE="\033[0;34m"; BOLD="\033[1m"; NC="\033[0m"

def red(s):    return f"{C.RED}{s}{C.NC}"
def green(s):  return f"{C.GREEN}{s}{C.NC}"
def yellow(s): return f"{C.YELLOW}{s}{C.NC}"
def cyan(s):   return f"{C.CYAN}{s}{C.NC}"
def bold(s):   return f"{C.BOLD}{s}{C.NC}"

def banner():
    print(f"\n{C.CYAN}  PHISH ANALYZER{C.NC}")
    print(f"{C.YELLOW}  by @dipeshxdd | dipeshxd.me{C.NC}")
    print("  " + "─"*40 + "\n")

def decode_mime_header(value):
    if not value: return ""
    parts = decode_header(value)
    decoded = []
    for part, enc in parts:
        if isinstance(part, bytes): decoded.append(part.decode(enc or "utf-8", errors="replace"))
        else: decoded.append(str(part))
    return " ".join(decoded)

def is_private_ip(ip):
    try: return ipaddress.ip_address(ip).is_private
    except: return False

def extract_ips_from_received(received_headers):
    pat = re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b')
    found = []
    for h in received_headers:
        for ip in pat.findall(h):
            if not is_private_ip(ip) and ip not in found: found.append(ip)
    return found

def extract_urls(text):
    pat = re.compile(r'https?://[^\s<>"\')\]]+|www\.[^\s<>"\')\]]+', re.IGNORECASE)
    return list(set(pat.findall(str(text))))

def defang_url(url):
    d = url.replace("http://","hxxp://").replace("https://","hxxps://")
    return re.sub(r'\.(?=[a-zA-Z])','[.]',d,count=2)

def extract_domain(url):
    try: return urllib.parse.urlparse(url).netloc.lower().split(":")[0]
    except: return url

def analyze_authentication(msg):
    results = {"spf":{"result":"none","detail":""},"dkim":{"result":"none","detail":""},
               "dmarc":{"result":"none","detail":""},"spoofing_suspected":False}
    auth = (msg.get("Authentication-Results","") or "").lower()
    for check in ["spf","dkim","dmarc"]:
        m = re.search(f'{check}=(\\w+)', auth)
        if m:
            results[check]["result"] = m.group(1)
            if m.group(1) in ("fail","softfail","none","neutral"):
                results["spoofing_suspected"] = True
    from_addr   = msg.get("From","")
    return_path = msg.get("Return-Path","")
    reply_to    = msg.get("Reply-To","")
    fd = re.search(r'@([\w.-]+)', from_addr)
    rd = re.search(r'@([\w.-]+)', return_path)
    ry = re.search(r'@([\w.-]+)', reply_to)
    if fd and rd and fd.group(1).lower() != rd.group(1).lower():
        results["spoofing_suspected"] = True
        results["spf"]["detail"] = f"From domain ({fd.group(1)}) != Return-Path domain ({rd.group(1)})"
    if fd and ry and fd.group(1).lower() != ry.group(1).lower():
        results["spoofing_suspected"] = True
        results["dkim"]["detail"] = f"Reply-To domain ({ry.group(1)}) differs from From domain"
    return results

def get_body(msg):
    plain, html = "", ""
    if msg.is_multipart():
        for part in msg.walk():
            ct = part.get_content_type()
            if "attachment" in str(part.get("Content-Disposition","")):  continue
            try:
                payload = part.get_payload(decode=True)
                if payload:
                    charset = part.get_content_charset() or "utf-8"
                    decoded = payload.decode(charset, errors="replace")
                    if ct == "text/plain": plain += decoded
                    elif ct == "text/html": html += decoded
            except: pass
    else:
        try:
            payload = msg.get_payload(decode=True)
            if payload:
                decoded = payload.decode(msg.get_content_charset() or "utf-8", errors="replace")
                if msg.get_content_type() == "text/html": html = decoded
                else: plain = decoded
        except: pass
    return plain, html

def analyze_attachments(msg):
    suspicious_exts = {".exe",".bat",".cmd",".ps1",".vbs",".js",".jar",".scr",".hta",".docm",".xlsm"}
    attachments = []
    for part in msg.walk():
        if "attachment" not in str(part.get("Content-Disposition","")): continue
        filename = decode_mime_header(part.get_filename() or "unknown")
        ext = Path(filename).suffix.lower()
        payload = part.get_payload(decode=True)
        if payload:
            md5 = hashlib.md5(payload).hexdigest()
            sha256 = hashlib.sha256(payload).hexdigest()
            size = len(payload)
        else: md5=sha256="N/A"; size=0
        attachments.append({"filename":filename,"extension":ext,"size_bytes":size,
                             "md5":md5,"sha256":sha256,"suspicious":ext in suspicious_exts})
    return attachments

PHISH_KEYWORDS = [
    "verify your account","confirm your identity","update your payment","suspended",
    "unauthorized access","click here immediately","your account will be closed",
    "verify now","action required","login attempt","unusual activity","security alert",
    "reset your password","confirm your email","billing information","urgent",
    "immediately","dear customer","dear user","account on hold",
]

def scan_keywords(text):
    return [kw for kw in PHISH_KEYWORDS if kw in text.lower()]

def analyze_email(eml_path, vt_api_key=None):
    results = {"file":eml_path,"timestamp":datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
               "headers":{},"routing":[],"auth":{},"urls":[],"attachments":[],
               "keywords":[],"vt_results":[],"risk_score":0,"risk_level":"Low","iocs":[]}
    with open(eml_path,"r",errors="replace") as f: msg = message_from_file(f)
    results["headers"] = {
        "from":decode_mime_header(msg.get("From","")),
        "to":decode_mime_header(msg.get("To","")),
        "subject":decode_mime_header(msg.get("Subject","")),
        "date":msg.get("Date",""),"reply_to":msg.get("Reply-To",""),
        "return_path":msg.get("Return-Path",""),
        "x_originating_ip":msg.get("X-Originating-IP",""),
        "message_id":msg.get("Message-ID",""),
    }
    received = msg.get_all("Received") or []
    results["routing"] = extract_ips_from_received(received)
    results["auth"] = analyze_authentication(msg)
    plain, html = get_body(msg)
    full_text = plain + html
    all_urls = list(set(extract_urls(full_text) + extract_urls(results["headers"]["from"])))
    results["urls"] = [{"original":u,"defanged":defang_url(u),"domain":extract_domain(u)} for u in all_urls[:20]]
    results["attachments"] = analyze_attachments(msg)
    results["keywords"] = scan_keywords(full_text)
    seen = set(); iocs = []
    for ip in results["routing"]:
        if f"ip:{ip}" not in seen: seen.add(f"ip:{ip}"); iocs.append({"type":"ip","value":ip})
    for u in results["urls"]:
        for t,v in [("url",u["defanged"]),("domain",u["domain"])]:
            if f"{t}:{v}" not in seen: seen.add(f"{t}:{v}"); iocs.append({"type":t,"value":v})
    results["iocs"] = iocs
    score = 0
    if results["auth"]["spoofing_suspected"]:           score += 30
    if results["auth"]["spf"]["result"]  == "fail":     score += 20
    if results["auth"]["dkim"]["result"] == "fail":     score += 20
    if results["auth"]["dmarc"]["result"] == "fail":    score += 15
    if len(results["keywords"]) > 3:                    score += 15
    elif len(results["keywords"]) > 0:                  score += 5
    if any(a["suspicious"] for a in results["attachments"]): score += 25
    results["risk_score"] = min(score, 100)
    if score >= 70:   results["risk_level"] = "Critical"
    elif score >= 45: results["risk_level"] = "High"
    elif score >= 20: results["risk_level"] = "Medium"
    return results

def print_results(r):
    risk_fn = red if r["risk_level"] in ("Critical","High") else (yellow if r["risk_level"]=="Medium" else green)
    h = r["headers"]; auth = r["auth"]
    print(f"\n{bold('='*55)}\n  {bold('PHISHING ANALYSIS REPORT')} — @dipeshxdd")
    print(f"  {r['timestamp']}  |  {r['file']}\n{'='*55}")
    print(f"\n{cyan('── EMAIL HEADERS ──────────────────────────────────')}")
    print(f"  From:        {h['from']}")
    print(f"  To:          {h['to']}")
    print(f"  Subject:     {h['subject']}")
    print(f"  Date:        {h['date']}")
    if h["reply_to"]:
        flag = red(" ⚠ DIFFERS FROM FROM!") if h["reply_to"].split("@")[-1] != h["from"].split("@")[-1] else ""
        print(f"  Reply-To:    {h['reply_to']}{flag}")
    if h["return_path"]:  print(f"  Return-Path: {h['return_path']}")
    if h["x_originating_ip"]: print(f"  Orig IP:     {h['x_originating_ip']}")
    print(f"\n{cyan('── ROUTING IPs ────────────────────────────────────')}")
    [print(f"  {yellow('►')} {ip}") for ip in r["routing"]] or print("  None found")
    print(f"\n{cyan('── SPF / DKIM / DMARC ─────────────────────────────')}")
    for k in ["spf","dkim","dmarc"]:
        res = auth[k]["result"]; fn = green if res=="pass" else red
        detail = f"  — {auth[k]['detail']}" if auth[k]["detail"] else ""
        print(f"  {k.upper()}: {fn(res.upper())}{detail}")
    if auth["spoofing_suspected"]: print(f"\n  {red('⚠  SPOOFING SUSPECTED!')}")
    print(f"\n{cyan('── URLs (DEFANGED) ────────────────────────────────')}")
    [print(f"  {red('►')} {u['defanged']}") for u in r["urls"]] or print("  None found")
    if r["attachments"]:
        print(f"\n{cyan('── ATTACHMENTS ────────────────────────────────────')}")
        for a in r["attachments"]:
            print(f"  {a['filename']} {red('⚠ SUSPICIOUS') if a['suspicious'] else green('✓')}")
            print(f"    MD5: {a['md5']}  SHA256: {a['sha256'][:32]}...")
    if r["keywords"]:
        print(f"\n{cyan('── PHISHING KEYWORDS ──────────────────────────────')}")
        [print(f"  {red('►')} \"{kw}\"") for kw in r["keywords"]]
    print(f"\n{cyan('── IOCs ───────────────────────────────────────────')}")
    ioc_types = {}
    for ioc in r["iocs"]: ioc_types.setdefault(ioc["type"],[]).append(ioc["value"])
    for t,vals in ioc_types.items():
        print(f"  {yellow(t.upper())}:")
        [print(f"    • {v}") for v in vals[:5]]
    print(f"\n{'='*55}")
    print(f"  RISK SCORE: {risk_fn(str(r['risk_score'])+'/100')}  |  RISK LEVEL: {risk_fn(r['risk_level'])}")
    print(f"{'='*55}\n")

def generate_report(r, out):
    risk_emoji = {"Critical":"🔴","High":"🟠","Medium":"🟡","Low":"🟢"}.get(r["risk_level"],"⚪")
    h = r["headers"]; auth = r["auth"]
    lines = [
        "# Phishing Email Analysis Report","",
        f"> by [@dipeshxdd](https://github.com/dipeshxdd)","",
        f"**Date:** {r['timestamp']}  **Risk:** {risk_emoji} **{r['risk_level']}** ({r['risk_score']}/100)","",
        "---","","## Headers","",
        "| Field | Value |","|-------|-------|",
        f"| From | `{h['from']}` |",f"| Subject | `{h['subject']}` |",
        f"| Reply-To | `{h['reply_to'] or 'N/A'}` |",f"| Return-Path | `{h['return_path'] or 'N/A'}` |",
        f"| X-Originating-IP | `{h['x_originating_ip'] or 'N/A'}` |","",
        "---","","## Routing IPs","",
    ]
    for ip in r["routing"]: lines.append(f"- `{ip}`")
    lines += ["","---","","## Authentication","",
        "| Check | Result | Notes |","|-------|--------|-------|",
        f"| SPF | `{auth['spf']['result'].upper()}` | {auth['spf']['detail'] or '—'} |",
        f"| DKIM | `{auth['dkim']['result'].upper()}` | {auth['dkim']['detail'] or '—'} |",
        f"| DMARC | `{auth['dmarc']['result'].upper()}` | — |","",
    ]
    if auth["spoofing_suspected"]: lines += ["> ⚠️ **SPOOFING SUSPECTED**",""]
    lines += ["---","","## URLs (Defanged)",""]
    for u in r["urls"]: lines.append(f"- `{u['defanged']}`")
    if r["keywords"]:
        lines += ["","---","","## Phishing Keywords",""]
        for kw in r["keywords"]: lines.append(f'- "{kw}"')
    lines += ["","---","","## IOCs",""]
    ioc_types = {}
    for ioc in r["iocs"]: ioc_types.setdefault(ioc["type"],[]).append(ioc["value"])
    for t,vals in ioc_types.items():
        lines.append(f"### {t.upper()}")
        for v in vals: lines.append(f"- `{v}`")
        lines.append("")
    lines += ["---","","## Recommended Actions","",
        "- [ ] Block sender IPs at firewall","- [ ] Block malicious domains at DNS",
        "- [ ] Submit to VirusTotal / PhishTank","- [ ] Alert affected users",
        "- [ ] Check mail logs for similar emails","- [ ] Preserve .eml as evidence","",
        f"---","","| Factor | Result |","|--------|--------|",
        f"| Spoofing | {'⚠️ Yes' if auth['spoofing_suspected'] else '✅ No'} |",
        f"| Phishing Keywords | {len(r['keywords'])} found |",
        f"| **Risk** | **{risk_emoji} {r['risk_level']} ({r['risk_score']}/100)** |","",
        "*by [phishing-analyzer](https://github.com/dipeshxdd/phishing-analyzer) — @dipeshxdd*"
    ]
    open(out,"w").write("\n".join(lines))
    print(green(f"[+] Report saved: {out}"))

DEMO_EML = """\
From: "PayPal Security" <security@paypa1-alert.com>
To: victim@gmail.com
Subject: Urgent: Your PayPal account has been limited
Date: Fri, 13 Jun 2026 10:23:45 +0000
Message-ID: <abc123@paypa1-alert.com>
Reply-To: collect@evil-harvest.ru
Return-Path: <bounce@spamserver.cn>
X-Originating-IP: 45.89.103.12
Authentication-Results: mx.google.com;
   spf=fail smtp.mailfrom=security@paypa1-alert.com;
   dkim=fail header.i=@paypa1-alert.com;
   dmarc=fail header.from=paypa1-alert.com
Received: from spamserver.cn ([45.89.103.12]) by mx.google.com
Received: from mail.evil-harvest.ru ([103.21.244.5]) by spamserver.cn
MIME-Version: 1.0
Content-Type: text/html; charset=UTF-8

<html><body>
<p>Dear Customer,</p>
<p>Unauthorized access detected. Action required immediately.</p>
<p>Your account will be closed. Verify now:</p>
<a href="http://paypal-secure-verify.evil-harvest.ru/login?ref=ABC123">Click Here Immediately</a>
<p>Unusual activity. Security alert. Reset your password. Confirm your identity.</p>
<p>Update your payment information. Verify your account.</p>
</body></html>
"""

def main():
    p = argparse.ArgumentParser(description="Phishing Analyzer — @dipeshxdd")
    p.add_argument("--email",  help="Path to .eml file")
    p.add_argument("--vt-key", help="VirusTotal API key")
    p.add_argument("--report", action="store_true")
    p.add_argument("--output", default="")
    p.add_argument("--demo",   action="store_true")
    p.add_argument("--json",   action="store_true")
    args = p.parse_args()
    banner()
    if not args.email and not args.demo: p.print_help(); sys.exit(0)
    if args.demo:
        path = "/tmp/demo_phish.eml"
        open(path,"w").write(DEMO_EML)
        print(yellow("[*] Demo mode — fake phishing email\n"))
    else:
        path = args.email
    if not os.path.exists(path): print(red(f"[-] Not found: {path}")); sys.exit(1)
    print(cyan(f"[*] Analyzing: {path}"))
    r = analyze_email(path, args.vt_key)
    if args.json: print(json.dumps(r, indent=2))
    else: print_results(r)
    if args.report:
        out = args.output or f"phish_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        generate_report(r, out)

main()
