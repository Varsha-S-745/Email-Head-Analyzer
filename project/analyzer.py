from __future__ import annotations
import re
import socket
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import dns.resolver
from email import policy
from email.parser import BytesParser, Parser

from utils import extract_sender_ip_from_received, is_probably_ip_literal_message_id

AUTH_RES_RE = re.compile(r'spf=(\w+)|dkim=(\w+)|dmarc=(\w+)', re.IGNORECASE)

@dataclass
class CheckResult:
    key: str
    status: str  # "pass", "fail", "warn", "info", "unknown"
    details: str

@dataclass
class Analysis:
    summary: Dict[str, str]
    checks: List[CheckResult] = field(default_factory=list)
    risk_score: int = 0  # 0 (safe) .. 100 (very risky)
    verdict: str = ""

def _get_header(msg, name: str) -> Optional[str]:
    val = msg.get(name)
    return str(val) if val is not None else None

def parse_raw_headers(raw: str) -> Dict[str, List[str]]:
    """
    Parse raw RFC5322 headers (no body). We accept either headers-only or full .eml content.
    """
    # Try bytes with BytesParser first (more robust on folded headers)
    raw_bytes = raw.encode("utf-8", "ignore")
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    except Exception:
        msg = Parser(policy=policy.default).parsestr(raw)

    headers = {}
    for (name, value) in msg.items():
        headers.setdefault(name, []).append(str(value))
    return headers

def parse_eml_bytes(data: bytes) -> Dict[str, List[str]]:
    msg = BytesParser(policy=policy.default).parsebytes(data)
    headers = {}
    for (name, value) in msg.items():
        headers.setdefault(name, []).append(str(value))
    return headers

def _first(headers: Dict[str, List[str]], key: str) -> Optional[str]:
    for k, v in headers.items():
        if k.lower() == key.lower():
            return v[0] if v else None
    return None

def dns_txt(name: str) -> List[str]:
    try:
        answers = dns.resolver.resolve(name, "TXT", raise_on_no_answer=False)
        txts = []
        if answers.rrset:
            for rdata in answers:
                txts.append("".join([b.decode("utf-8") if isinstance(b, bytes) else str(b) for b in rdata.strings]))
        return txts
    except Exception:
        return []

def dns_mx(name: str) -> List[str]:
    try:
        answers = dns.resolver.resolve(name, "MX", raise_on_no_answer=False)
        mxs = []
        if answers.rrset:
            for rdata in answers:
                mxs.append(str(rdata.exchange).rstrip("."))
        return mxs
    except Exception:
        return []

def domain_from_email(addr: str) -> Optional[str]:
    if not addr or "@" not in addr:
        return None
    return addr.rsplit("@", 1)[-1].strip().strip(">")

def analyze_headers(headers: Dict[str, List[str]]) -> Analysis:
    from_header = _first(headers, "From")
    retpath = _first(headers, "Return-Path")
    msgid = _first(headers, "Message-ID")
    authres = _first(headers, "Authentication-Results")
    received = []
    for k, v in headers.items():
        if k.lower() == "received":
            received.extend(v)

    from_dom = domain_from_email(from_header or "")
    rp_dom = domain_from_email(retpath or "")

    summary = {
        "From": from_header or "—",
        "Return-Path": retpath or "—",
        "Message-ID": msgid or "—",
        "From domain": from_dom or "—",
        "Return-Path domain": rp_dom or "—",
        "Received hops": str(len(received)),
        "Sender IP (guessed)": extract_sender_ip_from_received(received) or "unknown",
        "Authentication-Results": authres or "—",
    }

    checks: List[CheckResult] = []

    # 1) From vs Return-Path mismatch
    if from_dom and rp_dom and from_dom.lower() != rp_dom.lower():
        checks.append(CheckResult("from_returnpath_mismatch", "warn",
                                  f"`From` domain ({from_dom}) differs from `Return-Path` domain ({rp_dom})."))
    elif from_dom and rp_dom:
        checks.append(CheckResult("from_returnpath_match", "info", "From and Return-Path domains match."))
    else:
        checks.append(CheckResult("from_or_returnpath_missing", "warn", "From or Return-Path header missing/unparsable."))

    # 2) Message-ID sanity
    if msgid:
        if is_probably_ip_literal_message_id(msgid):
            checks.append(CheckResult("message_id_ip_literal", "warn", "Message-ID appears to contain an IP literal domain."))
        elif from_dom and from_dom.lower() not in msgid.lower():
            checks.append(CheckResult("message_id_domain_mismatch", "warn", "Message-ID domain doesn't match From domain."))
        else:
            checks.append(CheckResult("message_id_ok", "info", "Message-ID looks reasonable."))
    else:
        checks.append(CheckResult("message_id_missing", "warn", "Message-ID header missing."))

    # 3) Received chain presence
    if len(received) == 0:
        checks.append(CheckResult("received_missing", "fail", "No Received headers present; this is highly suspicious."))
    elif len(received) == 1:
        checks.append(CheckResult("received_short", "warn", "Only one Received hop found; may be suspicious depending on sender."))
    else:
        checks.append(CheckResult("received_ok", "info", f"{len(received)} Received hops found."))

    # 4) Authentication-Results parse (spf/dkim/dmarc)
    spf_status = dkim_status = dmarc_status = "unknown"
    if authres:
        # crude parse – accept e.g. "spf=pass" somewhere
        if re.search(r"spf\s*=\s*pass", authres, re.I): spf_status = "pass"
        elif re.search(r"spf\s*=\s*fail|softfail|neutral|temperror|permerror|none", authres, re.I): spf_status = "fail"

        if re.search(r"dkim\s*=\s*pass", authres, re.I): dkim_status = "pass"
        elif re.search(r"dkim\s*=\s*fail|temperror|permerror|none", authres, re.I): dkim_status = "fail"

        if re.search(r"dmarc\s*=\s*pass", authres, re.I): dmarc_status = "pass"
        elif re.search(r"dmarc\s*=\s*fail|bestguesspass|none", authres, re.I): dmarc_status = "fail"

    checks.append(CheckResult("spf_status", spf_status, f"SPF status from Authentication-Results: {spf_status}."))
    checks.append(CheckResult("dkim_status", dkim_status, f"DKIM status from Authentication-Results: {dkim_status}."))
    checks.append(CheckResult("dmarc_status", dmarc_status, f"DMARC status from Authentication-Results: {dmarc_status}."))

    # 5) DNS existence checks for From domain
    if from_dom:
        spf_txts = dns_txt(from_dom)
        if any(t.lower().startswith("v=spf1") for t in spf_txts):
            checks.append(CheckResult("spf_record_present", "info", f"SPF record present on {from_dom}."))
        else:
            checks.append(CheckResult("spf_record_missing", "warn", f"No SPF record found on {from_dom}."))

        dmarc_txts = dns_txt(f"_dmarc.{from_dom}")
        if any(t.lower().startswith("v=dmarc1") for t in dmarc_txts):
            # check policy p=
            pol = "p=none"
            for t in dmarc_txts:
                m = re.search(r'\bp\s*=\s*(none|quarantine|reject)', t, re.I)
                if m:
                    pol = f"p={m.group(1).lower()}"
                    break
            checks.append(CheckResult("dmarc_record_present", "info", f"DMARC record present ({pol})."))
        else:
            checks.append(CheckResult("dmarc_record_missing", "warn", f"No DMARC record found for {from_dom}."))

        mxs = dns_mx(from_dom)
        if mxs:
            checks.append(CheckResult("mx_present", "info", f"MX records found: {', '.join(mxs[:3])}{' …' if len(mxs)>3 else ''}"))
        else:
            checks.append(CheckResult("mx_missing", "warn", f"No MX records found for {from_dom}."))
    else:
        checks.append(CheckResult("from_domain_missing", "warn", "Cannot perform DNS checks; From domain missing."))

    # 6) Risk scoring heuristic
    score = 0
    for c in checks:
        if c.status == "fail":
            score += 30
        elif c.status == "warn":
            score += 15
        elif c.status == "unknown":
            score += 8
        # info adds 0

    # normalize 0..100
    score = max(0, min(100, score))

    if score >= 70:
        verdict = "High risk: likely spoofed/phishing."
    elif score >= 40:
        verdict = "Medium risk: investigate carefully."
    else:
        verdict = "Low risk: likely legitimate (but verify context)."

    return Analysis(summary=summary, checks=checks, risk_score=score, verdict=verdict)
