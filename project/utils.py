import re
import ipaddress
from typing import Optional

PRIVATE_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
]

HEADER_LINE_RE = re.compile(r'^\s*[!-9;-~]+:\s?.+$', re.MULTILINE)

def extract_sender_ip_from_received(received_chain: list[str]) -> Optional[str]:
    """
    Best effort: look for the earliest public IP in the Received chain.
    """
    ip_re = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
    candidates = []
    for line in reversed(received_chain):  # earliest hop first
        for ip in ip_re.findall(line):
            try:
                ip_obj = ipaddress.ip_address(ip)
                if not any(ip_obj in net for net in PRIVATE_NETS):
                    candidates.append(ip)
            except ValueError:
                pass
    return candidates[0] if candidates else None

def is_probably_ip_literal_message_id(msgid: str) -> bool:
    return bool(re.search(r'@[0-9]{1,3}(?:\.[0-9]{1,3}){3}>?$', msgid or ""))

def normalize_header_name(name: str) -> str:
    return "-".join(p.capitalize() for p in name.split("-"))
