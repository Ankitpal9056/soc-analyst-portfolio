#!/usr/bin/env python3
"""Safe offline .eml header, IOC, and attachment SHA-256 extractor for SOC triage."""

import email
from email import policy
import hashlib
import re
import sys
from pathlib import Path


def defang(value: str) -> str:
    return (
        value.replace("https://", "hxxps://")
        .replace("http://", "hxxp://")
        .replace(".", "[.]")
    )


def analyze_eml(eml_path: Path) -> None:
    raw_bytes = eml_path.read_bytes()
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)

    print("=== EMAIL HEADER SUMMARY ===")
    for header in ("From", "Reply-To", "Return-Path", "To", "Subject", "Date", "Message-ID"):
        print(f"{header}: {msg.get(header, 'N/A')}")

    auth_results = msg.get("Authentication-Results", "N/A")
    print(f"Authentication-Results: {auth_results}")

    received_headers = msg.get_all("Received", [])
    ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "\n".join(received_headers))))

    body_texts = []
    attachments = []
    for part in msg.walk():
        disp = part.get_content_disposition()
        if disp == "attachment":
            payload = part.get_payload(decode=True) or b""
            sha256 = hashlib.sha256(payload).hexdigest()
            attachments.append((part.get_filename() or "unknown", len(payload), sha256))
        elif part.get_content_type() in ("text/plain", "text/html") and disp is None:
            payload = part.get_payload(decode=True) or b""
            body_texts.append(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))

    combined_body = "\n".join(body_texts)
    urls = sorted(set(re.findall(r"https?://[^\s<>\"']+", combined_body)))
    domains = sorted(set(re.findall(r"https?://([^/:\s]+)", "\n".join(urls))))

    print("\n=== DEFANGED IOCs ===")
    print("Sender IPs:", [defang(ip) for ip in ips] or ["None"])
    print("URLs:", [defang(u) for u in urls] or ["None"])
    print("Domains:", [defang(d) for d in domains] or ["None"])

    print("\n=== ATTACHMENTS ===")
    if not attachments:
        print("None")
    for fname, size, sha256 in attachments:
        print(f"Filename: {fname} | Size: {size} bytes | SHA-256: {sha256}")


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "samples" / "phishing_sample.eml"
    analyze_eml(target)
