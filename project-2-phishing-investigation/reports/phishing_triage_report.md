# Phishing Investigation & Threat Intelligence Triage Report

**Analyst:** Ankit Pal ([github.com/ankitpal9056](https://github.com/ankitpal9056))  
**Date:** 2026-12-15  
**Sample Analyzed:** `samples/phishing_sample.eml`  
**MITRE ATT&CK Mapping:** Initial Access — Phishing (`T1566`)

---

## 1. Email Header & Authentication Analysis

| Field | Observed Value | Analyst Assessment |
|---|---|---|
| **From** | `"IT Helpdesk" <security-alert@corp-target.example>` | Spoofed internal display name & domain |
| **Reply-To** | `<verify-account@micros0ft-verify.example>` | Mismatch with `From` — replies go to external lookalike domain |
| **Return-Path** | `<bounce-8841@mailer.phish-infra.example>` | Mismatch with `From` — actual envelope sender |
| **Sender IP** | `198[.]51[.]100[.]24` (`mail-relay.phish-infra.example`) | Unauthorized external relay (RFC 5737 lab IP) |
| **SPF** | **FAIL** | `198[.]51[.]100[.]24` is not authorized for `corp-target.example` |
| **DKIM** | **FAIL** | No DKIM signature present |
| **DMARC** | **FAIL** (`p=REJECT`, `dis=QUARANTINE`) | Failed alignment across `From` and `Return-Path` |

---

## 2. Extracted IOCs (Defanged — Do Not Click)

| Indicator Type | Defanged Value | Context |
|---|---|---|
| **Sender IP** | `198[.]51[.]100[.]24` | Originating SMTP relay in `Received` header |
| **Lookalike Domain** | `micros0ft-verify[.]example` | Typosquatted domain (`0` instead of `o`) in `Reply-To` & URL |
| **Infra Domain** | `mailer[.]phish-infra[.]example` | Envelope sender / `Message-ID` domain |
| **Phishing URL** | `hxxps://login-portal[.]micros0ft-verify[.]example/auth/reset?id=94821` | Credential-harvesting link in email body |
| **Attachment** | `Account_Verification_Notice.html` (155 bytes) | Decoy HTML attachment |
| **Attachment SHA-256** | `c1f690cb81942b6abaebf83156026a02bc1bae7170c4b6660eeac65960e47390` | Computed offline via `scripts/analyze_email.py` / `.ps1` |

---

## 3. Threat Intelligence Lookup Workflow

When investigating a live phishing email in your SOC lab (never submit confidential internal data publicly without redaction):

1. **Header Tools:** Paste [`samples/raw_headers.txt`](../samples/raw_headers.txt) into **MXToolbox Email Header Analyzer** or **Google Admin Toolbox Messageheader** to verify hop delays and SPF/DKIM/DMARC failures.
2. **VirusTotal:** Check IP (`198[.]51[.]100[.]24`), domain (`micros0ft-verify[.]example`), URL, and attachment SHA-256 (`c1f690cb81942b6abaebf83156026a02bc1bae7170c4b6660eeac65960e47390`).
3. **AbuseIPDB:** Check sender IP reputation, ISP/ASN, and abuse confidence score.
4. **URLScan.io:** Scan the defanged URL safely in a sandboxed browser to inspect redirects, DOM elements, and brand impersonation without visiting it directly.

| IOC | Tool | Lab / Live Score | Notes |
|---|---|---|---|
| `198[.]51[.]100[.]24` | AbuseIPDB / VirusTotal | *Lab Simulation (RFC 5737)* | Replace with live score when analyzing real spam samples |
| `micros0ft-verify[.]example` | VirusTotal / URLScan.io | *Lab Simulation (RFC 2606)* | Typosquatting indicator (`micros0ft` impersonation) |
| `c1f690cb81942b6abaebf83156026a02bc1bae7170c4b6660eeac65960e47390` | VirusTotal | *Lab Decoy Artifact* | Benign 155-byte HTML decoy for safe hash verification |

---

## 4. Verdict & Recommended Actions

- **Verdict:** **True Positive — Credential Phishing Attempt** (Domain spoofing + urgency lure + typosquatted `Reply-To` and URL + SPF/DKIM/DMARC triple failure).
- **Recommended Containment & Remediation:**
  1. **Quarantine & Purge:** Remove the message from all recipient mailboxes using Message-ID `<20261215110412.8841@mailer.phish-infra.example>`.
  2. **Block IOCs:** Block sender IP `198[.]51[.]100[.]24`, domain `micros0ft-verify[.]example`, and URL at the Secure Email Gateway (SEG), DNS filter, and web proxy.
  3. **User & Credential Check:** Check proxy/EDR logs to verify whether any user clicked the URL; if clicked, force immediate password reset and revoke active SSO sessions.
  4. **Email Auth Hardening:** Ensure DMARC enforcement (`p=reject`) is active on `corp-target.example` so spoofed internal headers are dropped at the gateway.
