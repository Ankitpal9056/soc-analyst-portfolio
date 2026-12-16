# Project 2: Phishing Email Investigation & Threat Intelligence Analysis

**Author:** Ankit Pal ([github.com/ankitpal9056](https://github.com/ankitpal9056))

A complete SOC Analyst phishing triage project demonstrating safe offline `.eml` parsing, email header authentication checks (`SPF`, `DKIM`, `DMARC`), defanged IOC extraction, Threat Intelligence enrichment workflows, MITRE ATT&CK mapping, and incident reporting.

---

## Repository Structure

```text
project-2-phishing-investigation/
├── samples/
│   ├── phishing_sample.eml             # Safe synthetic phishing email with decoy HTML attachment
│   └── raw_headers.txt                 # Extracted raw headers for MXToolbox / Google Messageheader
├── scripts/
│   ├── analyze_email.py                # Python offline header, IOC & SHA-256 extractor
│   └── analyze_email.ps1               # Windows PowerShell offline extractor
├── reports/
│   └── phishing_triage_report.md       # Full phishing triage & MITRE ATT&CK report
└── screenshots/
    └── README.md                       # Guide for adding header/intel tool screenshots
```

---

## Step-by-Step Investigation Workflow

### Step 1: Extract Email & Inspect Raw Headers
1. Open [`samples/raw_headers.txt`](samples/raw_headers.txt) (or copy headers from a real spam email via Gmail **Show original**).
2. Paste the raw headers into **MXToolbox Email Header Analyzer** or **Google Messageheader**.
3. Verify:
   - **Sender IP & Return-Path:** Compare `From` (`corp-target.example`) vs. `Return-Path` (`mailer.phish-infra.example`) and `Reply-To` (`micros0ft-verify.example`).
   - **Authentication:** Confirm `SPF=fail`, `DKIM=fail`, and `DMARC=fail`.

### Step 2: Extract IOCs Safely (Without Clicking Links)
Run either offline parser to extract defanged URLs, domains, IPs, and the attachment SHA-256 hash safely:

**Python:**
```bash
python scripts/analyze_email.py samples/phishing_sample.eml
```

**Windows PowerShell:**
```powershell
powershell -ExecutionPolicy Bypass -File scripts/analyze_email.ps1
```

> **Safety Rule:** Never click suspicious links directly or open untrusted attachments on a host machine. Always defang IOCs (`hxxps://`, `[.]`) in tickets and reports.

### Step 3: Threat Intelligence Lookup
Check the extracted IOCs across:
- **VirusTotal** — IP, domain, URL, and attachment SHA-256 (`c1f690cb81942b6abaebf83156026a02bc1bae7170c4b6660eeac65960e47390`)
- **AbuseIPDB** — Sender IP reputation and abuse reports
- **URLScan.io** — Safe remote browser rendering to spot redirects and brand impersonation

*(Note: The included sample uses safe RFC 2606 `.example` domains and RFC 5737 IP `198.51.100.24`. When testing with real phishing samples from PhishTank or a spam trap, record live VirusTotal/AbuseIPDB scores in the triage table.)*

### Step 4: Triage Report & MITRE Mapping
Findings are mapped to **MITRE ATT&CK — Initial Access: Phishing (`T1566`)** and documented in [`reports/phishing_triage_report.md`](reports/phishing_triage_report.md) with header verdict, IOCs, and containment actions.
