# SOC Analyst Portfolio Projects

**Author:** Ankit Pal · **GitHub:** [github.com/ankitpal9056](https://github.com/ankitpal9056)

A GitHub-ready collection of practical Security Operations Center (SOC) detection, log analysis, and incident triage projects.

## Projects Included

| # | Project | Tools & Skills | MITRE ATT&CK |
|---|---|---|---|
| 1 | [Brute-Force Attack Detection & Log Analysis using Splunk](./project-1-splunk-brute-force/) | Splunk Enterprise, SPL, Windows Security Logs (`4625`/`4624`), Linux `sshd`, Alert Triage | Credential Access (`T1110`) |
| 2 | [Phishing Email Investigation & Threat Intelligence Analysis](./project-2-phishing-investigation/) | Raw Email Headers, SPF/DKIM/DMARC, IOC Extraction & Defanging, Threat Intel, Python / PowerShell | Initial Access (`T1566`) |

---

## Quick Start

1. **Project 1 (Splunk):** Follow [`project-1-splunk-brute-force/README.md`](./project-1-splunk-brute-force/README.md) to upload [`windows_security_events.csv`](./project-1-splunk-brute-force/data/windows_security_events.csv) into Splunk (`http://localhost:8000`), run the SPL queries in [`queries/`](./project-1-splunk-brute-force/queries/), and add your local screenshots.
2. **Project 2 (Phishing):** Follow [`project-2-phishing-investigation/README.md`](./project-2-phishing-investigation/README.md) to inspect [`phishing_sample.eml`](./project-2-phishing-investigation/samples/phishing_sample.eml), run the offline IOC extractor, and review [`phishing_triage_report.md`](./project-2-phishing-investigation/reports/phishing_triage_report.md).

---

## Disclaimer

All IP addresses, domains, email addresses, and sample artifacts in this repository use RFC 5737 documentation IP ranges (`198.51.100.0/24`, `203.0.113.0/24`), RFC 2606 `.example` domains, and benign decoy text for safe educational and portfolio demonstration.
