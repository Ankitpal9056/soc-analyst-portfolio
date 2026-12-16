# Incident Triage Report — Brute-Force Attack Detection (Splunk)

**Analyst:** Ankit Pal ([github.com/ankitpal9056](https://github.com/ankitpal9056))  
**Date:** 2026-12-15  
**Log Source:** `windows_security_events.csv` (Windows Security Event Logs)  
**MITRE ATT&CK Mapping:** Credential Access — Brute Force (`T1110`)

---

## 1. Executive Summary

Detection rules executed in Splunk identified three source IP / account pairs exceeding the threshold of `> 5` failed authentication attempts (`EventCode=4625`). Correlation with successful logons (`EventCode=4624`) revealed **one confirmed account compromise** (`admin_raj` from external IP `203.0.113.45`), **one blocked external brute-force attempt** (`svc_backup` from `198.51.100.77`), and **one benign False Positive** caused by an expired password on an internal workstation (`priya.sharma` from `10.0.15.23`).

*(Note: External IPs use RFC 5737 documentation ranges for safe lab simulation.)*

---

## 2. Detection Queries & Observed Output

### Query 1 — Multiple Failed Logins (`EventCode=4625`)

```spl
index=* EventCode=4625
| stats count by Account_Name, Source_Network_Address
| where count > 5
```

| Account_Name | Source_Network_Address | count |
|---|---|---|
| `admin_raj` | `203.0.113.45` | 12 |
| `svc_backup` | `198.51.100.77` | 9 |
| `priya.sharma` | `10.0.15.23` | 6 |

### Query 2 — Failed Logins Followed by Successful Login (`4625` → `4624`)

```spl
index=* (EventCode=4625 OR EventCode=4624)
| stats count(eval(EventCode=4625)) as Failed, count(eval(EventCode=4624)) as Success by Account_Name, Source_Network_Address
| where Failed > 5 AND Success >= 1
```

| Account_Name | Source_Network_Address | Failed | Success |
|---|---|---|---|
| `admin_raj` | `203.0.113.45` | 12 | 1 |
| `priya.sharma` | `10.0.15.23` | 6 | 1 |

---

## 3. Alert Triage & Classification

| Alert Target | Source IP | Failed / Success | Classification | Rationale |
|---|---|---|---|---|
| `admin_raj` on `DC-PROD-01` | `203.0.113.45` (External) | 12 / 1 | **True Positive (Critical)** | Rapid 2-second login attempts (`14:22:01`–`14:22:23`) over RDP (`Logon_Type=10`) followed by a successful login at `14:22:29`. |
| `svc_backup` on `SRV-FILE-01` | `198.51.100.77` (External) | 9 / 0 | **True Positive (High — Blocked)** | Automated 3-second failure burst against a service account over RDP (`Logon_Type=10`) with no successful logon. |
| `priya.sharma` on `WS-FINANCE-04` | `10.0.15.23` (Internal) | 6 / 1 | **False Positive (Benign)** | Failures show `Sub_Status=0xC0000071` (`Account password expired`) on internal network logon, followed by an interactive logon (`Logon_Type=2`) 6 minutes later after a password reset. |

---

## 4. Recommended Containment & Remediation

1. **Immediate Containment (`admin_raj`):** Disable or reset credentials for `admin_raj`, terminate active RDP sessions on `DC-PROD-01`, and block `203.0.113.45` and `198.51.100.77` at the perimeter firewall.
2. **Account Hardening:** Enforce Multi-Factor Authentication (MFA), account lockout thresholds, and restrict RDP (`Logon_Type=10`) exposure to VPN/jump hosts only.
3. **Detection Tuning:** Exclude or lower priority for internal `Sub_Status=0xC0000071` (expired password) events when tuning alert thresholds.
