# Project 1: Brute-Force Attack Detection & Log Analysis using Splunk

**Author:** Ankit Pal ([github.com/ankitpal9056](https://github.com/ankitpal9056))

A hands-on SOC Analyst lab demonstrating how to ingest Windows Security Event Logs (and Linux SSH logs) into Splunk Enterprise, detect brute-force authentication patterns with SPL, distinguish **True Positives** from **False Positives**, and document findings in an incident triage report.

---

## Repository Structure

```text
project-1-splunk-brute-force/
├── data/
│   ├── windows_security_events.csv   # Sample Windows logs (EventCode 4625 & 4624)
│   └── linux_auth_sample.log         # Bonus Linux sshd Failed/Accepted password sample
├── queries/
│   ├── 01_detect_multiple_failed_logins.spl
│   └── 02_failed_followed_by_success.spl
├── reports/
│   └── triage_report.md              # Full SOC triage classification & remediation report
└── screenshots/
    └── README.md                     # Guide for adding your local Splunk screenshots
```

---

## Step-by-Step Setup & Execution

### Step 1: Splunk Free Setup
1. Create a free account at [splunk.com](https://www.splunk.com/) and download **Splunk Enterprise** (60-day trial / Free license).
2. Install and start Splunk Enterprise.
3. Open `http://localhost:8000` in your browser and sign in with your configured admin credentials.

### Step 2: Upload Sample Logs
1. Go to **Settings > Add Data > Upload**.
2. Select [`data/windows_security_events.csv`](data/windows_security_events.csv).
3. Verify that Splunk recognizes the CSV header fields (`_time`, `EventCode`, `Account_Name`, `Source_Network_Address`, etc.) and click **Next > Review > Submit**.
4. *(Optional)* Repeat for [`data/linux_auth_sample.log`](data/linux_auth_sample.log) using source type `linux_secure`.

### Step 3: Run SPL Detection Queries

#### 1. Detect Multiple Failed Logins (`EventCode=4625`)
Identifies source IPs and target accounts with more than 5 failed login attempts ([`queries/01_detect_multiple_failed_logins.spl`](queries/01_detect_multiple_failed_logins.spl)):

```spl
index=* EventCode=4625
| stats count by Account_Name, Source_Network_Address
| where count > 5
```

#### 2. Detect Failed Logins Followed by Successful Login (`4625` → `4624`)
Highlights potential account compromise where repeated failures from the same IP are followed by at least one success ([`queries/02_failed_followed_by_success.spl`](queries/02_failed_followed_by_success.spl)):

```spl
index=* (EventCode=4625 OR EventCode=4624)
| stats count(eval(EventCode=4625)) as Failed, count(eval(EventCode=4624)) as Success by Account_Name, Source_Network_Address
| where Failed > 5 AND Success >= 1
```

### Step 4: Triage & Documentation
Review `Sub_Status`, `Logon_Type`, and source IP context to classify each alert:
- **True Positive (Compromised):** `admin_raj` from `203.0.113.45` (12 failed, 1 success over RDP).
- **True Positive (Blocked):** `svc_backup` from `198.51.100.77` (9 failed, 0 success over RDP).
- **False Positive (Benign):** `priya.sharma` from `10.0.15.23` (6 failed due to expired password `0xC0000071`, 1 success after reset).

See the complete investigation write-up in [`reports/triage_report.md`](reports/triage_report.md). After running the queries in your local Splunk instance, save screenshots in `screenshots/` per [`screenshots/README.md`](screenshots/README.md).
