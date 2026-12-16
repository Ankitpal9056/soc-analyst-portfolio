# How to Upload This Portfolio to GitHub (Step-by-Step)

You can upload the `soc-analyst-portfolio` folder to GitHub using **either** Git CLI or the GitHub Website directly.

---

## Option A: Using Git CLI (Recommended)

1. Go to [github.com](https://github.com/) and create a **New Repository** named `soc-analyst-portfolio` (Public, leave "Initialize with README" unchecked).
2. Open PowerShell or Terminal inside `C:\Users\Ankit\.gemini\antigravity\scratch\soc-analyst-portfolio`.
3. Run these commands one by one:

```powershell
cd C:\Users\Ankit\.gemini\antigravity\scratch\soc-analyst-portfolio
git init
git config user.name "Ankit Pal"
git add .
git commit -m "Add SOC Analyst portfolio projects (Splunk brute-force & Phishing triage)"
git branch -M main
git remote add origin https://github.com/ankitpal9056/soc-analyst-portfolio.git
git push -u origin main
```

---

## Option B: Using GitHub Web UI (No Git Installation Needed)

1. Go to [github.com](https://github.com/) and create a **New Repository** named `soc-analyst-portfolio`.
2. Click **uploading an existing file** on the empty repository page.
3. Drag and drop the contents of `C:\Users\Ankit\.gemini\antigravity\scratch\soc-analyst-portfolio` into the browser (or upload folder-by-folder while keeping the directory structure).
4. Write commit message `Add SOC Analyst portfolio projects` and click **Commit changes**.

---

## Before Pushing (Optional Polish)

- Run the Splunk queries locally on `http://localhost:8000` and save screenshots inside `project-1-splunk-brute-force/screenshots/`.
- If you test a real spam email header in MXToolbox / VirusTotal / AbuseIPDB, save redacted screenshots in `project-2-phishing-investigation/screenshots/` and update the Threat Intel scores table.
- Update your name/GitHub profile link in `README.md` if needed.
