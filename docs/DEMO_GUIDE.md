# Academic & Local Lab Demonstration Guide

This walkthrough uses the included isolated local lab (`scripts/local_lab_app.py`) bound strictly to `127.0.0.1:5050`.

## Step-by-Step Demo Script

1. **Start the isolated local lab target:**
   ```powershell
   .\.venv\Scripts\python.exe scripts\local_lab_app.py
   ```
2. **Start VulnDrishti dashboard:**
   ```powershell
   .\.venv\Scripts\flask.exe --app run.py run --host 127.0.0.1 --port 5000
   ```
3. **Sign in** at `http://127.0.0.1:5000/login` using your configured `ADMIN_USERNAME` / `ADMIN_PASSWORD`.
4. **Show API Keys & Integrations (`/settings`):**
   - Point out that `crt.sh` operates keylessly (`No API Key Required (Public Service)`), NVD works with or without an optional key, VirusTotal requires `VIRUSTOTAL_API_KEY` (with non-commercial terms notice), and AI falls back cleanly offline when Gemini is disabled.
5. **Register Target & Confirm Authorization (`/targets`):**
   - Register `http://127.0.0.1:5050/` under **Local Lab Mode**.
   - Review the **Mandatory Authorization Checklist** and launch a **Passive** scan first.
6. **Review Discovery & Passive Findings (`/scans/<id>`):**
   - Show discovered pages, non-submitted form metadata, missing security headers, cookie flag checks, and `Werkzeug` technology fingerprint (explaining why banners alone are `informational`).
7. **Run Safe Active Scan:**
   - Return to `/targets`, select the lab target, choose **Safe Active**, confirm authorization, and run.
   - Open the reflected XSS finding (`/search?q=...`) and SQLite error-signature finding (`/item?id=...`); explain **Severity vs Confidence vs Validation Status (`Potential`)** and documented limits.
8. **Show AI-Assisted / Rule-Based Explanation:**
   - Click **Generate Explanation**, highlighting the explicit label (`AI-generated` or `Rule-based Assistant`) and demonstrating that AI cannot change `validation_status` or scope.
9. **Export Sanitized Reports & Compare Scans:**
   - Export HTML, PDF, and JSON reports from Scan Details (noting the `"Point-in-time assessment"` notice).
   - Compare two scans via `/scans/compare` (or load synthetic comparison via **Load Local Lab Demo Data**) to demonstrate **New**, **Resolved**, and **Recurring** findings matched by SHA-256 fingerprint.
