# Log-Sentry

Log-Sentry is a SOC-style log triage and detection engine built in Python.

It analyzes authentication logs, detects suspicious activity using rule-based detection logic, calculates risk scores, reconstructs attack timelines, and generates structured investigation reports in JSON and HTML format.

---

## 🚀 Features (Current Version: v9)

### 🔎 Log Parsing
- Parses SSH-style authentication logs
- Extracts timestamps, IP addresses, usernames, and login status

### 🛡 Detection Engine
- Brute Force (threshold-based detection)
- Brute Force Burst (time-window based detection)
- Password Spray (unique username targeting detection)

### 📊 Risk Scoring Engine
- Assigns numerical risk scores per IP
- Maps scores to severity levels (LOW / MEDIUM / HIGH)
- Combines multiple detections into a single investigation profile

### 🕒 Attack Timeline Engine
- Chronological reconstruction of login events
- Highlights suspicious events with severity and detection tags
- SOC-style investigation view

### 🧾 Reporting
- JSON structured investigation report
- HTML styled SOC investigation report
- Terminal-based investigation summary

### ⚙ CLI Support
- Custom log file path
- Disable JSON output flag
- Disable HTML output flag
- Custom output directory support

---

## 🏗 Project Structure

log-sentry/
│
├── src/
│ ├── main.py
│ └── cli.py
│
├── samples/
│ └── auth.log
│
├── config.yml
├── requirements.txt
├── README.md
└── .gitignore

---

## 🛠 How to Run

Run from the project root directory:

python src/main.py


Specify a custom log file:

python src/main.py --log samples/auth.log


Disable JSON output:


python src/main.py --no-json


Disable HTML output:

python src/main.py --no-html


Specify a custom output directory:

python src/main.py --outdir reports/custom


---

## 🧠 Detection Logic Overview

### Brute Force Threshold
Flags an IP address if failed login attempts exceed the configured threshold.

### Brute Force Burst
Flags an IP address if multiple failed attempts occur within a short time window (e.g., 60 seconds).

### Password Spray
Flags an IP address if it targets multiple unique usernames within a defined threshold.

### Risk Score Model
Each detection contributes to a cumulative score:

- Brute Force Burst → +60
- Password Spray → +40
- Threshold breach → configurable

Final severity levels:
- LOW
- MEDIUM
- HIGH

---

## 🎯 Purpose of This Project

This project simulates a real SOC investigation workflow:

- Log ingestion
- Detection correlation
- Risk scoring
- Timeline reconstruction
- Investigation report generation

It demonstrates blue-team detection engineering fundamentals and SOC-style analysis logic.

---

## 📌 Future Improvements

- IP reputation enrichment (threat intelligence integration)
- GeoIP enrichment
- MITRE ATT&CK technique tagging
- Real-time streaming support
- Streamlit dashboard interface

---

## 📸 Final Product Screenshots

### Terminal Detection Output
![Terminal Detection](docs/screenshots/final/terminal_detection_v9.png)

### HTML Investigation Report
![HTML Report](docs/screenshots/final/html_report_summary.png)

### Attack Timeline View
![Timeline](docs/screenshots/final/html_attack_timeline.png)

### CLI Custom Output Example
![CLI Example](docs/screenshots/final/cli_no_html_example.png)

### Configurable Detection Thresholds
![Config](docs/screenshots/final/config_thresholds.png)


## 👤 Author

Benjamin Benson  
Cybersecurity Graduate  
Focused on SOC Analysis & Detection Engineering
