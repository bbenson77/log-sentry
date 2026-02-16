# Log-Sentry

Log-Sentry is a SOC-style log triage tool built in Python.

It analyzes authentication logs and detects suspicious activity such as brute force attacks using rule-based detection logic.

---

## Features (Current Version: v6)

- Parses SSH authentication logs
- Detects brute force attacks (threshold-based)
- Detects password spray attacks (unique username targeting)
- Detects brute force burst activity within time windows
- Configurable thresholds via YAML configuration
- Generates structured JSON investigation report
- Risk scoring engine (SOC-style severity classification)
- Outputs terminal-based investigation summary

---

## Project Structure

log-sentry/
├── src/
│ └── main.py
├── samples/
├── reports/
├── tests/
├── docs/
├── config.yml
├── requirements.txt
└── README.md


---

## Detection Logic (v6)

### Brute Force Detection
Flags an IP address if failed login attempts exceed the configured threshold.

### Password Spray Detection
Flags an IP address if it targets multiple unique usernames above the configured threshold.

### Brute Force Burst Detection
Flags an IP address if multiple failed attempts occur within a short time window (e.g., 60 seconds).

### Risk Scoring Engine
Assigns a numerical risk score to each IP based on detected behaviors:

- Brute force burst activity increases risk score
- Password spray activity increases risk score
- Final severity levels:
  - LOW
  - MEDIUM
  - HIGH

---

## How to Run

From the root directory:

python src/main.py


---

## Roadmap

- [x] Password spray detection
- [ ] Web log scanning detection
- [x] JSON report output
- [x] Risk scoring system
- [ ] HTML report generation
- [ ] Streamlit dashboard interface
