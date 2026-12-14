# Windows SOC Monitoring and Threat Detection Lab

A Python-based Security Operations Centre (SOC) monitoring project that collects, processes and analyses Windows Security events to identify suspicious login activity and generate security alerts.

## Project Overview

This project demonstrates how a basic SOC monitoring solution can be developed using Python and Windows Security logs.

The application collects Windows authentication events, analyses login activity using predefined detection rules, identifies potentially suspicious behaviour and generates security reports in CSV and JSON formats.

A Streamlit dashboard provides a visual interface for monitoring alerts, filtering results and investigating related events.

The project was developed as part of my practical cybersecurity portfolio to demonstrate skills in security monitoring, log analysis, threat detection, Python programming and incident investigation.

## Project Objectives

- Collect Windows Security log events.
- Process and normalise authentication event data.
- Detect suspicious login patterns.
- Identify potentially malicious authentication activity.
- Generate structured security alerts.
- Provide a dashboard for monitoring and investigation.
- Test detection functionality using synthetic and real Windows event data.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python 3.13 | Core programming language |
| Pandas | Data processing and analysis |
| Streamlit | SOC monitoring dashboard |
| Pytest | Automated testing |
| Windows Security Logs | Authentication event source |
| PowerShell | Windows event collection and execution |
| CSV and JSON | Security report formats |

## System Architecture

The application follows this workflow:

```text
Windows Security Logs
         |
         v
   Event Collector
         |
         v
     Event Parser
         |
         v
   Detection Engine
         |
         v
   Security Alerts
         |
    +----+----+
    |         |
    v         v
 CSV/JSON   Streamlit
 Reports    Dashboard
                |
                v
         Alert Investigation
```

## Detection Rules

The detection engine implements five security detection rules.

| Detection Rule | Severity | Description |
|---|---|---|
| BRUTE_FORCE | HIGH | Identifies repeated failed login attempts within a defined time window. |
| ACCOUNT_LOCKOUT | MEDIUM | Detects Windows account lockout events. |
| SUCCESS_AFTER_FAILURES | MEDIUM | Identifies successful authentication following multiple failed attempts. |
| PASSWORD_SPRAYING | HIGH | Identifies multiple accounts experiencing failed logins from the same source IP. |
| AFTER_HOURS_LOGON | MEDIUM | Detects successful logins outside the configured working hours using South African local time. |

The detection engine analyses Windows authentication events, including:

- Event ID 4624 – Successful logon.
- Event ID 4625 – Failed logon.
- Event ID 4740 – Account lockout.

## Project Structure

```text
Windows-SOC-Monitoring-Lab/
│
├── dashboard.py
├── requirements.txt
├── .gitignore
│
├── docs/
│
├── raw_exports/
│
├── reports/
│
├── sample_logs/
│   └── windows_security_sample.csv
│
├── screenshots/
│   ├── 01_soc_dashboard.png
│   ├── 02_automated_tests.png
│   ├── 03_windows_event_collection.png
│   └── 04_real_event_analysis.png
│
├── src/
│   ├── collector.py
│   ├── main.py
│   │
│   └── analyzer/
│       ├── event_parser.py
│       ├── detection_engine.py
│       ├── report_generator.py
│       └── __init__.py
│
└── tests/
    └── test_detections.py
```

The `raw_exports/` and `reports/` directories are used locally and are excluded from GitHub where appropriate to prevent accidental publication of real event data and generated reports.

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/Hamza-Isani/Windows-SOC-Monitoring-Lab.git
```


### 2. Navigate into the project

```bash
cd Windows-SOC-Monitoring-Lab
```

### 3. Create a virtual environment

```bash
python -m venv .venv
```

### 4. Activate the virtual environment

Windows Command Prompt:

```bat
.venv\Scripts\activate
```

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

### 5. Install dependencies

```bash
python -m pip install -r requirements.txt
```

## Running the Application

### Analyse synthetic sample data

Run:

```bash
python -m src.main
```

The application processes the sample Windows Security events and generates security alerts.

### Launch the SOC dashboard

Run:

```bash
python -m streamlit run dashboard.py
```

The dashboard provides:

- Total events processed.
- Total security alerts.
- HIGH and MEDIUM severity metrics.
- Alerts grouped by detection rule.
- Severity and rule filters.
- CSV report downloads.
- An alert investigation panel showing related events from the same source IP.

### Collect real Windows Security events

Open an Administrator PowerShell terminal and navigate to the project directory.

Run the collector using the virtual environment's Python executable:

```powershell
.\.venv\Scripts\python.exe -m src.collector
```

Administrator privileges are required to access the Windows Security event log.

The collector exports supported authentication events to:

```text
raw_exports/windows_events.csv
```

### Analyse collected Windows events

Run:

```powershell
.\.venv\Scripts\python.exe -m src.main --input raw_exports/windows_events.csv
```

The application processes the collected events and generates security reports.

## Testing and Results

Automated testing was performed using Pytest.

The test suite contains nine tests covering:

- Event parsing and timestamp handling.
- Brute-force detection.
- Account lockout detection.
- Successful login following failed attempts.
- Password spraying detection.
- After-hours login detection.
- Normal login behaviour.
- Failed login attempts below the detection threshold.
- Failed login attempts outside the configured time window.

**Latest automated test result:**

```text
9 passed in 0.68s
```

### Synthetic Data Results

The synthetic dataset contained 20 events.

The detection engine generated five alerts:

| Severity | Alerts |
|---|---:|
| HIGH | 2 |
| MEDIUM | 3 |
| Total | 5 |

All five detection rules were successfully verified using synthetic data and automated tests.

### Real Windows Event Results

A real Windows Security event collection and analysis run produced the following results:

| Measurement | Result |
|---|---:|
| Events exported | 14 |
| Successful logons (4624) | 12 |
| Failed logons (4625) | 2 |
| Account lockouts (4740) | 0 |
| Events processed | 14 |
| Alerts generated | 2 |
| HIGH alerts | 0 |
| MEDIUM alerts | 2 |

The application successfully processed real Windows event data and generated CSV and JSON security reports.

The real-data run demonstrated event collection and analysis. It did not demonstrate a successful real brute-force attack. Brute-force and password-spraying detection were verified using synthetic data and automated tests.

## Screenshots and Evidence

The following screenshots demonstrate the SOC monitoring dashboard, automated testing, real Windows Security event collection and security event analysis.

### 1. SOC Monitoring Dashboard

![SOC Monitoring Dashboard](screenshots/01_soc_dashboard.png)

### 2. Automated Tests

![Automated Test Results](screenshots/02_automated_tests.png)

### 3. Windows Security Event Collection

![Windows Event Collection](screenshots/03_windows_event_collection.png)

### 4. Real Windows Event Analysis

![Real Event Analysis](screenshots/04_real_event_analysis.png)

1. `01_soc_dashboard.png` – Streamlit SOC monitoring dashboard.
2. `02_automated_tests.png` – Automated test results.
3. `03_windows_event_collection.png` – Real Windows Security event collection.
4. `04_real_event_analysis.png` – Analysis of collected Windows events.

## Security and Privacy Considerations

- Real Windows event exports are excluded from the repository.
- Generated CSV and JSON reports are excluded by default.
- The `.gitignore` file excludes the virtual environment and temporary Python files.
- Synthetic sample data is used for demonstration and testing.
- Administrator privileges are required for collecting Windows Security logs.

## Current Limitations

- Detection is based on predefined rules rather than a trained machine learning model.
- The system currently focuses on authentication and logon-related events.
- Detection results depend on the quality and availability of Windows event data.
- Real-world brute-force and password-spraying attacks have not been demonstrated in the live Windows environment.
- The application is a portfolio-level monitoring prototype, not a replacement for a production SIEM platform.

## Future Improvements

Potential improvements include:

- Integrating additional Windows Security event types.
- Adding configurable detection thresholds.
- Implementing machine learning-based anomaly detection.
- Improving alert prioritisation and investigation workflows.
- Adding email or other notification capabilities.
- Supporting additional log sources.
- Improving dashboard reporting and visualisations.

## Skills Demonstrated

- Python programming.
- Security log analysis.
- Windows Security event monitoring.
- Threat detection and alert generation.
- SOC monitoring workflows.
- Security incident investigation.
- Data processing with Pandas.
- Dashboard development with Streamlit.
- Automated testing with Pytest.
- Technical documentation and project development.

## Disclaimer

This project was developed for educational and cybersecurity portfolio purposes. Real Windows event collection is performed on the local system with appropriate administrative permissions. Synthetic data is used to demonstrate detection scenarios safely.

---

**Project:** Windows SOC Monitoring and Threat Detection Lab  
**Category:** Cybersecurity / Security Operations  
**Technologies:** Python, Pandas, Streamlit, Pytest, Windows Security Logs 