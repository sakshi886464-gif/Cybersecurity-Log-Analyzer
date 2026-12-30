# Cybersecurity Log Analyzer & Threat Detector

## Project Overview
Cybersecurity Log Analyzer is a Python-based project that analyzes log files to identify suspicious activities and potential security threats.

## Features
- Brute Force Attack Detection
- Port Scan Detection
- Suspicious Login Detection
- Risk Score Calculation
- Threat Severity Classification
- Invalid Log Detection
- Timestamp Validation
- Event Validation
- Login and Port Validation
- Automatic Threat Summary
- Security Report Generation

## Technologies Used
- Python
- File Handling
- Lists and Dictionaries
- Exception Handling
- DateTime Module

## Project Structure
```text
Cybersecurity Log Analayzer/
│
├── data/
│   ├── src/
│   │   └── tests/
│   │       └── main.py
│   ├── logs.txt
│   └── report.txt
│
└── README.md
```

## How to Run

Open the project folder in VS Code and run this command in the terminal:

```bash
python data/src/tests/main.py
```

## Output
The project detects suspicious activities, calculates risk scores, classifies threat severity, and generates a security report.

## Project Purpose
This project was developed to practice Python programming and understand basic cybersecurity log analysis and threat detection.

## Author
Sakshi
### Sample Output

```text
BRUTE FORCE DETECTION
Possible Brute Force Attack
IP: 192.168.1.10
Failed Attempts: 3
Risk Score: 60/100
Severity: HIGH

PORT SCAN DETECTION
Possible Port Scan
IP: 192.168.1.50
Ports Scanned: 6
Risk Score: 60/100
Severity: HIGH

SUSPICIOUS LOGIN DETECTION
IP: 192.168.1.60
Username: admin
Risk Score: 60/100
Severity: HIGH

OVERALL THREAT SUMMARY
Brute Force Attacks: 1
Port Scans: 1
Suspicious Logins: 1
Total Threats Detected: 3
Security Status: THREATS DETECTED
```
