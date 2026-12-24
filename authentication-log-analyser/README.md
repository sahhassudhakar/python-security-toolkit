# Authentication Log Analyser

A Python-based security monitoring tool that analyses
authentication logs and identifies potentially suspicious
login activity using rule-based detection.

## Overview

This project simulates a basic authentication monitoring
workflow used in Security Operations Centres (SOCs).

It processes authentication logs, calculates login statistics,
tracks activity by source IP address and generates security
alerts and reports.

## Features

- Authentication log parsing
- Successful and failed login statistics
- IP-based activity tracking
- Unique IP address identification
- Potential brute-force detection
- Potential account compromise detection
- Potential password spraying detection
- Malformed log handling
- Automated text report generation
- File exception handling
- Automated unit tests

## Technologies

- Python 3
- Python standard library
- pathlib
- datetime
- unittest
- Git and GitHub

No third-party dependencies are required.

## Detection Rules

| Rule | Condition | Severity |
|---|---|---|
| Brute force | At least 5 failures from one IP | Medium |
| Potential compromise | Success after 5 consecutive failures for the same IP and account | High |
| Password spraying | Failures against at least 3 distinct accounts from one IP | Medium |

## Usage

Run from the project directory:

    python analyser.py

The program reads sample_logs.txt and generates
security_report.txt.

## Sample Results

- Total login attempts: 10
- Successful logins: 3
- Failed logins: 7
- Unique IP addresses: 4
- Failure rate: 70%
- Security alerts: 2

## Automated Testing

Run the test suite:

    python -m unittest test_analyser -v

The suite contains eight tests covering normal authentication,
suspicious activity, malformed logs, empty files and
detection accuracy.

## Limitations

- Uses a simplified authentication log format.
- Assumes logs are chronologically ordered.
- Detection thresholds are illustrative and configurable in code.
- Does not implement time-window-based detection.
- Does not fully validate timestamps or IP address formats.
- Alerts indicate suspicious patterns, not confirmed attacks.
- Generated reports overwrite previous reports.

## Future Improvements

- Time-window-based detection
- JSON and CSV report exports
- Command-line arguments
- Configurable detection rules
- Real-world log format support
- Integration with a SOC dashboard

## Ethical Use

This project uses simulated authentication logs and reserved
documentation IP addresses. It is intended for educational
and defensive cybersecurity purposes.

## Author

Sahhas Sudhakar
