# SSH Log Analyzer (Python 3, no installs)
Parses auth logs, flags brute-force IPs and writes `report.html` with charts and ready-to-paste firewall rules.
**Special:** it turns raw logs into a security report you could hand to a team.
## Run
Needs Python 3.8+. `python3 analyzer.py --demo` then open `report.html`.
Real logs: `python3 analyzer.py /var/log/auth.log --threshold 10`
# Python SSH Log Analyzer

## Overview
A cybersecurity tool that analyzes SSH authentication logs,
identifies suspicious login attempts, and generates an HTML
security report.

## Features
- SSH authentication log analysis
- Failed login detection
- Potential brute-force attack detection
- Configurable detection threshold
- IP address and username tracking
- Recommended UFW firewall rules
- HTML security reports
- Simulated data for demonstration

## Technologies
- Python
- HTML and CSS
- Regular expressions
- Linux
- SSH
- UFW Firewall

## Requirements
- Python 3.8 or newer
- No external Python packages required

## How to Run

### Windows
```powershell
python analyzer.py --demo
start report.html
```

### Linux
```bash
python3 analyzer.py --demo
xdg-open report.html
```

### Analyze Real Linux Logs
```bash
python3 analyzer.py /var/log/auth.log --threshold 10
```

## Demo Results

| Metric | Result |
|---|---:|
| Failed login attempts | 475 |
| Unique IP addresses | 71 |
| Flagged IP addresses | 3 |

Results are based on simulated authentication logs.

## Skills Demonstrated
- Cybersecurity
- Security automation
- Python programming
- Log analysis
- Network security
- Linux system administration

## Security Note
Review recommended firewall rules before applying them.

## Author
Robin Singh