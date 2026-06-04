# Automated Security Log Parser & Incident Alerter

### 📌 Project Overview
In an enterprise environment, scanning through millions of raw server log entries manually to detect security threats is impossible. This project is a lightweight, high-performance command-line utility written in Python that automates log analysis. 

It uses advanced regular expressions to parse server log files, isolate security event signatures (specifically failed authentication attempts), aggregates the data by source IP address, and triggers high-priority alerts when potential brute-force attacks cross a defined threshold.

### ⚙️ Technologies & Tools Used
* **Language:** Python 3.10+
* **Core Modules:** `re` (Regular Expressions), `collections` (Advanced Data Structures)
* **Version Control:** Git & GitHub

### 🚀 How It Works (Architecture)
1. **File Ingestion:** The script opens a target log file stream safely using Python context managers, ensuring memory efficiency even with large files.
2. **Pattern Matching:** It scans line-by-line using a compiled regular expression (`re.compile`) optimized to extract IPv4 addresses only from lines flagging authentication failures.
3. **Data Aggregation:** Extracted IPs are fed into a `Counter` object to dynamically map and tally frequencies.
4. **Threat Intelligence Evaluation:** The system evaluates the tallies against a configurable threshold parameter. If an IP exceeds the baseline, an actionable security incident report is generated with recommended remediation steps.

### 📊 Sample Output & Deployment

To run the script locally:
```bash
python log_parser.py