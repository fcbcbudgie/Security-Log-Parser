# SIEM-Ready Automated Security Log Parser & Risk Engine

### 📌 Project Overview
In enterprise environments, security operations centers (SOCs) must process millions of raw log entries daily to isolate legitimate threats from noise. This project is a high-performance command-line utility written in Python designed to automate log parsing and threat triage.

The tool implements regular expressions to process server logs line-by-line, identifies failed authentication signatures, and extracts targeted metadata. Going beyond basic counting, it features a dynamic risk-scoring engine that automatically escalates threat severity when high-value accounts (such as `root` or `admin`) are targeted, ultimately exporting structured, SIEM-ready incident data.

### ⚙️ Technologies & Tools Used
* **Language:** Python 3.10+
* **Core Modules:** `re` (Regular Expressions), `json` (Data Serialization), `collections` (Advanced Data Structures)
* **Version Control:** Git & GitHub (Utilizing a multi-branch feature lifecycle)

---

### 🚀 Git Branching & Project Evolution
To demonstrate professional software development workflows, this repository is organized into distinct feature branches showcasing iterative development:

1. **`main`:** The foundational build focusing on Regex pattern matching and basic frequency tallying.
2. **`feature/json-output`:** Introduced data serialization, restructuring text-based security alerts into standard JSON arrays for external tool integration.
3. **`feature/risk-scoring`:** Developed the core contextual intelligence engine, introducing automatic risk escalation based on user-account targets and brute-force attempt thresholds.

---

### 🧠 System Architecture & Logic
1. **Memory-Efficient File Stream:** Opens log files using Python context managers, processing files line-by-line to handle enterprise-scale datasets without memory exhaustion.
2. **Dual-Pattern Extraction:** Uses optimized compiled regular expressions (`re.compile`) to simultaneously isolate both IPv4 addresses and targeted usernames from failed authentication log lines.
3. **Risk Scoring Engine:** Evaluates threats on a dynamic 0–100 scale. Threats cross-referenced with a hardcoded `CRITICAL_ACCOUNTS` watch list are instantly escalated to `HIGH` or `CRITICAL` severity status.
4. **Structured JSON Output:** Formats high-risk data into clean JSON objects, mimicking standard SIEM (Security Information and Event Management) inputs for immediate firewall or orchestration blocklists.

---

### 📊 Sample Output & Deployment

To execute the fully upgraded security script locally:
```bash
python log_parser.py
