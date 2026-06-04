import re
import json
from collections import Counter

# Configuration
LOG_FILE = "server_logs.txt"
EXPORT_FILE = "security_alerts.json"
FAILED_THRESHOLD = 3

# High-value targets that trigger an automatic risk escalation
CRITICAL_ACCOUNTS = {"admin", "root", "administrator", "system"}

def parse_logs(file_path):
    """
    Reads a log file and returns:
    1. A Counter of total failures per IP address.
    2. A dictionary mapping IPs to the specific usernames they targeted.
    """
    # Regex to capture the IP address
    ip_pattern = re.compile(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})')
    # Regex to capture the username inside single quotes (e.g., user 'admin')
    user_pattern = re.compile(r"user '([^']+)'")
    
    failed_ips = []
    ip_targets = {} # Maps IP -> set of targeted usernames

    try:
        with open(file_path, 'r') as file:
            for line in file:
                if "Failed login attempt" in line:
                    ip_match = ip_pattern.search(line)
                    user_match = user_pattern.search(line)
                    
                    if ip_match and user_match:
                        ip = ip_match.group(1)
                        username = user_match.group(1)
                        
                        failed_ips.append(ip)
                        
                        # Track which users this specific IP is targeting
                        if ip not in ip_targets:
                            ip_targets[ip] = set()
                        ip_targets[ip].add(username)
                        
    except FileNotFoundError:
        print(f"[!] Error: The file '{file_path}' was not found.")
        return None, None

    return Counter(failed_ips), ip_targets

def calculate_risk(ip, count, targeted_users):
    """Calculates a dynamic risk score and severity string based on behavior."""
    # Base score is calculated from the number of failed attempts
    score = count * 10
    severity = "MEDIUM"
    
    # Check if any targeted accounts are on the critical watch list
    critical_targets = targeted_users.intersection(CRITICAL_ACCOUNTS)
    
    if count >= 5 or critical_targets:
        severity = "HIGH"
        score += 25  # Add a risk premium for dangerous behavior
        
    if count >= 3 and critical_targets:
        severity = "CRITICAL"
        score += 40  # Maximum escalation for focused attacks on admin accounts

    return min(score, 100), severity # Cap the score at 100

def generate_security_report(ip_counts, ip_targets, threshold):
    """Prints a risk-aware report and returns structured incident dictionaries."""
    print("=" * 60)
    print("          SIEM-READY RISK-BASED SECURITY REPORT          ")
    print("=" * 60)
    
    high_risk_incidents = []
    
    for ip, count in ip_counts.items():
        if count >= threshold:
            users_targeted = ip_targets.get(ip, set())
            
            # Run our new risk calculation engine
            risk_score, severity = calculate_risk(ip, count, users_targeted)
            
            print(f"[{severity} ALERT] Security Baseline Violation Detected")
            print(f"   |-- Source IP: {ip}")
            print(f"   |-- Total Failed Attempts: {count}")
            print(f"   |-- Targeted Accounts: {', '.join(users_targeted)}")
            print(f"   |-- Calculated Risk Score: {risk_score}/100")
            print(f"   |-- Action: Block IP immediately & trigger IR response.\n")
            
            incident_data = {
                "severity": severity,
                "risk_score": risk_score,
                "source_ip": ip,
                "failed_attempts": count,
                "users_targeted": list(users_targeted),
                "mitigation": "Isolate IP asset at perimeter firewall"
            }
            high_risk_incidents.append(incident_data)
            
    if not high_risk_incidents:
        print("[✓] Scan complete. All systems nominal.")
        
    print("=" * 60)
    return high_risk_incidents

def export_to_json(incidents, output_path):
    """Saves incident data into a structured JSON file."""
    if not incidents:
        return
    try:
        with open(output_path, 'w') as json_file:
            json.dump(incidents, json_file, indent=4)
        print(f"[✓] Threat metrics exported to '{output_path}'")
    except Exception as e:
        print(f"[!] Export failed: {e}")

if __name__ == "__main__":
    tally, targets = parse_logs(LOG_FILE)
    
    if tally is not None:
        flagged_events = generate_security_report(tally, targets, FAILED_THRESHOLD)
        export_to_json(flagged_events, EXPORT_FILE)