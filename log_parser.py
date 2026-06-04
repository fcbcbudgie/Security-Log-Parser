import re
import json
from collections import Counter

# Configuration
LOG_FILE = "server_logs.txt"
EXPORT_FILE = "security_alerts.json"
FAILED_THRESHOLD = 3

def parse_logs(file_path):
    """Reads a log file and returns a count of failures per IP address."""
    ip_pattern = re.compile(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})')
    failed_ips = []

    try:
        with open(file_path, 'r') as file:
            for line in file:
                if "Failed login attempt" in line:
                    match = ip_pattern.search(line)
                    if match:
                        failed_ips.append(match.group(1))
    except FileNotFoundError:
        print(f"[!] Error: The file '{file_path}' was not found.")
        return None

    return Counter(failed_ips)

def generate_security_report(ip_counts, threshold):
    """Prints a report and returns a list of high-risk incidents for JSON export."""
    print("=" * 50)
    print("          AUTOMATED SECURITY LOG REPORT          ")
    print("=" * 50)
    
    high_risk_incidents = []
    
    for ip, count in ip_counts.items():
        if count >= threshold:
            print(f"[🚨 ALERT] Potential Brute-Force: {ip} ({count} attempts)")
            
            # Structure the data as a clean dictionary
            incident_data = {
                "event_type": "Potential Brute-Force Attack",
                "source_ip": ip,
                "failed_attempts": count,
                "remediation_action": "Block IP at Firewall"
            }
            high_risk_incidents.append(incident_data)
            
    if not high_risk_incidents:
        print("[✓] Scan complete. No anomalous activity detected.")
        
    print("=" * 50)
    return high_risk_incidents

def export_to_json(incidents, output_path):
    """Saves high-risk incident data into a structured JSON file."""
    if not incidents:
        return
    
    try:
        with open(output_path, 'w') as json_file:
            # json.dump cleanly formats and writes the data to a file
            # indent=4 makes the JSON pretty and easy for humans to read
            json.dump(incidents, json_file, indent=4)
        print(f"[✓] Successfully exported security metrics to '{output_path}'")
    except Exception as e:
        print(f"[!] Failed to export JSON data: {e}")

if __name__ == "__main__":
    tally = parse_logs(LOG_FILE)
    
    if tally is not None:
        # Generate the report and collect any flagged incidents
        flagged_events = generate_security_report(tally, FAILED_THRESHOLD)
        
        # Export the collected incidents to a JSON file
        export_to_json(flagged_events, EXPORT_FILE)