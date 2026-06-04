import re
from collections import Counter

# Configuration
LOG_FILE = "server_logs.txt"
FAILED_THRESHOLD = 3

def parse_logs(file_path):
    """
    Reads a log file line by line, identifies failed login attempts,
    and returns a count of failures per IP address.
    """
    # Regex pattern to capture the IP address in a standard log line
    # Looks for 4 groups of digits separated by periods (e.g., 203.0.113.5)
    ip_pattern = re.compile(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})')
    
    failed_ips = []

    try:
        with open(file_path, 'r') as file:
            for line in file:
                # Check if the line indicates a failed login
                if "Failed login attempt" in line:
                    match = ip_pattern.search(line)
                    if match:
                        # Extract the IP string and add it to our list
                        failed_ips.append(match.group(1))
                        
    except FileNotFoundError:
        print(f"[!] Error: The file '{file_path}' was not found.")
        return None

    # Counter automatically groups items and tallies them up
    return Counter(failed_ips)

def generate_security_report(ip_counts, threshold):
    """
    Analyzes the tallies and prints a structured security alert report.
    """
    print("=" * 50)
    print("          AUTOMATED SECURITY LOG REPORT          ")
    print("=" * 50)
    print(f"Scanning for IPs with >= {threshold} failed login attempts...\n")
    
    incidents_found = False
    
    for ip, count in ip_counts.items():
        if count >= threshold:
            print(f"[🚨 ALERT] Potential Brute-Force Detected!")
            print(f"   |-- Source IP: {ip}")
            print(f"   |-- Total Failed Attempts: {count}")
            print(f"   |-- Recommended Action: Block IP at Firewall / Audit account logs.\n")
            incidents_found = True
            
    if not incidents_found:
        print("[✓] Scan complete. No anomalous activity detected matching threshold.")
        
    print("=" * 50)

if __name__ == "__main__":
    # 1. Parse the raw log file
    tally = parse_logs(LOG_FILE)
    
    # 2. If parsing was successful, evaluate the security metrics
    if tally is not None:
        generate_security_report(tally, FAILED_THRESHOLD)