# def detect_threats(logs):
#     suspicious_logs = []
#     for log in logs:
#         msg = log['message'].lower()
#         if any(keyword in msg for keyword in ["failed login", "error", "unauthorized", "malware"]):
#             suspicious_logs.append(log)
#     return suspicious_logs

from collections import defaultdict
from datetime import datetime, timedelta #to check failed login within 5 min

def detect_threats(logs):
    suspicious_logs = []
    failed_login_tracker = defaultdict(list)

    for log in logs:
        msg = log['message'].lower()
        
        # Parse timestamp safely
        try:
            timestamp = datetime.strptime(log['timestamp'], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            # Skip logs with invalid timestamp
            continue

        # Keyword-based detection
        if any(keyword in msg for keyword in ["malware", "unauthorized", "error"]):
            suspicious_logs.append(log)

        # Failed login tracking
        if "failed login" in msg:
            ip = msg.split()[-1]  # assumes IP is last word
            failed_login_tracker[ip].append(timestamp)
            # check if >3 failed attempts in 5 mins basically this brute force
            attempts = [t for t in failed_login_tracker[ip] if timestamp - t <= timedelta(minutes=5)]
            if len(attempts) >= 3:
                suspicious_logs.append({
                    "timestamp": log['timestamp'],
                    "message": f"Multiple failed logins from {ip}"
                })

    return suspicious_logs
