def parse_logs(file):
    logs = []
    for line in file:
        line = line.decode('utf-8').strip()
        if line:
            # Split only first 2 parts: date and time
            parts = line.split(maxsplit=2)
            timestamp = f"{parts[0]} {parts[1]}"  # combine date + time
            message = parts[2] if len(parts) > 2 else ""
            logs.append({
                "timestamp": timestamp,
                "message": message
            })
    return logs
