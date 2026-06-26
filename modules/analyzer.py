def detect_threats(logs):
    alerts = []
    failed_count = {}
    ip_users = {}

    for log in logs:
        user = log["username"]
        ip = log["ip"]
        status = log["status"]

        # Detect multiple failed login attempts
        if status == "failed":
            failed_count[user] = failed_count.get(user, 0) + 1
            if failed_count[user] >= 3:
                alerts.append(f"⚠ Multiple failed logins for {user}")

        # Detect suspicious IP behavior
        if ip not in ip_users:
            ip_users[ip] = set()

        ip_users[ip].add(user)

        if len(ip_users[ip]) >= 3:
            alerts.append(f"🚨 Suspicious IP activity from {ip}")

    return alerts
def anomaly_score(logs):
    known_user_ips = {}
    anomalies = []

    for log in logs:
        user = log["username"]
        ip = log["ip"]
        status = log["status"]

        if user not in known_user_ips:
            known_user_ips[user] = set()

        score = 0
        reason = []

        if ip not in known_user_ips[user] and len(known_user_ips[user]) > 0:
            score += 40
            reason.append("new IP for existing user")

        if status == "failed":
            score += 30
            reason.append("failed login")

        if log["severity"] == "High":
            score += 30
            reason.append("high severity event")

        known_user_ips[user].add(ip)

        anomalies.append({
            "user": user,
            "ip": ip,
            "score": score,
            "reason": ", ".join(reason) if reason else "normal"
        })

    return anomalies