from flask import Flask, render_template
from modules.analyzer import detect_threats, anomaly_score
import csv

app = Flask(__name__)

def load_logs():
    logs = []
    with open("static/sample_logs.csv", "r") as file:
        reader = csv.DictReader(file)
        for row in reader:
            logs.append(row)
    return logs

@app.route("/")
def dashboard():
    logs_data = load_logs()

    threat_alerts = detect_threats(logs_data)
    anomalies = anomaly_score(logs_data)

    alerts = []
    for i, anomaly in enumerate(anomalies):
        score = anomaly["score"]

        if score >= 60:
            severity = "critical"
        elif score >= 30:
            severity = "high"
        else:
            severity = "low"

        alerts.append({
            "time": f"10:{30 + i:02d}",
            "user": anomaly["user"],
            "event": anomaly["reason"],
            "severity": severity
        })

    critical_count = sum(1 for a in alerts if a["severity"] == "critical")

    return render_template(
        "dashboard.html",
        logs=len(logs_data),
        threats=len(threat_alerts),
        critical=critical_count,
        users=len(set(log["username"] for log in logs_data)),
        alerts=alerts
    )

if __name__ == "__main__":
    app.run(debug=True)