import os
import hashlib
import psutil
import json
import subprocess
from datetime import datetime
import smtplib
from email.mime.text import MIMEText

# ----------------------
# Load or Create Config
# ----------------------
CONFIG_FILE = "hids_config.json"

if not os.path.exists(CONFIG_FILE):
    default_config = {
        "files_to_monitor": ["/etc/passwd", os.path.expanduser("~/.bashrc")],
        "baseline_file": "baseline.txt",
        "alert_log": "alerts.log",
        "suspicious_cmds": ["nc", "ncat", "netcat", "bash -i", "http.server"],
        "email_settings": {
            "enabled": True,
            "smtp_server": "smtp.gmail.com",
            "smtp_port": 465,
            "sender_email": "kunj13091@gmail.com",
            "receiver_email": "ekta3059@gmail.com",
            "username": "kunj13091@gmail.com",
            "password": "gebvlparrrdmfuak"  # Replace with your actual 16-char app password
        }
    }
    with open(CONFIG_FILE, "w") as f:
        json.dump(default_config, f, indent=4)

with open(CONFIG_FILE, "r") as f:
    config = json.load(f)

files_to_monitor = config["files_to_monitor"]
baseline_file = config["baseline_file"]
alert_log = config["alert_log"]
suspicious_cmds = config["suspicious_cmds"]
email_settings = config.get("email_settings", {})

recent_alerts = set()

# ----------------------
# Send Email Alerts (SSL)
# ----------------------
def send_email_alert(subject, body):
    if not email_settings.get("enabled"):
        return
    try:
        msg = MIMEText(f"A security alert was triggered:\n\n{body}\n\nCheck the log file: {alert_log}")
        msg["Subject"] = subject
        msg["From"] = email_settings["sender_email"]
        msg["To"] = email_settings["receiver_email"]

        with smtplib.SMTP_SSL(email_settings["smtp_server"], email_settings["smtp_port"]) as server:
            server.login(email_settings["username"], email_settings["password"])
            server.send_message(msg)
    except Exception as e:
        print(f"[!] Failed to send email alert: {e}")

# ----------------------
# Logging with Optional Email
# ----------------------
def log_alert(message, level="INFO"):
    if message in recent_alerts:
        return
    timestamp = datetime.now().strftime("[%Y-%m-%d %H:%M:%S]")
    log_entry = f"{timestamp} [{level}] {message}"
    with open(alert_log, "a") as f:
        f.write(log_entry + "\n")
    print(log_entry)
    recent_alerts.add(message)

    if level in ["WARNING", "ERROR"]:
        send_email_alert(f"HIDS Alert: {level}", log_entry)

    if len(recent_alerts) > 100:
        recent_alerts.clear()

# ----------------------
# Hash a File
# ----------------------
def hash_file(path):
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except Exception as e:
        log_alert(f"[!] Error hashing file {path}: {e}", level="ERROR")
        return None

# ----------------------
# 1. File Integrity Check
# ----------------------
def check_file_integrity():
    current_hashes = {}
    for file in files_to_monitor:
        h = hash_file(file)
        if h:
            current_hashes[file] = h

    if not os.path.exists(baseline_file):
        log_alert("[*] Creating baseline...", level="INFO")
        with open(baseline_file, "w") as f:
            for file, h in current_hashes.items():
                f.write(f"{file}:{h}\n")
        log_alert("[+] Baseline created.", level="INFO")
        return

    with open(baseline_file, "r") as f:
        baseline = dict(line.strip().split(":", 1) for line in f if ":" in line)

    for file, current_hash in current_hashes.items():
        if file not in baseline:
            log_alert(f"[!] New file added to monitoring: {file}", level="WARNING")
        elif baseline[file] != current_hash:
            log_alert(f"[!] File changed: {file}", level="WARNING")

# ----------------------
# 2. Monitor Auth Log using journalctl
# ----------------------
def check_auth_log():
    try:
        output = subprocess.check_output(
            ["journalctl", "-xe", "--no-pager", "--since", "5 minutes ago"],
            stderr=subprocess.DEVNULL,
            text=True
        )
        for line in output.splitlines():
            if "Failed password" in line or "authentication failure" in line:
                log_alert(f"[!] Failed login attempt: {line.strip()}", level="WARNING")
    except Exception as e:
        log_alert(f"[!] Error reading journal logs: {e}", level="ERROR")

# ----------------------
# 3. Suspicious Process Detection
# ----------------------
def check_processes():
    for proc in psutil.process_iter(['pid', 'cmdline']):
        try:
            cmdline = " ".join(proc.info['cmdline'])
            for keyword in suspicious_cmds:
                if keyword.lower() in cmdline.lower():
                    log_alert(f"[!] Suspicious process: PID {proc.pid} - {cmdline}", level="WARNING")
        except Exception:
            continue

# ----------------------
# Run All Checks
# ----------------------
def main():
    log_alert("[*] HIDS Check Started", level="INFO")
    check_file_integrity()
    check_auth_log()
    check_processes()
    log_alert("[*] HIDS Check Finished\n", level="INFO")

if __name__ == "__main__":
    main()
