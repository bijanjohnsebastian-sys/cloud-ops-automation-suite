import subprocess
import sys
import threading
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DASHBOARD_URL = "http://127.0.0.1:8080"
BROWSER_DELAY_SECONDS = 1.2
HEALTH_ALERT_EXIT_CODE = 1


def run(folder, script, *arguments, accepted=(0,)):
    print(f"\n[{folder}] {' '.join((script, *arguments))}", flush=True)
    result = subprocess.run([sys.executable, script, *arguments], cwd=ROOT / folder)
    if result.returncode not in accepted:
        raise SystemExit(f"{script} failed with exit code {result.returncode}")


def collect_data():
    run(
        "server-health-monitor", "health_monitor.py", "--once", "--url", "https://example.com",
        accepted=(0, HEALTH_ALERT_EXIT_CODE),
    )
    run("log-incident-triage", "log_triage.py", "--generate-sample")
    run("log-incident-triage", "log_triage.py", "sample_server.log")
    run("warehouse-anomaly-auditor", "logistics_auditor.py", "--seed-db", "--force")


def serve_dashboard():
    browser = threading.Timer(BROWSER_DELAY_SECONDS, webbrowser.open, args=(DASHBOARD_URL,))
    browser.start()
    try:
        run("operations-dashboard", "ops_dashboard.py")
    finally:
        browser.cancel()


def main():
    try:
        collect_data()
        serve_dashboard()
    except KeyboardInterrupt:
        print("\nDemo stopped")


if __name__ == "__main__":
    main()
