# cloud-ops-automation-suite

Three command-line tools for day-to-day operations work, plus a local dashboard that shows their
results in one place. Everything runs on the Python 3.8+ standard library, so there is nothing to
install.

## Quick start

```bash
python run_demo.py
```

This runs one health check, triages a generated sample log, seeds a sample warehouse and opens the
dashboard at http://127.0.0.1:8080. Press Ctrl+C to stop it. On Windows, use `py` if `python` isn't
on your PATH.

## Architecture

```
server-health-monitor      ->  metrics.db    \
log-incident-triage        ->  incidents.db   >  operations-dashboard  ->  browser
warehouse-anomaly-auditor  ->  warehouse.db  /
```

| Folder | What it does |
| --- | --- |
| [server-health-monitor](server-health-monitor) | Checks CPU, RAM, disk, TCP ports and URLs, and prints JSON alerts |
| [log-incident-triage](log-incident-triage) | Groups repeated log errors into unique incidents |
| [warehouse-anomaly-auditor](warehouse-anomaly-auditor) | Finds stuck orders, odd picking times and stock mismatches |
| [operations-dashboard](operations-dashboard) | Reads the three databases and serves the web page |

Each tool works on its own and keeps its data in its own SQLite file. The dashboard only reads those
files, so a missing database affects one tab and nothing else.

## Screenshots

![Infrastructure health](screenshots/infrastructure.png)

![Log incidents](screenshots/incidents.png)

![Warehouse audit](screenshots/warehouse.png)
