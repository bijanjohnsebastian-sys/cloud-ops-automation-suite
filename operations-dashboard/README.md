# Operations Dashboard

A local web page that brings the results of the other three tools together: server health, log
incidents and the warehouse audit. It is one Python file, needs Python 3.8+ and no extra packages,
and only reads the databases, never writes to them.

## Run it

```
python ops_dashboard.py
```

Then open http://127.0.0.1:8080. On Windows, use `py` if `python` isn't on your PATH.

By default it looks for the databases in the neighbouring folders:

| Database | Default location | Created by | Flag |
| --- | --- | --- | --- |
| Metrics | `../server-health-monitor/metrics.db` | `health_monitor.py` | `--metrics-db` |
| Incidents | `../log-incident-triage/incidents.db` | `log_triage.py` | `--incidents-db` |
| Warehouse | `../warehouse-anomaly-auditor/warehouse.db` | `logistics_auditor.py` | `--warehouse-db` |

Run each tool from its own folder so its database ends up in the right place. To use other files
or another port:

```
python ops_dashboard.py --metrics-db /data/metrics.db --port 9000
```

If a database is missing or unreadable, its tab says so and the others keep working.

## What it shows

- **Infrastructure Health:** CPU, RAM and disk usage and HTTP checks from the latest run, plus
  every alert that hasn't recovered yet, including closed TCP ports.
- **Log Incident Triage:** totals for `CRITICAL`, `ERROR` and `TIMEOUT`, and one row per unique
  incident with its event count and first and last occurrence.
- **Warehouse Operations Audit:** stuck orders, unusual picking times and stock that doesn't match
  the ledger, using the default limits of `logistics_auditor.py`.

**Refresh** reloads everything from the databases. All times are in UTC. The same data is available
as JSON at `/api/data`.
