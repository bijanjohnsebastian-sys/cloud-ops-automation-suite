# Server Health Monitor

Lightweight CLI tool for monitoring server resources (CPU, RAM, disk), TCP ports, and HTTP endpoints. Stores historical metrics in SQLite and outputs structured JSON alerts when thresholds are exceeded.

Built with Python standard library only (zero external dependencies). Works on Linux and Windows.

## Features

- **System Metrics:** Tracks CPU usage, RAM availability, and disk space.
- **Network Checks:** Verifies open TCP ports and HTTP endpoint status/latency.
- **SQLite Persistence:** Logs all runs, raw metrics, and alert history locally (`metrics.db`).
- **JSON Alerting:** Emits clean JSON events (`firing` / `resolved`) to `stdout` for easy integration with log collectors or ticketing pipelines.
- **Daemon Mode:** Supports continuous background monitoring with configurable cooldowns and data retention.

## Usage

**Single check with full metric output:**
```bash
python health_monitor.py --once --snapshot --port 22 --url https://example.com/health
```

**Alert-only check (silent when healthy):**
```bash
python health_monitor.py --once --ram-threshold 85 --disk-threshold 90
```

**Continuous monitoring using a config file:**
```bash
python health_monitor.py --daemon --interval 60 --config config.json
```

## Example Alert Output

```json
{
  "type": "alert",
  "event": "firing",
  "timestamp": "2026-12-25T13:52:28.301Z",
  "hostname": "web-01",
  "metric": "ram_usage",
  "target": "system",
  "status": "breached",
  "value": 91.4,
  "unit": "percent",
  "threshold": 85.0,
  "message": "ram_usage for system is 91.4 percent, breaching threshold 85.0"
}
```

## Database Schema

Metrics are stored in SQLite across three tables:
- `runs`: Execution timestamps, host info, and overall health status.
- `metrics`: Individual measurements, values, thresholds, and status (`ok`, `breached`, `error`).
- `alerts`: State changes (`firing` and `resolved` events) linked to specific metrics.