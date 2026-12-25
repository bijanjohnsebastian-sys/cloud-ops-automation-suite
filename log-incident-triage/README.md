# log_triage

Turns noisy server logs into a short list of incidents. It pulls out `ERROR`, `CRITICAL` and
`TIMEOUT` events, groups the ones that differ only by IDs, IPs or numbers, keeps running totals
in SQLite and writes a Markdown or JSON report.

Needs Python 3.8+ and nothing else. On Windows, use `py` if `python` isn't on your PATH.

## Features

- Reads common formats: app logs, syslog, nginx/Apache error logs, JSON lines
- Groups repeats by hashing a masked pattern, e.g. `Job <uuid> failed after <*>ms`
- Reads only new lines on the next run, even if the log was rotated in between
- Skips stack trace lines, so one failure counts once
- Files `WARN` and `ERROR` lines that mention a timeout under `TIMEOUT`, and `FATAL` under `CRITICAL`

## Usage

Create `sample_server.log` and analyse it:

```bash
python log_triage.py --generate-sample
python log_triage.py sample_server.log
```

Pass several files, a folder of `.log` files or a glob, and pick the report format:

```bash
python log_triage.py app.log worker.log
python log_triage.py "logs/*.log" --format json --output report.json
```

Leave out the logs to report on what is already in the database:

```bash
python log_triage.py --severity critical --top 10
```

Reports go to `incident_report.md` or `incident_report.json` by default. Use `--db` to pick
another database file.

## Database

`incidents` has one row per unique pattern:

| Column | Meaning |
| --- | --- |
| `fingerprint` | Hash of severity and pattern (primary key) |
| `severity` | `CRITICAL`, `ERROR` or `TIMEOUT` |
| `pattern`, `sample` | Masked message and the first real one seen |
| `occurrences` | Total events |
| `first_seen`, `last_seen` | UTC timestamps; times without an offset are read as UTC |

`sources` tracks read progress per log: `path`, `byte_offset`, `checksum`, `processed_at`.
