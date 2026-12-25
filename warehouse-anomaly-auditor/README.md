# Logistics Auditor

A command-line tool that audits warehouse picking and inventory data in a SQLite database and
reports anomalies as Markdown or JSON. It needs Python 3.8+ and no extra packages.

## Checks

1. **Stuck orders:** orders still in `PENDING`, `PICKING` or `PACKED` with no status change for
   24 hours or more.
2. **Picking duration outliers:** picks with a z-score of 3 or more against the average for their
   zone. Picks under 5 seconds or over 30 minutes are always flagged and left out of the average.
3. **Stock discrepancies:** items whose physical count differs from the ledger balance at the time
   of the count, or whose ledger balance is negative.

## Usage

Create `warehouse.db` with sample data and audit it:

```
python logistics_auditor.py --seed-db
```

Audit an existing database and save the report:

```
python logistics_auditor.py --output report.md
python logistics_auditor.py --db site_b.db --format json --output report.json
```

Change the limits:

```
python logistics_auditor.py --stuck-hours 12 --z-threshold 2.5 --stock-tolerance 5
python logistics_auditor.py --min-pick-seconds 3 --max-pick-minutes 20
```

`--seed-db` won't replace an existing database unless you add `--force`.

## Tables

| Table | Contents |
| --- | --- |
| `orders` | Destination, priority, current status and when it last changed |
| `picking_logs` | One row per picked order line: picker, quantity, start and end time |
| `inventory` | One row per SKU: product, zone, last counted quantity and count time |
| `stock_ledger` | Every stock movement: receipts, picks and adjustments |

All timestamps are UTC in `YYYY-MM-DD HH:MM:SS` format.
