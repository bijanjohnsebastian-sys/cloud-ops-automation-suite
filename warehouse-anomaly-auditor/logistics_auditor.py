import argparse
import json
import random
import sqlite3
import statistics
from datetime import datetime, timedelta, timezone
from pathlib import Path

DEFAULT_DB = Path("warehouse.db")
TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"

RANDOM_SEED = 42
HISTORY_DAYS = 14
ORDER_COUNT = 300
CANCELLED_ORDER_COUNT = 8
STUCK_STATUSES = ("PENDING", "PICKING", "PACKED", "PICKING", "PENDING", "PACKED", "PICKING")
SLOW_PICK_MINUTES = (14, 17, 21, 26, 48)
GHOST_PICK_SECONDS = (1, 2, 2)
COUNT_VARIANCES = (-38, -12, -5, 7, 24)
PICKERS = tuple(f"PK-{number:02d}" for number in range(1, 13))

ZONE_CATALOG = {
    "AMBIENT": {
        "base_seconds": (45, 95),
        "seconds_per_unit": 3,
        "products": (
            "Basmati Rice 1kg",
            "Spaghetti 500g",
            "Ground Coffee 500g",
            "Olive Oil 750ml",
            "Tomato Passata 700g",
            "Wheat Flour 1kg",
        ),
    },
    "CHILLED": {
        "base_seconds": (50, 110),
        "seconds_per_unit": 3,
        "products": (
            "Whole Milk 1L",
            "Butter 250g",
            "Gouda Slices 400g",
            "Greek Yogurt 1kg",
            "Smoked Salmon 200g",
            "Free Range Eggs 10-pack",
        ),
    },
    "FROZEN": {
        "base_seconds": (70, 140),
        "seconds_per_unit": 4,
        "products": (
            "Garden Peas 750g",
            "Margherita Pizza 3-pack",
            "Fish Fingers 15-pack",
            "Vanilla Ice Cream 1L",
            "Potato Fries 1kg",
            "Mixed Berries 500g",
        ),
    },
    "BULK": {
        "base_seconds": (120, 220),
        "seconds_per_unit": 10,
        "products": (
            "Mineral Water 6x1.5L",
            "Toilet Paper 16-pack",
            "Laundry Detergent 5L",
            "Dry Dog Food 10kg",
            "Cola Crate 12x1L",
            "Charcoal 5kg",
        ),
    },
}

SCHEMA = """
CREATE TABLE inventory (
    sku TEXT PRIMARY KEY,
    product_name TEXT NOT NULL,
    zone TEXT NOT NULL,
    counted_quantity INTEGER NOT NULL CHECK (counted_quantity >= 0),
    counted_at TEXT NOT NULL
);

CREATE TABLE orders (
    order_id INTEGER PRIMARY KEY,
    order_number TEXT NOT NULL UNIQUE,
    destination TEXT NOT NULL,
    priority TEXT NOT NULL CHECK (priority IN ('STANDARD', 'EXPRESS')),
    status TEXT NOT NULL CHECK (status IN ('PENDING', 'PICKING', 'PACKED', 'SHIPPED', 'CANCELLED')),
    created_at TEXT NOT NULL,
    status_changed_at TEXT NOT NULL
);

CREATE TABLE picking_logs (
    pick_id INTEGER PRIMARY KEY,
    order_id INTEGER NOT NULL REFERENCES orders (order_id),
    sku TEXT NOT NULL REFERENCES inventory (sku),
    picker_id TEXT NOT NULL,
    quantity INTEGER NOT NULL CHECK (quantity > 0),
    started_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE stock_ledger (
    entry_id INTEGER PRIMARY KEY,
    sku TEXT NOT NULL REFERENCES inventory (sku),
    movement_type TEXT NOT NULL CHECK (movement_type IN ('RECEIPT', 'PICK', 'ADJUSTMENT')),
    quantity_change INTEGER NOT NULL CHECK (quantity_change <> 0),
    reference TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE INDEX idx_orders_status ON orders (status, status_changed_at);
CREATE INDEX idx_picking_logs_order ON picking_logs (order_id);
CREATE INDEX idx_stock_ledger_sku ON stock_ledger (sku, recorded_at);
"""

RECORD_COUNTS_QUERY = """
SELECT
    (SELECT COUNT(*) FROM orders) AS orders,
    (SELECT COUNT(*) FROM picking_logs) AS picking_logs,
    (SELECT COUNT(*) FROM inventory) AS inventory,
    (SELECT COUNT(*) FROM stock_ledger) AS stock_ledger
"""

STUCK_ORDERS_QUERY = """
WITH open_orders AS (
    SELECT
        order_number,
        destination,
        priority,
        status,
        status_changed_at,
        (strftime('%s', :now) - strftime('%s', status_changed_at)) / 3600.0 AS hours_in_status
    FROM orders
    WHERE status IN ('PENDING', 'PICKING', 'PACKED')
)
SELECT
    order_number,
    destination,
    priority,
    status,
    status_changed_at,
    ROUND(hours_in_status, 1) AS hours_in_status
FROM open_orders
WHERE hours_in_status >= :stuck_hours
ORDER BY open_orders.hours_in_status DESC, order_number
"""

PICKING_OUTLIERS_QUERY = """
WITH durations AS (
    SELECT
        p.pick_id,
        o.order_number,
        p.sku,
        i.zone,
        p.picker_id,
        p.quantity,
        p.started_at,
        strftime('%s', p.completed_at) - strftime('%s', p.started_at) AS duration_seconds
    FROM picking_logs AS p
    JOIN orders AS o ON o.order_id = p.order_id
    JOIN inventory AS i ON i.sku = p.sku
    WHERE p.completed_at IS NOT NULL
),
baselines AS (
    SELECT
        zone,
        AVG(duration_seconds) AS mean_seconds,
        SAMPLE_STDEV(duration_seconds) AS stdev_seconds
    FROM durations
    WHERE duration_seconds BETWEEN :min_pick_seconds AND :max_pick_seconds
    GROUP BY zone
),
scored AS (
    SELECT
        d.*,
        b.mean_seconds,
        (d.duration_seconds - b.mean_seconds) / NULLIF(b.stdev_seconds, 0) AS raw_z_score
    FROM durations AS d
    LEFT JOIN baselines AS b ON b.zone = d.zone
)
SELECT
    pick_id,
    order_number,
    sku,
    zone,
    picker_id,
    quantity,
    started_at,
    duration_seconds,
    ROUND(mean_seconds, 1) AS zone_mean_seconds,
    ROUND(raw_z_score, 2) AS z_score,
    CASE
        WHEN duration_seconds < :min_pick_seconds THEN 'BELOW_MINIMUM'
        WHEN duration_seconds > :max_pick_seconds THEN 'ABOVE_MAXIMUM'
        ELSE 'Z_SCORE'
    END AS reason
FROM scored
WHERE duration_seconds < :min_pick_seconds
   OR duration_seconds > :max_pick_seconds
   OR ABS(raw_z_score) >= :z_threshold
ORDER BY duration_seconds DESC, pick_id
"""

STOCK_DISCREPANCIES_QUERY = """
WITH balances AS (
    SELECT
        i.sku,
        i.product_name,
        i.zone,
        i.counted_at,
        i.counted_quantity,
        COALESCE(SUM(l.quantity_change), 0) AS ledger_quantity
    FROM inventory AS i
    LEFT JOIN stock_ledger AS l ON l.sku = i.sku AND l.recorded_at <= i.counted_at
    GROUP BY i.sku
)
SELECT
    sku,
    product_name,
    zone,
    counted_at,
    ledger_quantity,
    counted_quantity,
    counted_quantity - ledger_quantity AS variance,
    CASE
        WHEN ledger_quantity < 0 THEN 'NEGATIVE_LEDGER'
        WHEN counted_quantity < ledger_quantity THEN 'SHORTAGE'
        ELSE 'SURPLUS'
    END AS issue
FROM balances
WHERE ledger_quantity < 0
   OR ABS(counted_quantity - ledger_quantity) > :stock_tolerance
ORDER BY ABS(counted_quantity - ledger_quantity) DESC, sku
"""

CHECKS = {
    "stuck_orders": {
        "title": "Stuck orders",
        "query": STUCK_ORDERS_QUERY,
        "columns": {
            "order_number": "Order",
            "destination": "Destination",
            "priority": "Priority",
            "status": "Status",
            "status_changed_at": "Last change (UTC)",
            "hours_in_status": "Hours in status",
        },
    },
    "picking_outliers": {
        "title": "Picking duration outliers",
        "query": PICKING_OUTLIERS_QUERY,
        "columns": {
            "pick_id": "Pick",
            "order_number": "Order",
            "sku": "SKU",
            "zone": "Zone",
            "picker_id": "Picker",
            "quantity": "Qty",
            "duration_seconds": "Duration (s)",
            "zone_mean_seconds": "Zone mean (s)",
            "z_score": "Z-score",
            "reason": "Reason",
        },
    },
    "stock_discrepancies": {
        "title": "Stock discrepancies",
        "query": STOCK_DISCREPANCIES_QUERY,
        "columns": {
            "sku": "SKU",
            "product_name": "Product",
            "zone": "Zone",
            "counted_at": "Counted (UTC)",
            "ledger_quantity": "Ledger qty",
            "counted_quantity": "Counted qty",
            "variance": "Variance",
            "issue": "Issue",
        },
    },
}


class SampleStdev:
    def __init__(self):
        self.values = []

    def step(self, value):
        if value is not None:
            self.values.append(value)

    def finalize(self):
        return statistics.stdev(self.values) if len(self.values) > 1 else None


def utc_now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def to_timestamp(moment):
    return moment.strftime(TIMESTAMP_FORMAT) if moment else None


def build_catalog():
    return [
        {"sku": f"{zone[:3]}-{number}", "product_name": product, "zone": zone}
        for zone, profile in ZONE_CATALOG.items()
        for number, product in enumerate(profile["products"], start=1001)
    ]


def simulate_pick_seconds(rng, zone, quantity):
    profile = ZONE_CATALOG[zone]
    base = rng.triangular(*profile["base_seconds"])
    return round(base + quantity * profile["seconds_per_unit"])


def simulate_order_lines(rng, catalog, started_at, first_line_seconds):
    lines = []
    cursor = started_at
    picker_id = rng.choice(PICKERS)
    for position, item in enumerate(rng.sample(catalog, rng.randint(1, 4))):
        quantity = rng.randint(1, 12)
        seconds = simulate_pick_seconds(rng, item["zone"], quantity)
        if position == 0 and first_line_seconds is not None:
            seconds = first_line_seconds
        completed_at = cursor + timedelta(seconds=seconds)
        lines.append(
            {
                "sku": item["sku"],
                "picker_id": picker_id,
                "quantity": quantity,
                "started_at": cursor,
                "completed_at": completed_at,
            }
        )
        cursor = completed_at + timedelta(seconds=rng.randint(20, 90))
    return lines


def simulate_orders(rng, catalog, now):
    ages = sorted((rng.randint(0, HISTORY_DAYS * 86400) for _ in range(ORDER_COUNT)), reverse=True)
    settled = [index for index, age in enumerate(ages) if age >= 2 * 86400]
    rng.shuffle(settled)
    stuck = {settled.pop(): status for status in STUCK_STATUSES}
    unusual_seconds = {settled.pop(): minutes * 60 for minutes in SLOW_PICK_MINUTES}
    unusual_seconds.update({settled.pop(): seconds for seconds in GHOST_PICK_SECONDS})
    cancelled = {settled.pop() for _ in range(CANCELLED_ORDER_COUNT)}

    orders = []
    picks = []
    for index, age in enumerate(ages):
        created_at = now - timedelta(seconds=age)
        picking_at = created_at + timedelta(minutes=rng.randint(30, 240))
        lines = simulate_order_lines(rng, catalog, picking_at, unusual_seconds.get(index))
        packed_at = lines[-1]["completed_at"] + timedelta(minutes=rng.randint(10, 60))
        shipped_at = packed_at + timedelta(minutes=rng.randint(60, 480))
        timeline = {
            "PENDING": created_at,
            "PICKING": picking_at,
            "PACKED": packed_at,
            "SHIPPED": shipped_at,
        }

        if index in cancelled:
            status = "CANCELLED"
            changed_at = created_at + timedelta(minutes=rng.randint(5, 25))
        elif index in stuck:
            status = stuck[index]
            changed_at = timeline[status]
        else:
            status = [name for name, reached_at in timeline.items() if reached_at <= now][-1]
            changed_at = timeline[status]

        if status in ("PENDING", "CANCELLED"):
            lines = []
        elif index in stuck and status == "PICKING":
            lines[-1]["completed_at"] = None

        order_id = index + 1
        order_number = f"SO-{100000 + order_id}"
        orders.append(
            {
                "order_id": order_id,
                "order_number": order_number,
                "destination": f"STORE-{rng.randint(1, 40):03d}",
                "priority": rng.choices(("STANDARD", "EXPRESS"), weights=(4, 1))[0],
                "status": status,
                "created_at": to_timestamp(created_at),
                "status_changed_at": to_timestamp(changed_at),
            }
        )
        for line in lines:
            if line["started_at"] > now:
                break
            if line["completed_at"] and line["completed_at"] > now:
                line["completed_at"] = None
            picks.append({**line, "order_id": order_id, "order_number": order_number})

    picks.sort(key=lambda pick: pick["started_at"])
    return orders, picks


def simulate_stock(rng, catalog, picks, now):
    opening = now - timedelta(days=HISTORY_DAYS + 1)
    selected = rng.sample(catalog, len(COUNT_VARIANCES) + 1)
    unbooked_sku = selected.pop()["sku"]
    variances = {item["sku"]: variance for item, variance in zip(selected, COUNT_VARIANCES)}

    inventory = []
    ledger = []
    for item in catalog:
        sku = item["sku"]
        receipts = [
            ("RECEIPT", rng.randint(500, 900), f"PO-{rng.randint(10000, 99999)}", opening),
            (
                "RECEIPT",
                rng.randint(100, 300),
                f"PO-{rng.randint(10000, 99999)}",
                now - timedelta(minutes=rng.randint(5 * 1440, 9 * 1440)),
            ),
        ]
        withdrawals = [
            ("PICK", -pick["quantity"], pick["order_number"], pick["completed_at"])
            for pick in picks
            if pick["sku"] == sku and pick["completed_at"]
        ]
        withdrawals += [
            (
                "ADJUSTMENT",
                -rng.randint(1, 6),
                f"DMG-{rng.randint(1000, 9999)}",
                now - timedelta(minutes=rng.randint(1440, HISTORY_DAYS * 1440)),
            )
            for _ in range(rng.randint(0, 2))
        ]

        counted_at = now - timedelta(minutes=rng.randint(60, 1200))
        physical_quantity = sum(
            quantity
            for _, quantity, _, recorded_at in receipts + withdrawals
            if recorded_at <= counted_at
        )
        inventory.append(
            {
                **item,
                "counted_quantity": physical_quantity + variances.get(sku, 0),
                "counted_at": to_timestamp(counted_at),
            }
        )
        booked = withdrawals if sku == unbooked_sku else receipts + withdrawals
        ledger.extend((sku, *movement) for movement in booked)

    ledger.sort(key=lambda entry: entry[-1])
    return inventory, [(*entry[:-1], to_timestamp(entry[-1])) for entry in ledger]


def populate_database(connection, now):
    rng = random.Random(RANDOM_SEED)
    catalog = build_catalog()
    orders, picks = simulate_orders(rng, catalog, now)
    inventory, ledger = simulate_stock(rng, catalog, picks, now)

    connection.execute("PRAGMA foreign_keys = ON")
    connection.executescript(SCHEMA)
    with connection:
        connection.executemany(
            "INSERT INTO inventory (sku, product_name, zone, counted_quantity, counted_at) "
            "VALUES (:sku, :product_name, :zone, :counted_quantity, :counted_at)",
            inventory,
        )
        connection.executemany(
            "INSERT INTO orders (order_id, order_number, destination, priority, status, "
            "created_at, status_changed_at) VALUES (:order_id, :order_number, :destination, "
            ":priority, :status, :created_at, :status_changed_at)",
            orders,
        )
        connection.executemany(
            "INSERT INTO picking_logs (order_id, sku, picker_id, quantity, started_at, "
            "completed_at) VALUES (?, ?, ?, ?, ?, ?)",
            [
                (
                    pick["order_id"],
                    pick["sku"],
                    pick["picker_id"],
                    pick["quantity"],
                    to_timestamp(pick["started_at"]),
                    to_timestamp(pick["completed_at"]),
                )
                for pick in picks
            ],
        )
        connection.executemany(
            "INSERT INTO stock_ledger (sku, movement_type, quantity_change, reference, "
            "recorded_at) VALUES (?, ?, ?, ?, ?)",
            ledger,
        )


def seed_database(db_path, now):
    db_path.parent.mkdir(parents=True, exist_ok=True)
    staging_path = db_path.with_name(f"{db_path.name}.seeding")
    staging_path.unlink(missing_ok=True)
    try:
        connection = sqlite3.connect(staging_path)
        try:
            populate_database(connection, now)
        finally:
            connection.close()
        staging_path.replace(db_path)
    finally:
        staging_path.unlink(missing_ok=True)


def run_audit(db_path, thresholds, now):
    connection = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)
    try:
        connection.row_factory = sqlite3.Row
        connection.create_aggregate("SAMPLE_STDEV", 1, SampleStdev)
        connection.execute("BEGIN")
        records = dict(connection.execute(RECORD_COUNTS_QUERY).fetchone())
        parameters = {**thresholds, "now": to_timestamp(now)}
        anomalies = {
            name: [dict(row) for row in connection.execute(check["query"], parameters)]
            for name, check in CHECKS.items()
        }
    finally:
        connection.close()

    summary = {name: len(rows) for name, rows in anomalies.items()}
    return {
        "generated_at": now.isoformat(),
        "database": db_path.name,
        "thresholds": thresholds,
        "records_audited": records,
        "summary": {**summary, "total": sum(summary.values())},
        "anomalies": anomalies,
    }


def format_cell(value):
    if value is None:
        return "-"
    return " ".join(str(value).split()).replace("|", "\\|")


def render_table(headers, rows):
    lines = [headers, ["---"] * len(headers), *rows]
    return ["| " + " | ".join(format_cell(cell) for cell in line) + " |" for line in lines]


def render_markdown(report):
    thresholds = report["thresholds"]
    rules = {
        "stuck_orders": f"open for {thresholds['stuck_hours']:g}+ hours without a status change",
        "picking_outliers": (
            f"z-score of {thresholds['z_threshold']:g} or more, "
            f"under {thresholds['min_pick_seconds']:g} s, "
            f"or over {thresholds['max_pick_seconds']:g} s"
        ),
        "stock_discrepancies": (
            f"count differs from ledger by more than {thresholds['stock_tolerance']} units, "
            "or ledger is negative"
        ),
    }
    records = ", ".join(
        f"{count} {name.replace('_', ' ')}" for name, count in report["records_audited"].items()
    )
    lines = [
        "# Warehouse Audit Report",
        "",
        f"- **Generated:** {report['generated_at']}",
        f"- **Database:** {report['database']}",
        f"- **Records audited:** {records}",
        f"- **Anomalies found:** {report['summary']['total']}",
        "",
        "## Summary",
        "",
        *render_table(
            ["Check", "Rule", "Found"],
            [
                [check["title"], rules[name], report["summary"][name]]
                for name, check in CHECKS.items()
            ],
        ),
    ]
    for name, check in CHECKS.items():
        rows = report["anomalies"][name]
        lines += ["", f"## {check['title']}", ""]
        if rows:
            columns = check["columns"]
            lines += render_table(
                list(columns.values()), [[row[column] for column in columns] for row in rows]
            )
        else:
            lines.append("No anomalies found.")
    return "\n".join(lines)


def positive_number(text):
    value = float(text)
    if not 0 < value < float("inf"):
        raise argparse.ArgumentTypeError(f"must be a positive number: {text}")
    return value


def non_negative_integer(text):
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError(f"must be zero or greater: {text}")
    return value


def build_parser():
    parser = argparse.ArgumentParser(
        description="Audit warehouse picking and inventory data for operational anomalies.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--db", type=Path, default=DEFAULT_DB, help="SQLite database path")
    parser.add_argument(
        "--seed-db", action="store_true", help="create the database with sample data, then audit it"
    )
    parser.add_argument(
        "--force", action="store_true", help="let --seed-db replace an existing database"
    )
    parser.add_argument(
        "--format", choices=("markdown", "json"), default="markdown", help="report format"
    )
    parser.add_argument(
        "--output", type=Path, help="write the report to this file instead of the terminal"
    )
    parser.add_argument(
        "--stuck-hours",
        type=positive_number,
        default=24.0,
        help="hours without a status change before an open order counts as stuck",
    )
    parser.add_argument(
        "--z-threshold",
        type=positive_number,
        default=3.0,
        help="absolute z-score at which a pick duration is flagged",
    )
    parser.add_argument(
        "--min-pick-seconds",
        type=positive_number,
        default=5.0,
        help="picks shorter than this are always flagged",
    )
    parser.add_argument(
        "--max-pick-minutes",
        type=positive_number,
        default=30.0,
        help="picks longer than this are always flagged",
    )
    parser.add_argument(
        "--stock-tolerance",
        type=non_negative_integer,
        default=0,
        help="unit difference between count and ledger to ignore",
    )
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    thresholds = {
        "stuck_hours": args.stuck_hours,
        "z_threshold": args.z_threshold,
        "min_pick_seconds": args.min_pick_seconds,
        "max_pick_seconds": args.max_pick_minutes * 60,
        "stock_tolerance": args.stock_tolerance,
    }

    if thresholds["min_pick_seconds"] >= thresholds["max_pick_seconds"]:
        parser.error("--min-pick-seconds must be lower than --max-pick-minutes")
    if args.force and not args.seed_db:
        parser.error("--force can only be used with --seed-db")
    if args.output and args.output.resolve() == args.db.resolve():
        parser.error("--output and --db must be different files")
    if args.seed_db and args.db.exists() and not args.force:
        parser.error(f"{args.db} already exists, add --force to replace it")
    if not args.seed_db and not args.db.is_file():
        parser.error(f"{args.db} not found, add --seed-db to create it with sample data")

    now = utc_now()
    try:
        if args.seed_db:
            seed_database(args.db, now)
        report = run_audit(args.db, thresholds, now)
        content = json.dumps(report, indent=2) if args.format == "json" else render_markdown(report)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(content + "\n", encoding="utf-8")
            print(f"Report written to {args.output}")
        else:
            print(content)
    except sqlite3.Error as error:
        raise SystemExit(f"Database error: {error}") from error
    except OSError as error:
        raise SystemExit(f"File error: {error}") from error


if __name__ == "__main__":
    main()
