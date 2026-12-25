import argparse
import hashlib
import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

SAMPLE_FILE = "sample_server.log"
SAMPLE_LINES = 2000
SEVERITIES = ("CRITICAL", "ERROR", "TIMEOUT")
CHECKPOINT_BYTES = 4096
MAX_EVENT_BYTES = 4096

LEVEL_SEVERITY = {
    b"CRIT": "CRITICAL",
    b"CRITICAL": "CRITICAL",
    b"FATAL": "CRITICAL",
    b"ALERT": "CRITICAL",
    b"EMERG": "CRITICAL",
    b"EMERGENCY": "CRITICAL",
    b"ERROR": "ERROR",
    b"SEVERE": "ERROR",
    b"TIMEOUT": "TIMEOUT",
    b"WARN": "WARN",
    b"WARNING": "WARN",
}

LEVEL_NAMES = (
    rb"TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|SEVERE|CRIT(?:ICAL)?"
    rb"|FATAL|ALERT|EMERG(?:ENCY)?|TIMEOUT"
)
LEVEL = re.compile(
    rb"\b(?:" + LEVEL_NAMES + rb")\b"
    rb"|(?<=[\[:=\"])(?i:" + LEVEL_NAMES + rb")(?=[\],\s]|\"(?!\s*:))"
)
TIMEOUT = re.compile(
    rb"(?:timed?_?out|timed?[ -]out\b)(?!\w*(?:=|\"\s*:))|deadline exceeded",
    re.IGNORECASE,
)
CONTINUATION = re.compile(
    rb"\s|Traceback |Caused by:|[\w.$]+(?:Error|Exception|Timeout|Interrupt)\b"
)

MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
CLOCK = r"(?P<hour>\d\d):(?P<minute>\d\d):(?P<second>\d\d)(?:[.,]\d+)?"
MONTH_NAME = r"(?P<month>" + "|".join(MONTHS) + r")"
TIMESTAMPS = (
    re.compile(
        r"(?P<year>\d{4})[-/](?P<month>\d\d)[-/](?P<day>\d\d)[T ]" + CLOCK
        + r"(?:\s?(?P<zone>(?:Z|UTC|GMT)\b|[+-]\d\d:?\d\d\b))?"
    ),
    re.compile(
        r"(?P<day>\d\d)/" + MONTH_NAME + r"/(?P<year>\d{4}):" + CLOCK
        + r"(?:\s(?P<zone>[+-]\d{4}))?"
    ),
    re.compile(
        r"(?:\b[A-Z][a-z]{2} )?\b" + MONTH_NAME + r"\s+(?P<day>\d{1,2}) " + CLOCK
        + r"(?:\s(?P<year>20\d\d)\b)?(?P<zone>)"
    ),
)

VARIABLES = re.compile(
    r"(?P<keep>\b(?:http(?:/\d(?:\.\d)?)?|status|code|errno)(?:\s+code)?[\"']?[\s=:]+\d{1,4}\b)"
    r"|(?P<time>\d{4}[-/]\d\d[-/]\d\d[T ]\d\d:\d\d(?::\d\d)?(?:[.,]\d+)?(?:Z\b|[+-]\d\d:?\d\d\b)?)"
    r"|(?P<uuid>(?<![0-9a-z])[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}(?![0-9a-z]))"
    r"|(?P<ip>\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b"
    r"|(?<![\w:])(?:[0-9a-f]{0,4}:){3,7}[0-9a-f]{1,4}\b)"
    r"|(?P<value>(?:(?<=id=)|(?<=id\":\")|(?<=id\": \"))[\w.-]+"
    r"|(?<![0-9a-z])0x[0-9a-f]+"
    r"|(?<![0-9a-z])(?=[a-f]*\d)[0-9a-f]{8,}(?![0-9a-z])"
    r"|(?<![0-9a-z])(?=[a-z]*\d+[a-z]+\d)[0-9a-z]{6,}"
    r"|(?<![0-9a-z])\d+(?:[.,]\d+)*"
    r"|\d{3,})",
    re.IGNORECASE,
)
REPEATED_COLON = re.compile(r"(?:\s*:)?\s+:(?=\s)")
PLACEHOLDERS = {"time": "<time>", "uuid": "<uuid>", "ip": "<ip>", "value": "<*>"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    fingerprint TEXT PRIMARY KEY,
    severity TEXT NOT NULL,
    pattern TEXT NOT NULL,
    sample TEXT NOT NULL,
    occurrences INTEGER NOT NULL,
    first_seen TEXT,
    last_seen TEXT
);
CREATE TABLE IF NOT EXISTS sources (
    path TEXT NOT NULL,
    byte_offset INTEGER NOT NULL,
    checksum TEXT NOT NULL,
    processed_at TEXT NOT NULL,
    PRIMARY KEY (checksum, byte_offset)
);
"""

UPSERT_INCIDENT = """
INSERT INTO incidents (fingerprint, severity, pattern, sample, occurrences, first_seen, last_seen)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (fingerprint) DO UPDATE SET
    occurrences = occurrences + excluded.occurrences,
    first_seen = MIN(COALESCE(first_seen, excluded.first_seen), COALESCE(excluded.first_seen, first_seen)),
    last_seen = MAX(COALESCE(last_seen, excluded.last_seen), COALESCE(excluded.last_seen, last_seen))
"""

NORMAL_TRAFFIC = (
    (420, "INFO", "[api-gateway] GET /api/v1/orders/{id} 200 {ms}ms client={ip}"),
    (260, "INFO", "[auth-service] Token issued for user_id={id} session={hex}"),
    (120, "DEBUG", "[cache] Hit ratio {pct}% over {ms} keys"),
    (60, "WARN", "[inventory] Slow query took {ms}ms on table stock_levels"),
    (34, "ERROR", "[payment-service] Charge declined for order {id}: status 402"),
    (28, "ERROR", "[api-gateway] Upstream returned HTTP 502 for request {uuid}"),
    (24, "ERROR", "[auth-service] Invalid signature on token {hex} from {ip}"),
    (20, "TIMEOUT", "[inventory] Redis GET stock:{id} exceeded {ms}ms"),
    (18, "WARN", "[notification] SMTP connection to {ip}:587 timed out after {ms}ms, retrying"),
    (12, "ERROR", "[worker] Job {uuid} failed: KeyError 'sku'"),
    (4, "CRITICAL", "[storage] Disk usage at {pct}% on /dev/sda1"),
)
OUTAGE_TRAFFIC = (
    (300, "ERROR", "[order-service] Could not acquire DB connection for order {id}: pool exhausted"),
    (240, "ERROR", "[order-service] Connection to postgres {ip}:5432 timed out after {ms}ms"),
    (160, "TIMEOUT", "[api-gateway] Upstream order-service exceeded {ms}ms for request {uuid}"),
    (60, "CRITICAL", "[order-service] Circuit breaker OPEN after {pct} consecutive failures"),
    (30, "CRITICAL", "[postgres] FATAL: remaining connection slots are reserved, pid {id}"),
    (210, "INFO", "[api-gateway] GET /healthz 200 {ms}ms client={ip}"),
)
SAMPLE_TRACEBACK = (
    "Traceback (most recent call last):",
    '  File "/srv/app/worker/runner.py", line 88, in execute',
    '    sku = payload["sku"]',
    "KeyError: 'sku'",
)


def sample_digest(seed):
    return hashlib.sha256(seed.encode()).hexdigest()


def sample_number(seed, low, high):
    return low + int(sample_digest(seed)[:12], 16) % (high - low + 1)


def choose_template(pool, seed):
    ticket = sample_number(seed, 1, sum(weight for weight, _, _ in pool))
    for weight, level, message in pool:
        ticket -= weight
        if ticket <= 0:
            return level, message


def generate_sample(path):
    moment = datetime.now(timezone.utc) - timedelta(hours=6)
    lines = []
    for index in range(SAMPLE_LINES):
        moment += timedelta(milliseconds=sample_number(f"{index}:gap", 500, 20000))
        pool = OUTAGE_TRAFFIC if 1200 <= index < 1320 else NORMAL_TRAFFIC
        level, message = choose_template(pool, f"{index}:event")
        digest = sample_digest(f"{index}:id")
        text = message.format(
            id=sample_number(f"{index}:order", 10000, 99999),
            ms=sample_number(f"{index}:ms", 12, 9000),
            pct=sample_number(f"{index}:pct", 80, 99),
            ip=f"10.0.{sample_number(f'{index}:net', 0, 9)}.{sample_number(f'{index}:host', 2, 254)}",
            hex=digest[:16],
            uuid="-".join((digest[:8], digest[8:12], digest[12:16], digest[16:20], digest[20:32])),
        )
        stamp = moment.strftime("%Y-%m-%d %H:%M:%S") + f",{moment.microsecond // 1000:03d}"
        lines.append(f"{stamp} {level:<8} {text}")
        if "KeyError" in text:
            lines.extend(SAMPLE_TRACEBACK)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(lines)


def to_utc(match, reference):
    parts = match.groupdict()
    month = parts["month"]
    try:
        moment = datetime(
            int(parts["year"] or reference.year),
            int(month) if month.isdigit() else MONTHS.index(month) + 1,
            int(parts["day"]),
            int(parts["hour"]),
            int(parts["minute"]),
            int(parts["second"]),
        )
        if not parts["year"] and moment > reference + timedelta(days=1):
            moment = moment.replace(year=moment.year - 1)
    except ValueError:
        return None
    zone = parts["zone"]
    if zone and zone[0] in "+-":
        offset = timedelta(hours=int(zone[1:3]), minutes=int(zone[-2:]))
        moment += offset if zone[0] == "-" else -offset
    return moment.isoformat() + "Z"


def split_timestamp(text, reference):
    for expression in TIMESTAMPS:
        match = expression.search(text)
        if match:
            return to_utc(match, reference), text[:match.start()] + text[match.end():]
    return None, text


def clean_message(text):
    text = " ".join(text.replace("[]", " ").replace(":]", "]").split())
    text = REPEATED_COLON.sub(":", text.replace(" - - ", " - "))
    return text.lstrip(" -:|,]") or "(no message)"


def mask_variable(match):
    return PLACEHOLDERS.get(match.lastgroup) or match.group()


def classify(line):
    match = LEVEL.search(line)
    if match is None:
        is_timeout = b"HTTP/" not in line and TIMEOUT.search(line)
        return ("TIMEOUT", line, False) if is_timeout else None
    severity = LEVEL_SEVERITY.get(match.group().upper())
    if severity is None:
        return None
    if severity in ("ERROR", "WARN") and TIMEOUT.search(line):
        severity = "TIMEOUT"
    if severity == "WARN":
        return None
    return severity, line[:match.start()] + line[match.end():], True


def scan(handle, reference):
    found = {}
    for line in handle:
        event = classify(line)
        if event is None or CONTINUATION.match(line):
            continue
        severity, body, has_level = event
        seen, text = split_timestamp(body[:MAX_EVENT_BYTES].decode("utf-8", "replace"), reference)
        if seen is None and not has_level:
            continue
        message = clean_message(text)
        key = (severity, VARIABLES.sub(mask_variable, message))
        entry = found.get(key)
        if entry is None:
            found[key] = [message, 1, seen, seen]
            continue
        entry[1] += 1
        if seen:
            entry[2] = min(entry[2] or seen, seen)
            entry[3] = max(entry[3] or seen, seen)
    return found


def fingerprint(severity, pattern):
    return hashlib.sha256(f"{severity}|{pattern}".encode()).hexdigest()[:16]


def checkpoint(handle, offset):
    start = max(0, offset - CHECKPOINT_BYTES)
    handle.seek(start)
    return hashlib.sha256(handle.read(offset - start)).hexdigest()


def find_progress(connection, handle, size):
    rows = connection.execute(
        "SELECT byte_offset, checksum FROM sources WHERE byte_offset <= ? ORDER BY byte_offset DESC", (size,)
    ).fetchall()
    for offset, checksum in rows:
        if checkpoint(handle, offset) == checksum:
            return offset, checksum
    return 0, None


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ingest(connection, path):
    details = path.stat()
    modified = datetime.fromtimestamp(details.st_mtime, timezone.utc).replace(tzinfo=None)
    with connection, path.open("rb") as handle:
        if handle.read(2) in (b"\xff\xfe", b"\xfe\xff"):
            raise ValueError(f"{path} is UTF-16 encoded, convert it to UTF-8 first")
        connection.execute("BEGIN IMMEDIATE")
        start, known = find_progress(connection, handle, details.st_size)
        handle.seek(start)
        found = scan(handle, modified)
        end = handle.tell()
        connection.executemany(
            UPSERT_INCIDENT,
            [
                (fingerprint(severity, pattern), severity, pattern, *entry)
                for (severity, pattern), entry in found.items()
            ],
        )
        connection.execute("DELETE FROM sources WHERE byte_offset = ? AND checksum = ?", (start, known))
        if end:
            connection.execute(
                "INSERT INTO sources (path, byte_offset, checksum, processed_at) VALUES (?, ?, ?, ?)",
                (str(path.resolve()), end, checkpoint(handle, end), utc_now()),
            )
    return sum(entry[1] for entry in found.values())


def build_report(connection, database, severities, top):
    rows = [dict(row) for row in connection.execute("SELECT * FROM incidents")]
    rows = [row for row in rows if row["severity"] in severities]
    rows.sort(key=lambda row: (SEVERITIES.index(row["severity"]), -row["occurrences"], row["pattern"]))
    by_severity = {}
    for severity in severities:
        counts = [row["occurrences"] for row in rows if row["severity"] == severity]
        by_severity[severity] = {"incidents": len(counts), "events": sum(counts)}
    return {
        "generated_at": utc_now(),
        "database": str(database),
        "summary": {
            "incidents": len(rows),
            "events": sum(row["occurrences"] for row in rows),
            "first_seen": min((row["first_seen"] for row in rows if row["first_seen"]), default=None),
            "last_seen": max((row["last_seen"] for row in rows if row["last_seen"]), default=None),
            "by_severity": by_severity,
        },
        "incidents": rows[:top],
    }


def display_time(value):
    return value.replace("T", " ").rstrip("Z") if value else "n/a"


def code_span(text):
    return "`" + text.replace("`", "'").replace("|", "\\|") + "`"


def render_markdown(report):
    summary = report["summary"]
    lines = [
        "# Incident Summary Report",
        "",
        f"- Generated: {display_time(report['generated_at'])} UTC",
        f"- Window: {display_time(summary['first_seen'])} to {display_time(summary['last_seen'])} UTC",
        f"- Total: {summary['events']} events in {summary['incidents']} unique incidents",
        "",
        "| Severity | Incidents | Events |",
        "| --- | ---: | ---: |",
    ]
    for severity, counts in summary["by_severity"].items():
        lines.append(f"| {severity} | {counts['incidents']} | {counts['events']} |")
    lines += ["", "## Incidents", ""]
    if not report["incidents"]:
        lines.append("No incidents recorded.")
        return "\n".join(lines) + "\n"
    if len(report["incidents"]) < summary["incidents"]:
        lines += [f"Showing {len(report['incidents'])} of {summary['incidents']} incidents.", ""]
    lines += [
        "| Fingerprint | Severity | Events | First seen | Last seen | Pattern |",
        "| --- | --- | ---: | --- | --- | --- |",
    ]
    for row in report["incidents"]:
        lines.append(
            f"| {row['fingerprint']} | {row['severity']} | {row['occurrences']} "
            f"| {display_time(row['first_seen'])} | {display_time(row['last_seen'])} "
            f"| {code_span(row['pattern'])} |"
        )
    return "\n".join(lines) + "\n"


def resolve_logs(arguments):
    paths = {}
    for argument in arguments:
        path = Path(argument)
        if any(character in path.name for character in "*?["):
            matches = [path] if path.is_file() else sorted(path.parent.glob(path.name))
        elif path.is_dir():
            matches = sorted(path.glob("*.log"))
        else:
            matches = [path]
        matches = [match for match in matches if match.is_file()]
        if not matches:
            raise ValueError(f"no log files found at {argument}")
        paths.update((match.resolve(), match) for match in matches)
    return list(paths.values())


def positive_int(value):
    if not value.isdecimal() or int(value) < 1:
        raise argparse.ArgumentTypeError(f"expected a positive whole number, got {value}")
    return int(value)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="log_triage",
        description="Turn noisy server logs into a deduplicated incident report.",
    )
    parser.add_argument("logs", nargs="*", help="log files, directories or glob patterns")
    parser.add_argument("--generate-sample", action="store_true", help=f"create {SAMPLE_FILE}")
    parser.add_argument("--db", type=Path, default=Path("incidents.db"), help="SQLite database path")
    parser.add_argument("--format", choices=("markdown", "json"), help="report format (default: markdown)")
    parser.add_argument("--output", type=Path, help="report path (default: incident_report.md or .json)")
    parser.add_argument(
        "--severity", action="append", type=str.upper, choices=SEVERITIES, help="only report this severity, repeatable"
    )
    parser.add_argument("--top", type=positive_int, help="limit the report to the first N incidents")
    return parser


def run(parser, options):
    if options.generate_sample:
        count = generate_sample(Path(SAMPLE_FILE))
        print(f"{SAMPLE_FILE}: {count} lines written")
        if not options.logs:
            return
    elif not options.logs and not options.db.is_file():
        parser.error("give at least one log file, or use --generate-sample to create one")

    logs = resolve_logs(options.logs)
    json_output = options.output is not None and options.output.suffix.lower() == ".json"
    report_format = options.format or ("json" if json_output else "markdown")
    output = options.output or Path("incident_report.json" if report_format == "json" else "incident_report.md")
    severities = [name for name in SEVERITIES if not options.severity or name in options.severity]

    connection = sqlite3.connect(options.db)
    try:
        connection.row_factory = sqlite3.Row
        connection.executescript(SCHEMA)
        for path in logs:
            print(f"{path}: {ingest(connection, path)} new events")
        report = build_report(connection, options.db, severities, options.top)
    finally:
        connection.close()

    content = json.dumps(report, indent=2) + "\n" if report_format == "json" else render_markdown(report)
    output.write_text(content, encoding="utf-8")
    summary = report["summary"]
    print(f"{output}: {summary['events']} events in {summary['incidents']} unique incidents")


def main():
    parser = build_parser()
    options = parser.parse_args()
    try:
        run(parser, options)
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"log_triage: error: {error}\n")


if __name__ == "__main__":
    main()
