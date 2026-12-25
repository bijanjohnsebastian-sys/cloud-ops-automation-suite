import argparse
import datetime
import json
import os
import shutil
import socket
import sqlite3
import urllib.request

EXIT_OK = 0
EXIT_BREACH = 1
EXIT_RUNTIME = 3
EXIT_INTERRUPTED = 130

SCHEMA_VERSION = 1
DATABASE_TIMEOUT_SECONDS = 10
PAUSE_SLICE_SECONDS = 0.5
MAX_POSITIVE = 1000000
USER_AGENT = "health-monitor/1.0"

SCHEMA = f"""
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY,
    started_at TEXT NOT NULL,
    duration_ms INTEGER NOT NULL,
    hostname TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('once', 'daemon')),
    healthy INTEGER NOT NULL CHECK (healthy IN (0, 1))
);
CREATE TABLE IF NOT EXISTS metrics (
    id INTEGER PRIMARY KEY,
    run_id INTEGER NOT NULL REFERENCES runs (id) ON DELETE CASCADE,
    collected_at TEXT NOT NULL,
    metric TEXT NOT NULL,
    target TEXT NOT NULL,
    value REAL,
    unit TEXT NOT NULL,
    threshold REAL NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('ok', 'breached', 'error')),
    detail TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    metric_id INTEGER NOT NULL REFERENCES metrics (id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    event TEXT NOT NULL CHECK (event IN ('firing', 'resolved')),
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_runs_started_at ON runs (started_at);
CREATE INDEX IF NOT EXISTS idx_metrics_run_id ON metrics (run_id);
CREATE INDEX IF NOT EXISTS idx_metrics_series ON metrics (metric, target, collected_at);
CREATE INDEX IF NOT EXISTS idx_alerts_metric_id ON alerts (metric_id);
CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts (created_at);
PRAGMA user_version = {SCHEMA_VERSION};
COMMIT;
"""

WINDOWS_HOST_SCRIPT = (
    "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; "
    "$q={{Get-CimInstance Win32_PerfRawData_PerfOS_Processor "
    "-Filter 'Name=''_Total''' -OperationTimeoutSec 10}}; "
    "$a=&$q; Start-Sleep -Milliseconds {milliseconds}; $b=&$q; "
    "$m=Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 10; "
    "ConvertTo-Json -Compress @{{"
    "idle=$b.PercentProcessorTime-$a.PercentProcessorTime; "
    "elapsed=$b.Timestamp_Sys100NS-$a.Timestamp_Sys100NS; "
    "total=$m.TotalVisibleMemorySize; available=$m.FreePhysicalMemory}}"
)


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc)


def format_timestamp(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def seconds_since(moment):
    return max((utc_now() - moment).total_seconds(), 0.0)


def describe_exception(exc):
    return f"{type(exc).__name__}: {exc}"


def pause(seconds):
    reader, writer = socket.socketpair()
    with reader, writer:
        remaining = seconds
        while remaining > 0:
            duration = min(remaining, PAUSE_SLICE_SECONDS)
            reader.settimeout(duration)
            try:
                reader.recv(1)
            except TimeoutError:
                remaining -= duration


def emit(record):
    try:
        print(json.dumps(record), flush=True)
    except OSError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
        log_error("standard output is not writable")
        raise SystemExit(EXIT_RUNTIME)


def log_error(message):
    record = {"type": "error", "timestamp": format_timestamp(utc_now()), "message": message}
    try:
        os.write(2, (json.dumps(record) + "\n").encode("ascii"))
    except OSError:
        pass


def text(value):
    if not isinstance(value, str) or not value.strip():
        raise argparse.ArgumentTypeError("expected a non-empty string")
    return value


def number(value):
    if isinstance(value, bool):
        raise argparse.ArgumentTypeError("expected a number")
    try:
        return float(value)
    except (OverflowError, TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"expected a number, got {value!r}") from None


def percentage(value):
    result = number(value)
    if not 0 <= result <= 100:
        raise argparse.ArgumentTypeError("expected a value between 0 and 100")
    return result


def positive(value):
    result = number(value)
    if not 0 < result <= MAX_POSITIVE:
        raise argparse.ArgumentTypeError(f"expected a value above 0 and up to {MAX_POSITIVE}")
    return result


def non_negative(value):
    result = number(value)
    if not 0 <= result < float("inf"):
        raise argparse.ArgumentTypeError("expected a finite value of 0 or greater")
    return result


def retention(value):
    result = non_negative(value)
    if result > 36500:
        raise argparse.ArgumentTypeError("expected at most 36500 days")
    return result


def status_code(value):
    result = number(value)
    if not 100 <= result <= 600 or result != int(result):
        raise argparse.ArgumentTypeError("expected an integer between 100 and 600")
    return int(result)


def tcp_endpoint(value):
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise argparse.ArgumentTypeError("expected [HOST:]PORT")
    host, separator, port = str(value).strip().rpartition(":")
    if not separator:
        host = "127.0.0.1"
    elif host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    elif ":" in host:
        raise argparse.ArgumentTypeError("IPv6 addresses must be written as [ADDRESS]:PORT")
    if not host or not (port.isascii() and port.isdigit()) or not 1 <= int(port) <= 65535:
        raise argparse.ArgumentTypeError(f"expected [HOST:]PORT, got {value!r}")
    return host, int(port)


def http_url(value):
    parts = urllib.request.urlsplit(text(value))
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.port == 0:
        raise argparse.ArgumentTypeError("expected an absolute http:// or https:// URL")
    if parts.username is not None:
        raise argparse.ArgumentTypeError("credentials in URLs are not supported")
    return value


SCALAR_OPTIONS = (
    ("db", "metrics.db", text, "PATH", "SQLite database file"),
    ("interval", 60.0, positive, "SECONDS", "time between daemon cycle starts"),
    ("timeout", 5.0, positive, "SECONDS", "timeout for each TCP and HTTP check"),
    ("cpu_sample", 1.0, positive, "SECONDS", "CPU sampling window"),
    ("cpu_threshold", 85.0, percentage, "PERCENT", "alert at or above this CPU usage"),
    ("ram_threshold", 85.0, percentage, "PERCENT", "alert at or above this RAM usage"),
    ("disk_threshold", 90.0, percentage, "PERCENT", "alert at or above this disk usage"),
    ("http_status_threshold", 400, status_code, "CODE", "alert at or above this HTTP status"),
    ("http_latency_threshold", 2000.0, positive, "MS", "alert at or above this HTTP latency"),
    ("cooldown", 300.0, non_negative, "SECONDS", "daemon delay before repeating an active alert"),
    ("retention_days", 0.0, retention, "DAYS", "delete older runs, 0 keeps everything"),
)

LIST_OPTIONS = (
    ("disks", "--disk", (os.path.abspath(os.sep),), text, "PATH", "disk path to measure"),
    ("ports", "--port", (), tcp_endpoint, "[HOST:]PORT", "TCP port that must be open"),
    ("urls", "--url", (), http_url, "URL", "HTTP endpoint to request"),
)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="health_monitor.py",
        description="Monitor server health, store metrics in SQLite and emit JSON alerts.",
        allow_abbrev=False,
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--once", dest="mode", action="store_const", const="once",
                      help="run all checks once and exit")
    mode.add_argument("--daemon", dest="mode", action="store_const", const="daemon",
                      help="run checks continuously in the foreground")
    parser.add_argument("--config", metavar="PATH", help="JSON configuration file")
    parser.add_argument("--snapshot", action="store_true",
                        help="also print every collected metric as JSON")
    for name, default, convert, metavar, description in SCALAR_OPTIONS:
        parser.add_argument("--" + name.replace("_", "-"), type=convert, metavar=metavar,
                            help=f"{description} (default: {default})")
    for name, flag, default, convert, metavar, description in LIST_OPTIONS:
        shown = ", ".join(default) or "none"
        parser.add_argument(flag, dest=name, action="append", type=convert, metavar=metavar,
                            help=f"{description}, repeatable (default: {shown})")
    return parser


def read_config(parser, path):
    try:
        with open(path, encoding="utf-8-sig") as handle:
            config = json.load(handle)
    except (OSError, ValueError) as exc:
        parser.error(f"cannot read config file: {exc}")
    if not isinstance(config, dict):
        parser.error("config file must contain a JSON object")
    known = {option[0] for option in SCALAR_OPTIONS + LIST_OPTIONS}
    unknown = sorted(set(config) - known)
    if unknown:
        parser.error(f"unknown config keys: {', '.join(unknown)}")
    return config


def load_settings(argv):
    parser = build_parser()
    arguments = vars(parser.parse_args(argv))
    config = read_config(parser, arguments["config"]) if arguments["config"] else {}
    settings = {"mode": arguments["mode"], "snapshot": arguments["snapshot"]}
    name = None
    try:
        for name, default, convert, _, _ in SCALAR_OPTIONS:
            if arguments[name] is not None:
                settings[name] = arguments[name]
            else:
                settings[name] = convert(config[name]) if name in config else default
        for name, _, default, convert, _, _ in LIST_OPTIONS:
            values = arguments[name]
            if values is None:
                values = default
                if name in config:
                    if not isinstance(config[name], list):
                        raise argparse.ArgumentTypeError("expected a list")
                    values = [convert(value) for value in config[name]]
            settings[name] = list(dict.fromkeys(values))
    except (argparse.ArgumentTypeError, ValueError) as exc:
        parser.error(f"config key '{name}': {exc}")
    settings["db"] = os.path.abspath(settings["db"])
    if not os.path.isdir(os.path.dirname(settings["db"])):
        parser.error(f"database directory does not exist: {os.path.dirname(settings['db'])}")
    return settings


def measured(metric, target, value, unit, threshold, breached, **detail):
    return {
        "collected_at": format_timestamp(utc_now()),
        "metric": metric,
        "target": target,
        "value": value,
        "unit": unit,
        "threshold": threshold,
        "status": "breached" if breached else "ok",
        "detail": detail,
    }


def failed(metric, target, unit, threshold, exc):
    sample = measured(metric, target, None, unit, threshold, True, error=describe_exception(exc))
    sample["status"] = "error"
    return sample


def read_linux_cpu():
    with open("/proc/stat", encoding="ascii") as handle:
        fields = [int(field) for field in handle.readline().split()[1:9]]
    return fields[3] + fields[4], sum(fields)


def read_linux_host(sample_seconds):
    idle_before, total_before = read_linux_cpu()
    pause(sample_seconds)
    idle_after, total_after = read_linux_cpu()
    memory = {}
    with open("/proc/meminfo", encoding="ascii") as handle:
        for line in handle:
            key, _, value = line.partition(":")
            memory[key] = int(value.split()[0])
    return {
        "idle": idle_after - idle_before,
        "elapsed": total_after - total_before,
        "total": memory["MemTotal"],
        "available": memory["MemAvailable"],
    }


def read_windows_host(sample_seconds):
    executable = os.path.join(
        os.environ.get("SystemRoot", r"C:\Windows"),
        "System32", "WindowsPowerShell", "v1.0", "powershell.exe",
    )
    script = WINDOWS_HOST_SCRIPT.format(milliseconds=max(int(sample_seconds * 1000), 1))
    with os.popen(f'"{executable}" -NoProfile -NonInteractive -Command "{script}" 2>&1') as pipe:
        output = pipe.buffer.read().decode("utf-8", "replace").strip()
    try:
        return json.loads(output)
    except ValueError:
        raise RuntimeError(f"PowerShell query failed: {output[:300]}") from None


def read_host(sample_seconds):
    if os.name == "nt":
        return read_windows_host(sample_seconds)
    if os.path.exists("/proc/stat"):
        return read_linux_host(sample_seconds)
    raise RuntimeError("CPU and RAM collection supports Linux and Windows only")


def check_host(settings):
    cpu_threshold = settings["cpu_threshold"]
    ram_threshold = settings["ram_threshold"]
    try:
        host = read_host(settings["cpu_sample"])
        cpu = min(max(100 * (1 - host["idle"] / host["elapsed"]), 0.0), 100.0)
        ram = 100 * (1 - host["available"] / host["total"])
    except Exception as exc:
        return [
            failed("cpu_usage", "system", "percent", cpu_threshold, exc),
            failed("ram_usage", "system", "percent", ram_threshold, exc),
        ]
    return [
        measured("cpu_usage", "system", round(cpu, 2), "percent", cpu_threshold,
                 cpu >= cpu_threshold, sample_seconds=settings["cpu_sample"]),
        measured("ram_usage", "system", round(ram, 2), "percent", ram_threshold,
                 ram >= ram_threshold, total_bytes=host["total"] * 1024,
                 available_bytes=host["available"] * 1024),
    ]


def check_disk(path, settings):
    threshold = settings["disk_threshold"]
    try:
        usage = shutil.disk_usage(path)
        percent = 100 * usage.used / (usage.used + usage.free)
    except (OSError, ValueError, ZeroDivisionError) as exc:
        return failed("disk_usage", path, "percent", threshold, exc)
    return measured("disk_usage", path, round(percent, 2), "percent", threshold,
                    percent >= threshold, total_bytes=usage.total, used_bytes=usage.used,
                    free_bytes=usage.free)


def check_port(endpoint, settings):
    host, port = endpoint
    target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    try:
        with socket.create_connection(endpoint, timeout=settings["timeout"]):
            return measured("tcp_port", target, 1, "open", 1, False)
    except (OSError, ValueError) as exc:
        return measured("tcp_port", target, 0, "open", 1, True, error=describe_exception(exc))


def check_url(url, settings):
    status_threshold = settings["http_status_threshold"]
    latency_threshold = settings["http_latency_threshold"]
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    started = utc_now()
    try:
        with urllib.request.urlopen(request, timeout=settings["timeout"]) as response:
            status = response.status
            latency = seconds_since(started) * 1000
    except urllib.error.HTTPError as exc:
        status = exc.code
        latency = seconds_since(started) * 1000
        exc.close()
    except Exception as exc:
        return [failed("http_status", url, "code", status_threshold, exc)]
    return [
        measured("http_status", url, status, "code", status_threshold,
                 status >= status_threshold),
        measured("http_latency", url, round(latency, 2), "ms", latency_threshold,
                 latency >= latency_threshold),
    ]


def collect(settings):
    samples = check_host(settings)
    samples.extend(check_disk(path, settings) for path in settings["disks"])
    samples.extend(check_port(endpoint, settings) for endpoint in settings["ports"])
    for url in settings["urls"]:
        samples.extend(check_url(url, settings))
    return samples


def select_events(samples, active, cooldown):
    now = utc_now()
    events = []
    for sample in samples:
        key = (sample["metric"], sample["target"])
        previous = active.get(key)
        if sample["status"] == "ok":
            if previous:
                del active[key]
                events.append(("resolved", sample))
            continue
        if previous and previous[0] == sample["status"]:
            if 0 <= (now - previous[1]).total_seconds() < cooldown:
                continue
        active[key] = (sample["status"], now)
        events.append(("firing", sample))
    return events


def describe(sample):
    subject = f"{sample['metric']} for {sample['target']}"
    if sample["status"] == "error":
        return f"{subject} could not be collected: {sample['detail']['error']}"
    if sample["metric"] == "tcp_port":
        return f"{subject} is {'open' if sample['value'] else 'closed'}"
    state = "within" if sample["status"] == "ok" else "breaching"
    reading = f"{sample['value']} {sample['unit']}"
    return f"{subject} is {reading}, {state} threshold {sample['threshold']}"


def build_alert(event, sample, hostname):
    return {
        "type": "alert",
        "event": event,
        "timestamp": sample["collected_at"],
        "hostname": hostname,
        "metric": sample["metric"],
        "target": sample["target"],
        "status": sample["status"],
        "value": sample["value"],
        "unit": sample["unit"],
        "threshold": sample["threshold"],
        "message": describe(sample),
        "detail": sample["detail"],
    }


def initialize_database(connection):
    connection.execute("PRAGMA foreign_keys = ON")
    version = connection.execute("PRAGMA user_version").fetchone()[0]
    if version == 0:
        connection.executescript(SCHEMA)
    elif version != SCHEMA_VERSION:
        raise sqlite3.DatabaseError(f"unsupported schema version {version}")


def persist(settings, run, samples, events):
    connection = sqlite3.connect(settings["db"], timeout=DATABASE_TIMEOUT_SECONDS)
    try:
        initialize_database(connection)
        with connection:
            run_id = connection.execute(
                "INSERT INTO runs (started_at, duration_ms, hostname, mode, healthy) "
                "VALUES (:started_at, :duration_ms, :hostname, :mode, :healthy)",
                run,
            ).lastrowid
            metric_ids = {}
            for sample in samples:
                row = {**sample, "run_id": run_id, "detail": json.dumps(sample["detail"])}
                metric_ids[sample["metric"], sample["target"]] = connection.execute(
                    "INSERT INTO metrics (run_id, collected_at, metric, target, value, unit, "
                    "threshold, status, detail) VALUES (:run_id, :collected_at, :metric, "
                    ":target, :value, :unit, :threshold, :status, :detail)",
                    row,
                ).lastrowid
            connection.executemany(
                "INSERT INTO alerts (metric_id, created_at, event, message) VALUES (?, ?, ?, ?)",
                [
                    (metric_ids[sample["metric"], sample["target"]], sample["collected_at"],
                     event, describe(sample))
                    for event, sample in events
                ],
            )
            if settings["retention_days"]:
                cutoff = utc_now() - datetime.timedelta(days=settings["retention_days"])
                connection.execute("DELETE FROM runs WHERE started_at < ?",
                                   (format_timestamp(cutoff),))
    finally:
        connection.close()


def run_cycle(settings, active):
    started = utc_now()
    samples = collect(settings)
    events = select_events(samples, active, settings["cooldown"])
    healthy = all(sample["status"] == "ok" for sample in samples)
    run = {
        "started_at": format_timestamp(started),
        "duration_ms": round(seconds_since(started) * 1000),
        "hostname": socket.gethostname(),
        "mode": settings["mode"],
        "healthy": healthy,
    }
    exit_code = EXIT_OK if healthy else EXIT_BREACH
    try:
        persist(settings, run, samples, events)
    except sqlite3.Error as exc:
        log_error(f"cannot write to {settings['db']}: {describe_exception(exc)}")
        exit_code = EXIT_RUNTIME
    for event, sample in events:
        emit(build_alert(event, sample, run["hostname"]))
    if settings["snapshot"]:
        emit({"type": "snapshot", **run, "metrics": samples})
    return exit_code


def run_daemon(settings):
    active = {}
    while True:
        started = utc_now()
        run_cycle(settings, active)
        pause(max(settings["interval"] - seconds_since(started), 0))


def main(argv=None):
    settings = load_settings(argv)
    try:
        if settings["mode"] == "once":
            return run_cycle(settings, {})
        run_daemon(settings)
    except KeyboardInterrupt:
        return EXIT_OK if settings["mode"] == "daemon" else EXIT_INTERRUPTED


if __name__ == "__main__":
    raise SystemExit(main())
