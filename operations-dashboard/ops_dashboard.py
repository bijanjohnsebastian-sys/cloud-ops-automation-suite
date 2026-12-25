import argparse
import json
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, WindowsPath

HOST = "127.0.0.1"
DEFAULT_PORT = 8080
DATABASE_TIMEOUT_SECONDS = 5
PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATABASES = {
    "infrastructure": ("--metrics-db", PROJECT_ROOT / "server-health-monitor" / "metrics.db"),
    "incidents": ("--incidents-db", PROJECT_ROOT / "log-incident-triage" / "incidents.db"),
    "warehouse": ("--warehouse-db", PROJECT_ROOT / "warehouse-anomaly-auditor" / "warehouse.db"),
}

RESOURCE_METRICS = ("cpu_usage", "ram_usage", "disk_usage")
STATUS_RANK = ("ok", "breached", "error")
SEVERITIES = ("CRITICAL", "ERROR", "TIMEOUT")

AUDIT_LIMITS = {
    "stuck_hours": 24,
    "z_threshold": 3,
    "min_pick_seconds": 5,
    "max_pick_seconds": 1800,
    "stock_tolerance": 0,
}

LATEST_RUN_QUERY = """
SELECT id, started_at, duration_ms, hostname, mode, healthy
FROM runs
ORDER BY id DESC
LIMIT 1
"""

RUN_METRICS_QUERY = """
SELECT collected_at, metric, target, value, unit, threshold, status, detail
FROM metrics
WHERE run_id = ?
ORDER BY id
"""

ACTIVE_ALERTS_QUERY = """
WITH series AS (
    SELECT DISTINCT m.metric, m.target
    FROM alerts AS a
    JOIN metrics AS m ON m.id = a.metric_id
),
failing AS (
    SELECT m.*
    FROM series AS s
    JOIN metrics AS m ON m.id = (
        SELECT id
        FROM metrics
        WHERE metric = s.metric AND target = s.target
        ORDER BY collected_at DESC, id DESC
        LIMIT 1
    )
    WHERE m.status <> 'ok'
),
bounded AS (
    SELECT
        f.*,
        COALESCE((
            SELECT collected_at
            FROM metrics
            WHERE metric = f.metric AND target = f.target AND status = 'ok'
            ORDER BY collected_at DESC
            LIMIT 1
        ), '') AS last_ok_at
    FROM failing AS f
),
firing AS (
    SELECT b.id AS metric_id, MIN(a.created_at) AS since, MAX(a.id) AS alert_id
    FROM bounded AS b
    JOIN metrics AS m
        ON m.metric = b.metric AND m.target = b.target AND m.collected_at > b.last_ok_at
    JOIN alerts AS a ON a.metric_id = m.id AND a.event = 'firing'
    GROUP BY b.id
)
SELECT
    m.metric,
    m.target,
    m.status,
    m.value,
    m.unit,
    m.threshold,
    a.message,
    f.since,
    m.collected_at AS last_checked_at
FROM firing AS f
JOIN metrics AS m ON m.id = f.metric_id
JOIN alerts AS a ON a.id = f.alert_id
ORDER BY f.since DESC, m.metric, m.target
"""

INCIDENTS_QUERY = """
SELECT fingerprint, severity, pattern, sample, occurrences, first_seen, last_seen
FROM incidents
ORDER BY
    CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'ERROR' THEN 1 ELSE 2 END,
    occurrences DESC,
    pattern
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
        (strftime('%s', 'now') - strftime('%s', status_changed_at)) / 3600.0 AS open_hours
    FROM orders
    WHERE status IN ('PENDING', 'PICKING', 'PACKED')
)
SELECT
    order_number,
    destination,
    priority,
    status,
    status_changed_at,
    ROUND(open_hours, 1) AS hours_in_status
FROM open_orders
WHERE open_hours >= :stuck_hours
ORDER BY open_hours DESC, order_number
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

AUDIT_QUERIES = {
    "stuck_orders": STUCK_ORDERS_QUERY,
    "picking_outliers": PICKING_OUTLIERS_QUERY,
    "stock_discrepancies": STOCK_DISCREPANCIES_QUERY,
}

PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Operations Dashboard</title>
<link rel="icon" href="data:,">
<style>
:root {
  color-scheme: dark;
  --page: #0c0e11;
  --surface: #15181c;
  --raised: #1d2126;
  --line: #282d34;
  --text: #eceef0;
  --muted: #9aa1aa;
  --accent: #338ced;
  --good: #0aac23;
  --warning: #fbb315;
  --serious: #f18a59;
  --critical: #dc3c3d;
  --mono: Consolas, Menlo, ui-monospace, monospace;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--page);
  color: var(--text);
  font: 14px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif;
}
.shell { max-width: 1240px; margin: 0 auto; padding: 0 24px 64px; }
header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px 20px;
  padding: 28px 0 20px;
}
h1 { flex: 1 1 auto; margin: 0; font-size: 22px; font-weight: 600; letter-spacing: -0.01em; }
h2 { margin: 36px 0 12px; font-size: 15px; font-weight: 600; }
h2 span { margin-left: 8px; color: var(--muted); font-weight: 400; }
.muted { color: var(--muted); }
button { font: inherit; color: inherit; cursor: pointer; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
#refresh {
  min-width: 112px;
  padding: 8px 18px;
  border: 0;
  border-radius: 8px;
  background: #2370cd;
  color: #fff;
  font-weight: 600;
}
#refresh:hover { background: #257de0; }
#refresh:disabled { opacity: 0.6; cursor: progress; }
[role="tablist"] {
  display: flex;
  gap: 12px;
  overflow-x: auto;
  border-bottom: 1px solid var(--line);
}
[role="tab"] {
  padding: 10px 8px 12px;
  border: 0;
  border-bottom: 2px solid transparent;
  background: none;
  color: var(--muted);
  white-space: nowrap;
}
[role="tab"]:hover { color: var(--text); }
[role="tab"]:focus-visible { outline-offset: -2px; }
[role="tab"][aria-selected="true"] {
  border-color: var(--accent);
  color: var(--text);
  font-weight: 600;
}
.count {
  display: inline-block;
  min-width: 22px;
  margin-left: 8px;
  padding: 0 7px;
  border-radius: 11px;
  background: var(--raised);
  color: var(--text);
  font-size: 12px;
  font-weight: 600;
  line-height: 20px;
  text-align: center;
}
.context {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 20px;
  margin: 24px 0 16px;
  color: var(--muted);
}
.context strong { color: var(--text); font-weight: 600; }
.cards {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 16px;
}
.card {
  min-width: 0;
  padding: 18px 20px;
  border: 1px solid var(--line);
  border-radius: 12px;
  background: var(--surface);
}
.card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  font-weight: 600;
}
.value { margin: 8px 0 2px; font-size: 34px; font-weight: 600; line-height: 1.2; }
.value small { margin-left: 6px; color: var(--muted); font-size: 14px; font-weight: 400; }
.meter {
  position: relative;
  height: 8px;
  margin: 12px 0;
  border-radius: 4px;
  background: color-mix(in srgb, var(--tone) 24%, var(--surface));
}
.meter-fill { height: 100%; border-radius: 4px; background: var(--tone); }
.meter-limit {
  position: absolute;
  top: -4px;
  width: 2px;
  height: 16px;
  margin-left: -1px;
  background: var(--text);
}
.card-foot { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 2px 12px; }
.card-foot, .rule { color: var(--muted); font-size: 13px; }
.state {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  vertical-align: top;
  white-space: nowrap;
}
.state::before {
  content: "";
  flex: none;
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--tone);
}
.good { --tone: var(--good); }
.accent { --tone: var(--accent); }
.warning { --tone: var(--warning); }
.serious { --tone: var(--serious); }
.critical { --tone: var(--critical); }
.table {
  overflow-x: auto;
  border: 1px solid var(--line);
  border-radius: 12px;
  background: var(--surface);
}
table { width: 100%; border-collapse: collapse; }
th, td { padding: 10px 16px; text-align: left; vertical-align: top; }
th {
  background: var(--raised);
  color: var(--muted);
  font-size: 13px;
  font-weight: 500;
  white-space: nowrap;
}
tbody tr + tr td { border-top: 1px solid var(--line); }
tbody tr:hover td { background: #191d22; }
.number { text-align: right; }
.number, .time { font-variant-numeric: tabular-nums; white-space: nowrap; }
.wide { min-width: 280px; overflow-wrap: anywhere; }
.check { min-width: 180px; }
.code { font: 13px/1.5 var(--mono); }
.sub { color: var(--muted); font-size: 13px; overflow-wrap: anywhere; }
.notice {
  margin-top: 24px;
  padding: 18px 20px;
  border: 1px solid var(--line);
  border-radius: 12px;
  background: var(--surface);
  overflow-wrap: anywhere;
}
.notice strong { display: block; margin-bottom: 4px; }
.notice code { font-family: var(--mono); font-size: 13px; }
.empty { padding: 18px 20px; color: var(--muted); }
#offline { border-color: var(--critical); }
[hidden] { display: none !important; }
@media (max-width: 600px) {
  .shell { padding: 0 16px 48px; }
  h1 { flex-basis: 100%; }
}
</style>
</head>
<body>
<div class="shell">
  <header>
    <h1>Operations Dashboard</h1>
    <span id="updated" class="muted" role="status"></span>
    <button id="refresh" type="button">Refresh</button>
  </header>
  <div role="tablist" aria-label="Dashboard sections">
    <button type="button" role="tab" id="tab-infrastructure" aria-controls="infrastructure">
      Infrastructure Health<span class="count" hidden></span>
    </button>
    <button type="button" role="tab" id="tab-incidents" aria-controls="incidents">
      Log Incident Triage<span class="count" hidden></span>
    </button>
    <button type="button" role="tab" id="tab-warehouse" aria-controls="warehouse">
      Warehouse Operations Audit<span class="count" hidden></span>
    </button>
  </div>
  <div id="offline" class="notice" role="alert" hidden></div>
  <main>
    <section role="tabpanel" id="infrastructure" aria-labelledby="tab-infrastructure"></section>
    <section role="tabpanel" id="incidents" aria-labelledby="tab-incidents"></section>
    <section role="tabpanel" id="warehouse" aria-labelledby="tab-warehouse"></section>
  </main>
</div>
<script>
"use strict";

const METRIC_NAMES = {
  cpu_usage: "CPU",
  ram_usage: "RAM",
  disk_usage: "Disk",
  tcp_port: "TCP port",
  http_status: "HTTP status",
  http_latency: "HTTP latency",
};
const CHECK_STATES = {
  ok: ["good", "OK"],
  breached: ["critical", "Breached"],
  error: ["serious", "Check failed"],
};
const SEVERITY_TONES = { CRITICAL: "critical", ERROR: "serious", TIMEOUT: "warning" };
const DATABASE_FLAGS = {
  infrastructure: "--metrics-db",
  incidents: "--incidents-db",
  warehouse: "--warehouse-db",
};

const tabs = [...document.querySelectorAll('[role="tab"]')];
const refreshButton = document.getElementById("refresh");
const updatedLabel = document.getElementById("updated");
const offlineNotice = document.getElementById("offline");

function el(tag, className, ...children) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.append(...children.flat().filter((child) => child !== null && child !== undefined));
  return node;
}

function count(value) {
  return value.toLocaleString("en-US");
}

function plural(value, singular, many = singular + "s") {
  return `${count(value)} ${value === 1 ? singular : many}`;
}

function time(value) {
  return value ? value.replace("T", " ").slice(0, 19) : "n/a";
}

function ago(value) {
  const minutes = Math.floor((Date.now() - Date.parse(value)) / 60000);
  if (!(minutes >= 1)) return "just now";
  if (minutes < 60) return `${minutes} min ago`;
  if (minutes < 2880) return `${Math.floor(minutes / 60)} h ago`;
  return `${Math.floor(minutes / 1440)} days ago`;
}

function duration(seconds) {
  if (seconds < 60) return `${seconds}s`;
  return `${Math.floor(seconds / 60)}m ${String(seconds % 60).padStart(2, "0")}s`;
}

function words(value) {
  const text = value.toLowerCase().replaceAll("_", " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function gigabytes(bytes) {
  return (bytes / 1024 ** 3).toFixed(1);
}

function state(tone, label) {
  return el("span", `state ${tone}`, label);
}

function checkState(status) {
  return state(...(CHECK_STATES[status] || ["serious", status]));
}

function heading(title, note) {
  return el("h2", "", title, note ? el("span", "", note) : null);
}

function table(columns, rows, emptyText) {
  if (!rows.length) return el("div", "table", el("div", "empty", emptyText));
  const head = el("tr", "", columns.map(([label, , className]) => {
    const cell = el("th", className === "number" ? className : "", label);
    cell.scope = "col";
    return cell;
  }));
  const body = rows.map((row) => el("tr", "", columns.map(
    ([, render, className]) => el("td", className, render(row) ?? "n/a")
  )));
  return el("div", "table", el("table", "", el("thead", "", head), el("tbody", "", body)));
}

function resourceUsage(resource) {
  const detail = resource.detail;
  if (detail.error) return detail.error;
  if (!detail.total_bytes) return null;
  const used = detail.used_bytes ?? detail.total_bytes - detail.available_bytes;
  return `${gigabytes(used)} of ${gigabytes(detail.total_bytes)} GB used`;
}

function resourceCard(resource) {
  const name = METRIC_NAMES[resource.metric];
  const label = resource.metric === "disk_usage" ? `${name} ${resource.target}` : name;
  const measured = resource.value !== null;
  const meter = el("div", `meter ${resource.status === "ok" ? "accent" : "critical"}`);
  if (measured) {
    const fill = el("div", "meter-fill");
    fill.style.width = `${resource.value}%`;
    meter.append(fill);
  }
  const limit = el("div", "meter-limit");
  limit.style.left = `${resource.threshold}%`;
  meter.append(limit);
  return el("div", "card",
    el("div", "card-head", label, checkState(resource.status)),
    el("div", "value", measured ? `${resource.value.toFixed(1)}%` : "n/a"),
    meter,
    el("div", "card-foot",
      el("span", "", `Alert at ${resource.threshold}%`),
      el("span", "", resourceUsage(resource))));
}

function renderInfrastructure(data) {
  if (!data.run) return [el("div", "notice", "No monitoring runs recorded yet.")];
  return [
    el("div", "context",
      el("strong", "", data.run.hostname),
      state(...(data.run.healthy ? ["good", "Healthy"] : ["critical", "Needs attention"])),
      el("span", "", `Last run ${time(data.run.started_at)} (${ago(data.run.started_at)})`)),
    el("div", "cards", data.resources.map(resourceCard)),
    heading("Active alerts"),
    table([
      ["Check", (row) => [
        METRIC_NAMES[row.metric] || row.metric,
        row.target === "system" ? null : el("div", "sub", row.target),
      ], "check"],
      ["State", (row) => checkState(row.status)],
      ["Message", (row) => row.message, "wide"],
      ["Since", (row) => time(row.since), "time"],
      ["Last checked", (row) => time(row.last_checked_at), "time"],
    ], data.active_alerts, "No active alerts."),
    heading("HTTP checks"),
    table([
      ["URL", (row) => [row.url, row.error ? el("div", "sub", row.error) : null], "wide"],
      ["State", (row) => checkState(row.status)],
      ["Status code", (row) => row.status_code, "number"],
      ["Latency", (row) => row.latency_ms === null ? null : `${count(row.latency_ms)} ms`,
        "number"],
      ["Checked", (row) => time(row.checked_at), "time"],
    ], data.http_checks, "The last run had no HTTP checks."),
  ];
}

function renderIncidents(data) {
  return [
    el("div", "context", el("span", "",
      `${plural(data.total_events, "event")} grouped into `
      + plural(data.incidents.length, "unique incident"))),
    el("div", "cards", Object.entries(data.summary).map(([severity, totals]) =>
      el("div", "card",
        el("div", "card-head", state(SEVERITY_TONES[severity], severity)),
        el("div", "value", count(totals.incidents),
          el("small", "", totals.incidents === 1 ? "incident" : "incidents")),
        el("div", "rule", plural(totals.events, "event"))))),
    heading("Incidents", "Most severe first, then by number of events"),
    table([
      ["Severity", (row) => state(SEVERITY_TONES[row.severity] || "serious", row.severity)],
      ["Events", (row) => count(row.occurrences), "number"],
      ["Pattern", (row) => [
        el("div", "code", row.pattern),
        row.sample === row.pattern ? null : el("div", "sub", `Example: ${row.sample}`),
      ], "wide"],
      ["First seen", (row) => time(row.first_seen), "time"],
      ["Last seen", (row) => time(row.last_seen), "time"],
    ], data.incidents, "No incidents recorded."),
  ];
}

function auditCard(title, found, rule) {
  return el("div", "card",
    el("div", "card-head", title,
      state(...(found ? ["warning", "Review"] : ["good", "Clear"]))),
    el("div", "value", count(found)),
    el("div", "rule", rule));
}

function renderWarehouse(data) {
  const { limits, records } = data;
  return [
    el("div", "context", el("span", "",
      `Audited ${plural(records.orders, "order")}, ${plural(records.picking_logs, "pick")}, `
      + `${plural(records.inventory, "SKU")} and `
      + plural(records.stock_ledger, "ledger entry", "ledger entries"))),
    el("div", "cards",
      auditCard("Stuck orders", data.stuck_orders.length,
        `Open for ${limits.stuck_hours} hours or more without a status change`),
      auditCard("Picking outliers", data.picking_outliers.length,
        `Under ${limits.min_pick_seconds} s, over ${limits.max_pick_seconds / 60} min, `
        + `or ${limits.z_threshold}+ standard deviations from the zone average`),
      auditCard("Stock discrepancies", data.stock_discrepancies.length,
        "Physical count differs from the ledger, or the ledger is negative")),
    heading("Stuck orders"),
    table([
      ["Order", (row) => row.order_number],
      ["Destination", (row) => row.destination],
      ["Priority", (row) => words(row.priority)],
      ["Status", (row) => words(row.status)],
      ["Last change", (row) => time(row.status_changed_at), "time"],
      ["Hours in status", (row) => row.hours_in_status.toFixed(1), "number"],
    ], data.stuck_orders, "No stuck orders."),
    heading("Picking outliers"),
    table([
      ["Order", (row) => row.order_number],
      ["SKU", (row) => row.sku],
      ["Zone", (row) => words(row.zone)],
      ["Picker", (row) => row.picker_id],
      ["Reason", (row) => row.reason === "Z_SCORE" ? "Z-score" : words(row.reason)],
      ["Started", (row) => time(row.started_at), "time"],
      ["Quantity", (row) => count(row.quantity), "number"],
      ["Duration", (row) => duration(row.duration_seconds), "number"],
      ["Zone average", (row) => row.zone_mean_seconds === null
        ? null : duration(Math.round(row.zone_mean_seconds)), "number"],
      ["Z-score", (row) => row.z_score?.toFixed(2), "number"],
    ], data.picking_outliers, "No picking outliers."),
    heading("Stock discrepancies"),
    table([
      ["SKU", (row) => row.sku],
      ["Product", (row) => row.product_name],
      ["Zone", (row) => words(row.zone)],
      ["Issue", (row) => words(row.issue)],
      ["Counted at", (row) => time(row.counted_at), "time"],
      ["Ledger", (row) => count(row.ledger_quantity), "number"],
      ["Counted", (row) => count(row.counted_quantity), "number"],
      ["Variance", (row) => (row.variance > 0 ? "+" : "") + count(row.variance), "number"],
    ], data.stock_discrepancies, "No stock discrepancies."),
  ];
}

const SECTIONS = {
  infrastructure: [renderInfrastructure, (data) => data.active_alerts.length],
  incidents: [renderIncidents, (data) => data.incidents.length],
  warehouse: [renderWarehouse, (data) => data.stuck_orders.length
    + data.picking_outliers.length + data.stock_discrepancies.length],
};

function unavailable(name, data) {
  return el("div", "notice",
    el("strong", "", "No data available"),
    el("div", "", `${data.error}: `, el("code", "", data.database)),
    el("div", "muted", "Create the database, or restart the dashboard with ",
      el("code", "", DATABASE_FLAGS[name]), " pointing to it. Then select Refresh."));
}

function render(payload) {
  for (const [name, [renderSection, countItems]] of Object.entries(SECTIONS)) {
    const data = payload[name];
    const badge = document.querySelector(`#tab-${name} .count`);
    badge.hidden = !data.available;
    badge.textContent = data.available ? count(countItems(data)) : "";
    document.getElementById(name).replaceChildren(
      ...(data.available ? renderSection(data) : [unavailable(name, data)]));
  }
}

async function refresh() {
  refreshButton.disabled = true;
  refreshButton.textContent = "Refreshing";
  try {
    const response = await fetch("/api/data", { cache: "no-store" });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    render(await response.json());
    updatedLabel.textContent = `Updated ${new Date().toISOString().slice(11, 19)}, times in UTC`;
    offlineNotice.hidden = true;
  } catch (error) {
    offlineNotice.replaceChildren(
      el("strong", "", "Could not refresh"),
      `Check that ops_dashboard.py is still running, then try again. (${error.message})`);
    offlineNotice.hidden = false;
  } finally {
    refreshButton.disabled = false;
    refreshButton.textContent = "Refresh";
  }
}

function selectTab(selected) {
  for (const tab of tabs) {
    const active = tab === selected;
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
    document.getElementById(tab.getAttribute("aria-controls")).hidden = !active;
  }
  history.replaceState(null, "", `#${selected.getAttribute("aria-controls")}`);
}

tabs.forEach((tab, index) => {
  tab.addEventListener("click", () => selectTab(tab));
  tab.addEventListener("keydown", (event) => {
    const step = { ArrowRight: 1, ArrowLeft: -1 }[event.key];
    if (!step) return;
    const next = tabs[(index + step + tabs.length) % tabs.length];
    selectTab(next);
    next.focus();
  });
});
refreshButton.addEventListener("click", refresh);
selectTab(tabs.find((tab) => `#${tab.getAttribute("aria-controls")}` === location.hash) || tabs[0]);
refresh();
</script>
</body>
</html>
"""


class SampleStdev:
    def __init__(self):
        self.count = 0
        self.mean = 0.0
        self.squares = 0.0

    def step(self, value):
        if value is None:
            return
        self.count += 1
        delta = value - self.mean
        self.mean += delta / self.count
        self.squares += delta * (value - self.mean)

    def finalize(self):
        return (self.squares / (self.count - 1)) ** 0.5 if self.count > 1 else None


def fetch_all(connection, query, parameters=()):
    return [dict(row) for row in connection.execute(query, parameters)]


def summarize_http_checks(metrics):
    checks = {}
    for row in metrics:
        if row["metric"] not in ("http_status", "http_latency"):
            continue
        check = checks.setdefault(row["target"], {
            "url": row["target"],
            "status": "ok",
            "status_code": None,
            "latency_ms": None,
            "error": None,
            "checked_at": row["collected_at"],
        })
        check["status"] = max(check["status"], row["status"], key=STATUS_RANK.index)
        if row["metric"] == "http_latency":
            check["latency_ms"] = row["value"]
        elif row["value"] is not None:
            check["status_code"] = int(row["value"])
        check["error"] = row["detail"].get("error") or check["error"]
    return list(checks.values())


def read_infrastructure(connection):
    run = connection.execute(LATEST_RUN_QUERY).fetchone()
    metrics = fetch_all(connection, RUN_METRICS_QUERY, (run["id"],)) if run else []
    for row in metrics:
        row["detail"] = json.loads(row["detail"])
    return {
        "run": {**dict(run), "healthy": bool(run["healthy"])} if run else None,
        "resources": [row for row in metrics if row["metric"] in RESOURCE_METRICS],
        "http_checks": summarize_http_checks(metrics),
        "active_alerts": fetch_all(connection, ACTIVE_ALERTS_QUERY),
    }


def read_incidents(connection):
    incidents = fetch_all(connection, INCIDENTS_QUERY)
    summary = {}
    for severity in SEVERITIES:
        events = [row["occurrences"] for row in incidents if row["severity"] == severity]
        summary[severity] = {"incidents": len(events), "events": sum(events)}
    return {
        "summary": summary,
        "total_events": sum(row["occurrences"] for row in incidents),
        "incidents": incidents,
    }


def read_warehouse(connection):
    connection.create_aggregate("SAMPLE_STDEV", 1, SampleStdev)
    return {
        "limits": AUDIT_LIMITS,
        "records": dict(connection.execute(RECORD_COUNTS_QUERY).fetchone()),
        **{
            name: fetch_all(connection, query, AUDIT_LIMITS)
            for name, query in AUDIT_QUERIES.items()
        },
    }


READERS = {
    "infrastructure": read_infrastructure,
    "incidents": read_incidents,
    "warehouse": read_warehouse,
}


def read_database(path, reader):
    source = {"available": False, "database": str(path)}
    try:
        if not path.is_file():
            return {**source, "error": "Database file not found"}
        connection = sqlite3.connect(
            f"{path.as_uri()}?mode=ro", uri=True, timeout=DATABASE_TIMEOUT_SECONDS
        )
        try:
            connection.row_factory = sqlite3.Row
            connection.execute("BEGIN")
            return {**source, "available": True, **reader(connection)}
        finally:
            connection.close()
    except (OSError, ValueError, sqlite3.Error) as error:
        return {**source, "error": f"Cannot read database ({error})"}


def collect_data(databases):
    return {name: read_database(path, READERS[name]) for name, path in databases.items()}


class DashboardServer(ThreadingHTTPServer):
    allow_reuse_address = not isinstance(Path(), WindowsPath)

    def __init__(self, port, databases):
        self.databases = databases
        super().__init__((HOST, port), DashboardHandler)


class DashboardHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        route = self.path.split("?", 1)[0]
        if route == "/":
            self.respond("text/html; charset=utf-8", PAGE)
        elif route == "/api/data":
            self.respond("application/json", json.dumps(collect_data(self.server.databases)))
        else:
            self.send_error(404)

    def respond(self, content_type, content):
        body = content.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)


def port_number(value):
    if not (value.isascii() and value.isdigit()) or not 1 <= int(value) <= 65535:
        raise argparse.ArgumentTypeError(f"expected a port between 1 and 65535, got {value!r}")
    return int(value)


def build_parser():
    parser = argparse.ArgumentParser(
        description="Serve a local dashboard for the metrics, incidents and warehouse databases.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    for name, (flag, default) in DATABASES.items():
        parser.add_argument(
            flag, dest=name, type=Path, default=default, metavar="PATH",
            help=f"SQLite database for the {name} tab",
        )
    parser.add_argument(
        "--port", type=port_number, default=DEFAULT_PORT, help=f"port to listen on at {HOST}"
    )
    return parser


def main():
    parser = build_parser()
    options = vars(parser.parse_args())
    databases = {name: options[name].resolve() for name in DATABASES}
    try:
        server = DashboardServer(options["port"], databases)
    except OSError as error:
        parser.exit(1, f"Cannot listen on {HOST}:{options['port']}: {error}\n")
    with server:
        for name, path in databases.items():
            print(f"{name}: {path}{'' if path.is_file() else ' (not found)'}")
        print(f"Dashboard running at http://{HOST}:{options['port']} (Ctrl+C to stop)", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("Stopped")


if __name__ == "__main__":
    main()
