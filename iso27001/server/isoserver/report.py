"""Aggregation of the latest result of every PC into the figures the pages and exports show."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from .db import Database
from .scoring import SEVERITY_WEIGHT, Catalog

STALE_DAYS = 30
LONG_UPTIME_DAYS = 30
LOW_DISK_PERCENT = 10
GRADES = ("good", "warn", "risk")


def parse_time(text: str) -> datetime | None:
    try:
        value = datetime.fromisoformat(text)
    except (TypeError, ValueError):
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def rate(passed: int, failed: int) -> int | None:
    """Compliance percentage over the results that could be evaluated."""
    total = passed + failed
    return round(100.0 * passed / total) if total else None


def describe_inventory(inventory_json: str, now: datetime) -> dict:
    """Stored PC specification plus the figures and warnings derived from it."""
    try:
        inventory = json.loads(inventory_json or "{}")
    except ValueError:
        inventory = {}
    if not isinstance(inventory, dict):
        inventory = {}
    disks = [disk for disk in inventory.get("disks", []) if disk.get("sizeBytes")]
    for disk in disks:
        disk["freePercent"] = round(100.0 * disk["freeBytes"] / disk["sizeBytes"])
    booted = parse_time(inventory.get("lastBootTime", ""))
    uptime_days = max(0, (now - booted).days) if booted else None
    inventory.update({
        "available": bool(inventory.get("cpuName") or inventory.get("memoryBytes") or disks),
        "disks": disks,
        "diskSizeBytes": sum(disk["sizeBytes"] for disk in disks),
        "diskFreeBytes": sum(disk["freeBytes"] for disk in disks),
        "uptimeDays": uptime_days,
        "lowDisk": any(disk["freePercent"] < LOW_DISK_PERCENT for disk in disks),
        "longUptime": uptime_days is not None and uptime_days > LONG_UPTIME_DAYS,
    })
    return inventory


def control_sort_key(control: str):
    return [int(part) if part.isdigit() else part for part in control.replace("A.", "").split(".")]


def build_overview(database: Database, catalog: Catalog, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    devices = [dict(row) for row in database.latest_submissions()]
    by_device = {device["device_id"]: device for device in devices}
    for device in devices:
        received = parse_time(device["received_at"])
        device["stale"] = received is None or now - received > timedelta(days=STALE_DAYS)
        device["results"] = {}
        device["inventory"] = describe_inventory(device.get("inventory_json", ""), now)

    checks: dict[str, dict] = {}
    for item in catalog.items.values():
        checks[item.id] = {"id": item.id, "item": item, "pass": 0, "fail": 0, "unknown": 0, "failed_devices": []}
    for row in database.latest_results():
        device = by_device[row["device_id"]]
        device["results"][row["check_id"]] = {"status": row["status"], "value": row["value"]}
        entry = checks.setdefault(
            row["check_id"],
            {"id": row["check_id"], "item": None, "pass": 0, "fail": 0, "unknown": 0, "failed_devices": []},
        )
        entry[row["status"]] += 1
        if row["status"] == "fail":
            entry["failed_devices"].append(device)
    for entry in checks.values():
        entry["rate"] = rate(entry["pass"], entry["fail"])
        entry["severity"] = entry["item"].severity if entry["item"] else "medium"

    controls: dict[str, dict] = {}
    for entry in checks.values():
        if entry["item"] is None:
            continue
        control = controls.setdefault(
            entry["item"].control,
            {"id": entry["item"].control, "name": catalog.controls[entry["item"].control],
             "pass": 0, "fail": 0, "unknown": 0, "checks": []},
        )
        for status in ("pass", "fail", "unknown"):
            control[status] += entry[status]
        control["checks"].append(entry)
    for control in controls.values():
        control["rate"] = rate(control["pass"], control["fail"])

    departments: dict[str, dict] = {}
    for device in devices:
        name = device["department"] or "(미입력)"
        department = departments.setdefault(name, {"name": name, "count": 0, "score_sum": 0, "good": 0, "warn": 0, "risk": 0})
        department["count"] += 1
        department["score_sum"] += device["score"]
        department[device["grade"]] += 1
    for department in departments.values():
        department["average"] = round(department["score_sum"] / department["count"])

    grade_counts = {grade: sum(1 for device in devices if device["grade"] == grade) for grade in GRADES}
    # Priority: what hurts most first - severity, then how many PCs are affected.
    priorities = sorted(
        (entry for entry in checks.values() if entry["fail"]),
        key=lambda entry: (-SEVERITY_WEIGHT[entry["severity"]], -entry["fail"], entry["id"]),
    )
    return {
        "generated_at": now,
        "devices": devices,
        "device_count": len(devices),
        "grade_counts": grade_counts,
        "average_score": round(sum(device["score"] for device in devices) / len(devices)) if devices else None,
        "stale_count": sum(1 for device in devices if device["stale"]),
        "low_disk_count": sum(1 for device in devices if device["inventory"]["lowDisk"]),
        "long_uptime_count": sum(1 for device in devices if device["inventory"]["longUptime"]),
        "checks": checks,
        "controls": sorted(controls.values(), key=lambda control: control_sort_key(control["id"])),
        "departments": sorted(departments.values(), key=lambda department: department["name"]),
        "priorities": priorities,
        "overall_rate": rate(sum(e["pass"] for e in checks.values()), sum(e["fail"] for e in checks.values())),
    }
