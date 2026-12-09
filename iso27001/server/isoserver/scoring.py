"""Check catalog, payload validation and scoring.

The scoring rule mirrors Get-IsoScore in the Windows client; keep both in sync.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

SEVERITY_WEIGHT = {"high": 3, "medium": 2, "low": 1}
BASELINE_TYPES = ("auto", "question", "manual")
# Security level bands of the vulnerability checklist: (lowest score, label, badge kind).
BASELINE_LEVELS = ((90, "우수", "good"), (80, "양호", "good"), (70, "보통", "warn"), (60, "미흡", "warn"), (0, "취약", "risk"))
STATUSES = ("pass", "fail", "unknown")
MAX_RESULTS = 200

_SUBMISSION_ID = re.compile(r"^[0-9A-Fa-f-]{8,64}$")
_DEVICE_ID = re.compile(r"^[A-Za-z0-9._-]{4,80}$")
_CHECK_ID = re.compile(r"^[A-Z]{1,8}-[0-9]{1,3}$")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


class PayloadError(ValueError):
    """The submitted document is not acceptable."""


@dataclass(frozen=True)
class CatalogItem:
    id: str
    type: str
    control: str
    severity: str
    title: str
    why: str
    fix: str


@dataclass(frozen=True)
class BaselineItem:
    """One item of the vulnerability checklist (PC-xx / H-xx). `why` holds the judgment criteria."""
    id: str
    type: str
    area: str
    severity: str
    title: str
    why: str
    fix: str
    sources: tuple[str, ...] = ()


class Baseline:
    """The vulnerability checklist: a second standard scored on its own, next to the ISO items."""

    def __init__(self, data: dict):
        self.name = str(data.get("name", ""))
        self.description = str(data.get("description", ""))
        self.areas: list[str] = [str(area) for area in data.get("areas", [])]
        self.weights: dict[str, int] = {key: int(value) for key, value in dict(data.get("weights", {})).items()}
        self.items: dict[str, BaselineItem] = {}
        for entry in data.get("items", []):
            item = BaselineItem(
                id=entry["id"], type=entry.get("type", "auto"), area=entry["area"],
                severity=entry.get("severity", "medium"), title=entry["title"], why=entry.get("why", ""),
                fix=entry.get("fix", ""), sources=tuple(entry.get("from", ())),
            )
            if item.id in self.items:
                raise ValueError(f"baseline item {item.id} is defined twice")
            if item.area not in self.areas:
                raise ValueError(f"baseline item {item.id}: unknown area {item.area!r}")
            if item.severity not in self.weights:
                raise ValueError(f"baseline item {item.id}: bad severity {item.severity!r}")
            if item.type not in BASELINE_TYPES:
                raise ValueError(f"baseline item {item.id}: bad type {item.type!r}")
            self.items[item.id] = item

    def weight(self, check_id: str) -> int:
        return self.weights[self.items[check_id].severity]


class Catalog:
    def __init__(self, data: dict):
        self.version = str(data.get("version", ""))
        self.standard = str(data.get("standard", ""))
        self.params = dict(data.get("params", {}))
        self.controls: dict[str, str] = dict(data.get("controls", {}))
        self.items: dict[str, CatalogItem] = {}
        for entry in list(data.get("checks", [])) + list(data.get("questions", [])):
            severity = entry.get("severity", "medium")
            if severity not in SEVERITY_WEIGHT:
                raise ValueError(f"catalog item {entry.get('id')}: bad severity {severity!r}")
            item = CatalogItem(
                id=entry["id"], type=entry.get("type", "auto"), control=entry["control"],
                severity=severity, title=entry["title"], why=entry.get("why", ""), fix=entry.get("fix", ""),
            )
            if item.id in self.items:
                raise ValueError(f"catalog item {item.id} is defined twice")
            if item.control not in self.controls:
                raise ValueError(f"catalog item {item.id}: unknown control {item.control}")
            self.items[item.id] = item
        self.baseline = Baseline(dict(data.get("baseline", {})))
        for item in self.baseline.items.values():
            if item.id in self.items:
                raise ValueError(f"baseline item {item.id} reuses the id of a check")
            for source in item.sources:
                if source not in self.items:
                    raise ValueError(f"baseline item {item.id}: unknown source check {source}")

    @classmethod
    def load(cls, path: Path) -> "Catalog":
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    def severity(self, check_id: str) -> str:
        item = self.items.get(check_id)
        return item.severity if item else "medium"

    def title(self, check_id: str) -> str:
        item = self.items.get(check_id)
        return item.title if item else check_id


def _text(value, limit: int) -> str:
    if value is None:
        return ""
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        raise PayloadError("text field has the wrong type")
    return _CONTROL_CHARS.sub(" ", str(value)).strip()[:limit]


def _loose_text(value, limit: int) -> str:
    """Like _text, but a wrong type becomes an empty string. For optional descriptive data."""
    try:
        return _text(value, limit)
    except PayloadError:
        return ""


def _count(value, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    return int(value) if 0 <= value <= maximum else 0


def _entries(value, limit: int) -> list:
    # Windows PowerShell serializes a one-element list as a bare object in some cases.
    if isinstance(value, dict):
        value = [value]
    return value[:limit] if isinstance(value, list) else []


def normalize_inventory(raw) -> dict:
    """PC specification and state sent with a submission. Optional; unknown fields are dropped."""
    if not isinstance(raw, dict):
        return {}
    byte_limit = 2 ** 60
    return {
        "cpuName": _loose_text(raw.get("cpuName"), 120),
        "cpuCores": _count(raw.get("cpuCores"), 4096),
        "cpuLogical": _count(raw.get("cpuLogical"), 4096),
        "memoryBytes": _count(raw.get("memoryBytes"), byte_limit),
        "serialNumber": _loose_text(raw.get("serialNumber"), 80),
        "biosVersion": _loose_text(raw.get("biosVersion"), 80),
        "architecture": _loose_text(raw.get("architecture"), 20),
        "osInstallDate": _loose_text(raw.get("osInstallDate"), 40),
        "lastBootTime": _loose_text(raw.get("lastBootTime"), 40),
        "domain": _loose_text(raw.get("domain"), 100),
        "partOfDomain": raw.get("partOfDomain") is True,
        "hasBattery": raw.get("hasBattery") is True,
        "disks": [
            {"name": _loose_text(disk.get("name"), 20), "sizeBytes": _count(disk.get("sizeBytes"), byte_limit),
             "freeBytes": _count(disk.get("freeBytes"), byte_limit)}
            for disk in _entries(raw.get("disks"), 16) if isinstance(disk, dict)
        ],
        "networkAdapters": [
            {"name": _loose_text(adapter.get("name"), 120), "mac": _loose_text(adapter.get("mac"), 32),
             "ipv4": _loose_text(adapter.get("ipv4"), 64)}
            for adapter in _entries(raw.get("networkAdapters"), 16) if isinstance(adapter, dict)
        ],
        "gpus": [_loose_text(name, 120) for name in (raw.get("gpus") if isinstance(raw.get("gpus"), list)
                                                     else [raw.get("gpus")] if raw.get("gpus") else [])[:8]],
    }


def _section(payload: dict, name: str) -> dict:
    value = payload.get(name)
    if not isinstance(value, dict):
        raise PayloadError(f"{name} is missing")
    return value


def validate_payload(payload) -> dict:
    """Return a normalized copy of a client submission, or raise PayloadError."""
    if not isinstance(payload, dict):
        raise PayloadError("document must be a JSON object")
    if payload.get("schemaVersion") != 1:
        raise PayloadError("unsupported schemaVersion")

    submission_id = _text(payload.get("submissionId"), 64)
    if not _SUBMISSION_ID.match(submission_id):
        raise PayloadError("submissionId is invalid")

    device = _section(payload, "device")
    device_id = _text(device.get("deviceId"), 80)
    if not _DEVICE_ID.match(device_id):
        raise PayloadError("device.deviceId is invalid")
    os_build = device.get("osBuild", 0)
    if isinstance(os_build, bool) or not isinstance(os_build, int) or not 0 <= os_build < 10_000_000:
        os_build = 0

    person = payload.get("person") if isinstance(payload.get("person"), dict) else {}

    raw_results = payload.get("results")
    if not isinstance(raw_results, list) or not raw_results:
        raise PayloadError("results is missing")
    if len(raw_results) > MAX_RESULTS:
        raise PayloadError("too many results")
    results = []
    seen = set()
    for entry in raw_results:
        if not isinstance(entry, dict):
            raise PayloadError("result entry must be an object")
        check_id = _text(entry.get("id"), 16)
        status = entry.get("status")
        if not _CHECK_ID.match(check_id):
            raise PayloadError("result id is invalid")
        if status not in STATUSES:
            raise PayloadError(f"result {check_id}: status is invalid")
        if check_id in seen:
            raise PayloadError(f"result {check_id} appears twice")
        seen.add(check_id)
        results.append({"id": check_id, "status": status, "value": _text(entry.get("value"), 1000)})

    return {
        "submission_id": submission_id.lower(),
        "device_id": device_id,
        "submitted_at": _text(payload.get("submittedAt"), 40),
        "client_version": _text(payload.get("clientVersion"), 20),
        "catalog_version": _text(payload.get("catalogVersion"), 20),
        "hostname": _text(device.get("hostname"), 100),
        "os_caption": _text(device.get("osCaption"), 120),
        "os_version": _text(device.get("osVersion"), 40),
        "os_build": os_build,
        "manufacturer": _text(device.get("manufacturer"), 80),
        "model": _text(device.get("model"), 80),
        "employee_id": _text(person.get("employeeId"), 32),
        "person_name": _text(person.get("name"), 80),
        "department": _text(person.get("department"), 80),
        "windows_user": _text(person.get("windowsUser"), 120),
        "inventory": normalize_inventory(payload.get("inventory")),
        "results": results,
    }


def score_results(results: list[dict], catalog: Catalog) -> dict:
    """Weighted score over pass/fail results; unknown results are excluded.

    Results of the vulnerability checklist are scored separately (score_baseline) and skipped here.
    Grade: risk = any high-severity failure or score below 60, warn = any other failure
    (or nothing could be evaluated), good = no failure.
    """
    earned = possible = passed = failed = unknown = 0
    high_fail = False
    for result in results:
        if result["id"] in catalog.baseline.items:
            continue
        severity = catalog.severity(result["id"])
        weight = SEVERITY_WEIGHT[severity]
        if result["status"] == "pass":
            passed += 1
            earned += weight
            possible += weight
        elif result["status"] == "fail":
            failed += 1
            possible += weight
            high_fail = high_fail or severity == "high"
        else:
            unknown += 1
    score = round(100.0 * earned / possible) if possible else 0
    if not possible:
        grade = "warn"
    elif high_fail or score < 60:
        grade = "risk"
    elif failed:
        grade = "warn"
    else:
        grade = "good"
    return {"score": score, "grade": grade, "pass_count": passed, "fail_count": failed, "unknown_count": unknown}


def _level(earned: int, possible: int) -> int | None:
    return round(100.0 * earned / possible) if possible else None


def baseline_level(score: int | None) -> tuple[str, str]:
    """(label, badge kind) of a security level; ("-", "none") when nothing could be evaluated."""
    if score is None:
        return "-", "none"
    return next((label, kind) for minimum, label, kind in BASELINE_LEVELS if score >= minimum)


def score_baseline(statuses: dict[str, str], baseline: Baseline) -> dict:
    """Security level of one PC against the vulnerability checklist.

    level = sum(weight of passed items) / sum(weight of passed and failed items) x 100, overall and per area.
    Items that could not be decided (unknown) or were not reported are left out, like N/A in the checklist.
    `score` is None when the PC reported no checklist result that could be evaluated.
    """
    earned = possible = passed = failed = unknown = 0
    areas = {area: [0, 0] for area in baseline.areas}
    for item in baseline.items.values():
        status = statuses.get(item.id)
        if status not in ("pass", "fail"):
            unknown += status == "unknown"
            continue
        weight = baseline.weights[item.severity]
        possible += weight
        areas[item.area][1] += weight
        if status == "pass":
            passed += 1
            earned += weight
            areas[item.area][0] += weight
        else:
            failed += 1
    return {
        "score": _level(earned, possible),
        "areas": {area: _level(*figures) for area, figures in areas.items()},
        "pass_count": passed, "fail_count": failed, "unknown_count": unknown,
        "reported": bool(passed or failed or unknown),
    }
