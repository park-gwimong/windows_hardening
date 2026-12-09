"""Made-up check results for trying the pages without Windows PCs (demo mode and tools/send_sample.py)."""

from __future__ import annotations

import json
import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

PEOPLE = ["김민준", "이서연", "박도윤", "최지우", "정하준", "강서윤", "조예준", "윤지민", "장시우", "임수아", "한지호", "오유나"]
DEPARTMENTS = ["영업팀", "경영지원팀", "개발팀", "디자인팀"]
MODELS = [("LG Electronics", "16Z90R"), ("SAMSUNG ELECTRONICS CO., LTD.", "960XFG"), ("Dell Inc.", "Latitude 5440"),
          ("LENOVO", "ThinkPad T14 Gen 4")]
CPUS = ["Intel(R) Core(TM) i5-1340P", "Intel(R) Core(TM) i7-1360P", "AMD Ryzen 5 7530U"]
GIGABYTE = 2 ** 30


def _inventory(randomizer: random.Random, index: int, now: datetime) -> dict:
    disk = randomizer.choice([256, 512, 1024]) * GIGABYTE
    free = int(disk * randomizer.choice([0.05, 0.3, 0.5, 0.7]))
    booted = now - timedelta(days=randomizer.choice([0, 1, 3, 12, 45]), hours=randomizer.randint(1, 9))
    return {
        "cpuName": randomizer.choice(CPUS), "cpuCores": 8, "cpuLogical": 16,
        "memoryBytes": randomizer.choice([8, 16, 32]) * GIGABYTE,
        "serialNumber": f"SAMPLE{index:05d}", "biosVersion": "1.0.0", "architecture": "AMD64",
        "osInstallDate": "2025-03-02T09:00:00+09:00", "lastBootTime": booted.isoformat(timespec="seconds"),
        "domain": "WORKGROUP", "partOfDomain": False, "hasBattery": True,
        "disks": [{"name": "C:", "sizeBytes": disk, "freeBytes": free}],
        "networkAdapters": [{"name": "Sample Wi-Fi Adapter", "mac": f"02:00:00:00:00:{index:02X}",
                             "ipv4": f"192.0.2.{10 + index}"}],
        "gpus": ["Sample Graphics"],
    }


def sample_documents(catalog_path: Path, count: int = 12, seed: int = 27001, now: datetime | None = None) -> list[dict]:
    """Client documents for `count` invented PCs. The same seed always gives the same PCs and results."""
    now = now or datetime.now(timezone.utc)
    catalog = json.loads(Path(catalog_path).read_text(encoding="utf-8"))
    items = catalog["checks"] + catalog["questions"]
    randomizer = random.Random(seed)
    documents = []
    for index in range(count):
        care = randomizer.choice([1.0, 0.97, 0.9, 0.8, 0.6])  # how well this PC is looked after
        results = []
        for item in items:
            roll = randomizer.random()
            status = "pass" if roll < care else "unknown" if roll > 0.97 else "fail"
            results.append({"id": item["id"], "status": status, "value": "sample"})
        known = {result["id"]: result["status"] for result in results}
        for item in catalog.get("baseline", {}).get("items", []):
            sources = [known[source] for source in item.get("from", [])]
            roll = randomizer.random()
            if item["type"] == "manual":
                status = "unknown"
            elif sources:
                status = "fail" if "fail" in sources else "unknown" if "unknown" in sources else "pass"
            else:
                status = "pass" if roll < care else "unknown" if roll > 0.97 else "fail"
            results.append({"id": item["id"], "status": status, "value": "sample"})
        manufacturer, model = randomizer.choice(MODELS)
        documents.append({
            "schemaVersion": 1, "submissionId": str(uuid.UUID(int=randomizer.getrandbits(128))),
            "clientVersion": "sample", "catalogVersion": catalog["version"], "submittedAt": "",
            "device": {"deviceId": f"sample-{seed}-{index:03d}", "hostname": f"SAMPLE-PC-{index + 1:02d}",
                       "osCaption": "Microsoft Windows 11 Pro", "osVersion": "10.0.26100", "osBuild": 26100,
                       "manufacturer": manufacturer, "model": model},
            "person": {"employeeId": f"S{1001 + index}", "name": PEOPLE[index % len(PEOPLE)],
                       "department": randomizer.choice(DEPARTMENTS), "windowsUser": f"SAMPLE\\user{index + 1:02d}"},
            "inventory": _inventory(randomizer, index, now),
            "results": results,
        })
    return documents


def load_demo(app, count: int = 12, seed: int = 27001) -> int:
    """Fill an (empty) application with sample PCs, including an earlier check for most and one overdue PC."""
    now = datetime.now(timezone.utc)
    documents = sample_documents(app.catalog_path, count, seed, now)
    randomizer = random.Random(seed + 1)
    for index, document in enumerate(documents):
        overdue = index == count - 1          # last PC: only an old check, so it shows as not checked recently
        if index % 3 != 2 or overdue:
            # An earlier check with a few more problems, so the PC page has a history to show.
            earlier = json.loads(json.dumps(document))
            earlier["submissionId"] = str(uuid.UUID(int=randomizer.getrandbits(128)))
            for result in earlier["results"]:
                if result["status"] == "pass" and randomizer.random() < 0.15:
                    result["status"] = "fail"
            app.accept_submission(earlier, received_at=now - timedelta(days=randomizer.randint(35, 70)))
        if not overdue:
            app.accept_submission(document, received_at=now - timedelta(hours=randomizer.randint(1, 200)))
    return len(documents)
