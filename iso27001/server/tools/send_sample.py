#!/usr/bin/env python3
"""Send made-up check results to a running server, to try the dashboard without Windows PCs.

    python tools/send_sample.py --url http://127.0.0.1:8080 --token <enrollment token> --count 12

The PCs, names and results are random sample data; delete them from the PC pages afterwards.
"""

from __future__ import annotations

import argparse
import json
import random
import urllib.request
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

CATALOG = Path(__file__).resolve().parent.parent.parent / "catalog" / "checks.json"
PEOPLE = ["김민준", "이서연", "박도윤", "최지우", "정하준", "강서윤", "조예준", "윤지민", "장시우", "임수아", "한지호", "오유나"]
DEPARTMENTS = ["영업팀", "경영지원팀", "개발팀", "디자인팀"]


def sample_inventory(randomizer: random.Random, index: int) -> dict:
    gigabyte = 2 ** 30
    disk = randomizer.choice([256, 512, 1024]) * gigabyte
    free = int(disk * randomizer.choice([0.05, 0.3, 0.5, 0.7]))
    booted = datetime.now(timezone.utc) - timedelta(days=randomizer.choice([0, 1, 3, 12, 45]))
    return {
        "cpuName": randomizer.choice(["Intel(R) Core(TM) i5-1340P", "Intel(R) Core(TM) i7-1360P", "AMD Ryzen 5 7530U"]),
        "cpuCores": 8, "cpuLogical": 16, "memoryBytes": randomizer.choice([8, 16, 32]) * gigabyte,
        "serialNumber": f"SAMPLE{index:05d}", "biosVersion": "1.0.0", "architecture": "AMD64",
        "osInstallDate": "2025-03-02T09:00:00+09:00", "lastBootTime": booted.isoformat(timespec="seconds"),
        "domain": "WORKGROUP", "partOfDomain": False, "hasBattery": True,
        "disks": [{"name": "C:", "sizeBytes": disk, "freeBytes": free}],
        "networkAdapters": [{"name": "Sample Wi-Fi Adapter", "mac": f"02:00:00:00:00:{index:02X}", "ipv4": f"192.0.2.{10 + index}"}],
        "gpus": ["Sample Graphics"],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default="http://127.0.0.1:8080")
    parser.add_argument("--token", required=True)
    parser.add_argument("--count", type=int, default=12)
    parser.add_argument("--seed", type=int, default=27001)
    arguments = parser.parse_args()

    catalog = json.loads(CATALOG.read_text(encoding="utf-8"))
    items = catalog["checks"] + catalog["questions"]
    randomizer = random.Random(arguments.seed)
    for index in range(arguments.count):
        care = randomizer.choice([0.97, 0.9, 0.8, 0.6])  # how well this PC is looked after
        results = []
        for item in items:
            roll = randomizer.random()
            status = "pass" if roll < care else "unknown" if roll > 0.97 else "fail"
            results.append({"id": item["id"], "status": status, "value": "sample"})
        document = {
            "schemaVersion": 1, "submissionId": str(uuid.UUID(int=randomizer.getrandbits(128))),
            "clientVersion": "sample", "catalogVersion": catalog["version"], "submittedAt": "",
            "device": {"deviceId": f"sample-{arguments.seed}-{index:03d}", "hostname": f"SAMPLE-PC-{index + 1:02d}",
                       "osCaption": "Microsoft Windows 11 Pro", "osVersion": "10.0.26100", "osBuild": 26100,
                       "manufacturer": "Sample", "model": "Notebook"},
            "person": {"employeeId": f"S{1001 + index}", "name": PEOPLE[index % len(PEOPLE)],
                       "department": randomizer.choice(DEPARTMENTS), "windowsUser": f"SAMPLE\\user{index + 1:02d}"},
            "inventory": sample_inventory(randomizer, index),
            "results": results,
        }
        request = urllib.request.Request(
            arguments.url.rstrip("/") + "/api/v1/submissions", data=json.dumps(document).encode("utf-8"),
            headers={"Content-Type": "application/json; charset=utf-8", "Authorization": "Bearer " + arguments.token},
        )
        with urllib.request.urlopen(request, timeout=15) as response:
            answer = json.loads(response.read())
        print(f'{document["device"]["hostname"]}: {answer["status"]} grade={answer["grade"]} score={answer["score"]}')


if __name__ == "__main__":
    main()
