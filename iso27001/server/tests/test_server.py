"""End-to-end and unit tests for the collection server. Run: python -m unittest discover -s tests"""

import csv
import http.client
import io
import json
import re
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

SERVER_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SERVER_DIR))

from isoserver import config as config_module  # noqa: E402
from isoserver.app import Application, create_server, csv_cell  # noqa: E402
from isoserver.db import Database  # noqa: E402
from isoserver.report import build_overview  # noqa: E402
from isoserver.scoring import (Catalog, PayloadError, baseline_level, normalize_inventory, score_baseline,  # noqa: E402
                               score_results, validate_payload)

CATALOG_PATH = SERVER_DIR.parent / "catalog" / "checks.json"
CLIENT_DIR = SERVER_DIR.parent / "client"
CATALOG = Catalog.load(CATALOG_PATH)


GIGABYTE = 2 ** 30


def inventory(free_gigabytes=200, booted_days_ago=2):
    booted = datetime.now(timezone.utc) - timedelta(days=booted_days_ago)
    return {
        "cpuName": "Intel(R) Core(TM) i7-1360P", "cpuCores": 12, "cpuLogical": 16, "memoryBytes": 16 * GIGABYTE,
        "serialNumber": "SN-0001", "biosVersion": "1.2.3", "architecture": "AMD64",
        "osInstallDate": "2025-03-02T09:00:00+09:00", "lastBootTime": booted.isoformat(timespec="seconds"),
        "domain": "WORKGROUP", "partOfDomain": False, "hasBattery": True,
        "disks": [{"name": "C:", "sizeBytes": 500 * GIGABYTE, "freeBytes": free_gigabytes * GIGABYTE}],
        "networkAdapters": [{"name": "Wi-Fi", "mac": "02:00:00:00:00:01", "ipv4": "192.0.2.10"}],
        "gpus": ["Intel Iris Xe"],
    }


def payload(device="a1b2c3d4e5f6", submission="11111111-2222-3333-4444-555555555555", fail=(), unknown=(),
            name="홍길동", department="영업팀", hostname="PC-01", employee="E1001", specs=None, baseline=True):
    """A client document. `baseline=False` imitates a client from before the vulnerability checklist."""
    results = []
    for check_id in list(CATALOG.items) + (list(CATALOG.baseline.items) if baseline else []):
        status = "fail" if check_id in fail else "unknown" if check_id in unknown else "pass"
        results.append({"id": check_id, "status": status, "value": f"{check_id}=x"})
    return {
        "schemaVersion": 1, "submissionId": submission, "clientVersion": "1.0.0", "catalogVersion": CATALOG.version,
        "submittedAt": "2026-12-06T10:00:00+09:00",
        "device": {"deviceId": device, "hostname": hostname, "osCaption": "Microsoft Windows 11 Pro",
                   "osVersion": "10.0.26100", "osBuild": 26100, "manufacturer": "LG", "model": "gram"},
        "person": {"employeeId": employee, "name": name, "department": department, "windowsUser": "CORP\\hong"},
        "inventory": inventory() if specs is None else specs,
        "results": results,
    }


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class CatalogTests(unittest.TestCase):
    def test_catalog_is_consistent(self):
        self.assertGreaterEqual(len(CATALOG.items), 20)
        for item in CATALOG.items.values():
            self.assertIn(item.control, CATALOG.controls)
            self.assertIn(item.type, ("auto", "question"))
            self.assertTrue(item.title and item.why and item.fix, item.id)
        # every listed control is covered by at least one check
        self.assertEqual({item.control for item in CATALOG.items.values()}, set(CATALOG.controls))

    def test_client_strings_and_scripts(self):
        strings = json.loads((CLIENT_DIR / "strings.ko.json").read_text(encoding="utf-8"))
        script_text = (CLIENT_DIR / "Iso27001Check.ps1").read_text() + (CLIENT_DIR / "Iso27001Check.Core.psm1").read_text()
        used = set(re.findall(r"Strings\.([A-Za-z]+)", script_text))
        self.assertTrue(used)
        self.assertEqual(used - set(strings), set(), "string keys used by the client but missing from strings.ko.json")
        # Windows PowerShell 5.1 misreads non-ASCII script files without a BOM; scripts must stay ASCII.
        for name in ("Iso27001Check.ps1", "Iso27001Check.Core.psm1", "Start-Check.cmd"):
            (CLIENT_DIR / name).read_bytes().decode("ascii")
        # the WPF layout is well-formed and names exactly the elements the script looks up
        from xml.etree import ElementTree
        root = ElementTree.fromstring((CLIENT_DIR / "MainWindow.xaml").read_text(encoding="utf-8"))
        self.assertTrue(root.tag.endswith("}Window"))
        x_name = "{http://schemas.microsoft.com/winfx/2006/xaml}Name"
        named = {element.get(x_name) for element in root.iter() if element.get(x_name)} - {"Chrome"}
        listing = re.search(r"ForEach \(\$ControlName in @\((.*?)\)\) \{", script_text, re.S).group(1)
        looked_up = set(re.findall(r"'([A-Za-z]+)'", listing))
        self.assertEqual(named, looked_up)
        self.assertEqual(set(re.findall(r"Ui\.([A-Z][A-Za-z]+)", script_text)) - {"Window", "Radios", "ContainsKey"} - looked_up, set())
        styles = {element.get("{http://schemas.microsoft.com/winfx/2006/xaml}Key") for element in root.iter()}
        self.assertEqual(set(re.findall(r"StaticResource (\w+)", (CLIENT_DIR / "MainWindow.xaml").read_text(encoding="utf-8"))) - styles, set())
        # every automatic check in the catalog is produced by the client evaluation
        for item in CATALOG.items.values():
            if item.type == "auto":
                self.assertIn(f"'{item.id}'", script_text, item.id)
        for key in CATALOG.params:
            self.assertIn(f"Params.{key}", script_text, key)


class BaselineTests(unittest.TestCase):
    """The vulnerability checklist (PC-xx / H-xx). Keep the score cases identical to the Pester tests."""

    EXAMPLE_FAILS = ("PC-02", "PC-03", "PC-18", "PC-12", "PC-14")

    def test_checklist_is_complete_and_consistent(self):
        baseline = CATALOG.baseline
        expected = [f"PC-{number:02d}" for number in range(1, 20)] + [f"H-{number:02d}" for number in range(1, 10)]
        self.assertEqual(sorted(baseline.items), sorted(expected))
        self.assertEqual(baseline.weights, {"high": 10, "medium": 8, "low": 6})
        self.assertEqual(sum(baseline.weight(check_id) for check_id in baseline.items), 268)
        self.assertEqual({item.area for item in baseline.items.values()}, set(baseline.areas))
        raw = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))["baseline"]
        for entry in raw["items"]:
            self.assertTrue(entry["title"] and entry["why"] and entry["fix"], entry["id"])
            self.assertEqual(bool(entry.get("question")), entry["type"] == "question", entry["id"])
        script_text = (CLIENT_DIR / "Iso27001Check.Core.psm1").read_text()
        for item in baseline.items.values():
            # every automatic item is either derived from ISO checks or evaluated by the client itself
            if item.type == "auto" and not item.sources:
                self.assertIn(f"$Own['{item.id}']", script_text, item.id)
        for key in raw["params"]:
            self.assertIn(f"Limits.{key}", script_text, key)

    def test_rejects_a_broken_checklist(self):
        raw = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
        for change in ({"area": "없는 영역"}, {"severity": "critical"}, {"type": "guess"}, {"from": ["NOPE-01"]},
                       {"id": "AV-01"}):
            data = json.loads(json.dumps(raw))
            data["baseline"]["items"][0].update(change)
            with self.assertRaises(ValueError, msg=str(change)):
                Catalog(data)

    def test_security_level_matches_the_source_checklist(self):
        statuses = {check_id: "fail" if check_id in self.EXAMPLE_FAILS else "pass" for check_id in CATALOG.baseline.items}
        summary = score_baseline(statuses, CATALOG.baseline)
        self.assertEqual(summary["score"], 83)            # 222 of 268 points
        self.assertEqual((summary["pass_count"], summary["fail_count"], summary["unknown_count"]), (23, 5, 0))
        self.assertEqual(summary["areas"], {"계정 관리": 64, "서비스 관리": 69, "패치 관리": 100, "보안 관리": 71,
                                            "해킹 방지": 100})
        statuses["PC-02"] = "unknown"
        summary = score_baseline(statuses, CATALOG.baseline)
        self.assertEqual((summary["score"], summary["unknown_count"]), (86, 1))   # 222 of 258: unknown is left out

    def test_nothing_reported_has_no_level(self):
        summary = score_baseline({}, CATALOG.baseline)
        self.assertIsNone(summary["score"])
        self.assertFalse(summary["reported"])
        summary = score_baseline({"H-04": "unknown"}, CATALOG.baseline)
        self.assertIsNone(summary["score"])
        self.assertTrue(summary["reported"])
        self.assertEqual([baseline_level(score)[0] for score in (None, 59, 60, 70, 80, 90, 100)],
                         ["-", "취약", "미흡", "보통", "양호", "우수", "우수"])

    def test_results_from_an_older_client_have_no_checklist_level(self):
        from isoserver import views
        with tempfile.TemporaryDirectory() as directory:
            config, _ = config_module.load_or_create(Path(directory))
            app = Application(config, Database(Path(directory) / "results.sqlite3"), CATALOG, catalog_path=CATALOG_PATH,
                              client_dir=CLIENT_DIR)
            app.accept_submission(payload(baseline=False))
            overview = build_overview(app.database, CATALOG)
            device = overview["devices"][0]
            self.assertIsNone(device["baseline"]["score"])
            self.assertEqual((overview["baseline"]["device_count"], overview["baseline"]["average"]), (0, None))
            self.assertIn("결과가 아직 없습니다", views.baseline_page(overview, CATALOG, "csrf"))
            history = app.database.device_history(device["device_id"])
            self.assertIn("최신 점검 프로그램으로 다시 점검", views.device_page(device, device["results"], history, CATALOG, "csrf"))
            self.assertIn("점검한 PC가 아직 없습니다", views.report_page(overview, CATALOG, "csrf"))

    def test_checklist_results_do_not_change_the_iso_score(self):
        document = validate_payload(payload(fail=("PC-03", "H-01"), unknown=("H-04",)))
        summary = score_results(document["results"], CATALOG)
        self.assertEqual((summary["score"], summary["grade"], summary["fail_count"], summary["unknown_count"]),
                         (100, "good", 0, 0))
        self.assertEqual(summary["pass_count"], len(CATALOG.items))


class ScoringTests(unittest.TestCase):
    def test_all_pass_is_good(self):
        summary = score_results(validate_payload(payload())["results"], CATALOG)
        self.assertEqual((summary["score"], summary["grade"], summary["fail_count"]), (100, "good", 0))

    def test_high_failure_is_risk_even_with_high_score(self):
        summary = score_results(validate_payload(payload(fail=("AV-01",)))["results"], CATALOG)
        self.assertEqual(summary["grade"], "risk")
        self.assertGreater(summary["score"], 90)

    def test_low_failure_is_warn(self):
        summary = score_results(validate_payload(payload(fail=("USB-01",)))["results"], CATALOG)
        self.assertEqual(summary["grade"], "warn")

    def test_unknown_is_excluded_from_score(self):
        summary = score_results(validate_payload(payload(unknown=("AV-01", "ENC-01")))["results"], CATALOG)
        self.assertEqual((summary["score"], summary["grade"], summary["unknown_count"]), (100, "good", 2))

    def test_nothing_evaluable_is_warn(self):
        self.assertEqual(score_results([{"id": "AV-01", "status": "unknown", "value": ""}], CATALOG)["grade"], "warn")

    def test_weighted_score(self):
        # high(3) pass + medium(2) fail -> 60
        results = [{"id": "AV-01", "status": "pass", "value": ""}, {"id": "AV-02", "status": "fail", "value": ""}]
        self.assertEqual(score_results(results, CATALOG), {"score": 60, "grade": "warn", "pass_count": 1,
                                                           "fail_count": 1, "unknown_count": 0})


class ValidationTests(unittest.TestCase):
    def assert_rejected(self, document):
        with self.assertRaises(PayloadError):
            validate_payload(document)

    def test_rejects_bad_documents(self):
        self.assert_rejected([])
        self.assert_rejected({**payload(), "schemaVersion": 2})
        self.assert_rejected({**payload(), "submissionId": "x"})
        self.assert_rejected({**payload(), "device": {"deviceId": "../../etc"}})
        self.assert_rejected({**payload(), "results": []})
        self.assert_rejected({**payload(), "results": [{"id": "AV-01", "status": "maybe"}]})
        self.assert_rejected({**payload(), "results": [{"id": "<script>", "status": "pass"}]})
        self.assert_rejected({**payload(), "results": [{"id": "AV-01", "status": "pass"}] * 2})
        self.assert_rejected({**payload(), "results": [{"id": f"X-{i}", "status": "pass"} for i in range(201)]})
        self.assert_rejected({**payload(), "person": {"name": ["x"]}})

    def test_normalizes_text(self):
        document = payload(name="  홍\x00길동\n" + "가" * 200)
        record = validate_payload(document)
        self.assertEqual(len(record["person_name"]), 80)
        self.assertNotIn("\x00", record["person_name"])
        self.assertEqual(record["os_build"], 26100)

    def test_employee_id_and_inventory(self):
        record = validate_payload(payload(employee="E1001"))
        self.assertEqual(record["employee_id"], "E1001")
        self.assertEqual(record["inventory"]["disks"][0]["sizeBytes"], 500 * GIGABYTE)
        self.assertEqual(record["inventory"]["networkAdapters"][0]["mac"], "02:00:00:00:00:01")
        # older clients send no inventory; hostile or malformed inventory is reduced to safe values
        document = payload()
        del document["inventory"]
        self.assertEqual(validate_payload(document)["inventory"], {})
        messy = normalize_inventory({"cpuName": ["x"], "memoryBytes": -5, "cpuCores": True, "partOfDomain": "yes",
                                     "disks": {"name": "C:", "sizeBytes": 10, "freeBytes": "many"},
                                     "networkAdapters": ["x", {"name": "a" * 500}], "gpus": "One GPU", "extra": "dropped"})
        self.assertEqual((messy["cpuName"], messy["memoryBytes"], messy["cpuCores"], messy["partOfDomain"]), ("", 0, 0, False))
        self.assertEqual(messy["disks"], [{"name": "C:", "sizeBytes": 10, "freeBytes": 0}])
        self.assertEqual(len(messy["networkAdapters"][0]["name"]), 120)
        self.assertEqual(messy["gpus"], ["One GPU"])
        self.assertNotIn("extra", messy)

    def test_old_database_is_upgraded(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "old.sqlite3"
            connection = sqlite3.connect(path)
            connection.execute("CREATE TABLE submissions (id INTEGER PRIMARY KEY AUTOINCREMENT, submission_id TEXT NOT NULL "
                               "UNIQUE, device_id TEXT NOT NULL, received_at TEXT NOT NULL, submitted_at TEXT NOT NULL DEFAULT '', "
                               "hostname TEXT NOT NULL DEFAULT '', person_name TEXT NOT NULL DEFAULT '', department TEXT NOT NULL "
                               "DEFAULT '', windows_user TEXT NOT NULL DEFAULT '', os_caption TEXT NOT NULL DEFAULT '', os_version "
                               "TEXT NOT NULL DEFAULT '', os_build INTEGER NOT NULL DEFAULT 0, manufacturer TEXT NOT NULL DEFAULT '', "
                               "model TEXT NOT NULL DEFAULT '', client_version TEXT NOT NULL DEFAULT '', catalog_version TEXT NOT "
                               "NULL DEFAULT '', score INTEGER NOT NULL, grade TEXT NOT NULL, pass_count INTEGER NOT NULL, "
                               "fail_count INTEGER NOT NULL, unknown_count INTEGER NOT NULL)")
            connection.execute("INSERT INTO submissions (submission_id, device_id, received_at, score, grade, pass_count, "
                               "fail_count, unknown_count) VALUES ('old-1', 'old-device', '2026-12-01T00:00:00+00:00', 90, 'warn', 9, 1, 0)")
            connection.commit()
            connection.close()
            overview = build_overview(Database(path), CATALOG)
            self.assertEqual(overview["devices"][0]["employee_id"], "")
            self.assertFalse(overview["devices"][0]["inventory"]["available"])

    def test_csv_formula_guard(self):
        self.assertEqual(csv_cell("=cmd|' /C calc'!A0"), "'=cmd|' /C calc'!A0")
        self.assertEqual(csv_cell("PC-01"), "PC-01")
        self.assertEqual(csv_cell(None), "")


class DemoTests(unittest.TestCase):
    def test_demo_mode_fills_a_throwaway_server(self):
        from isoserver import views
        from isoserver.sample import load_demo, sample_documents
        documents = sample_documents(CATALOG_PATH, 12)
        again = sample_documents(CATALOG_PATH, 12)
        self.assertEqual([d["results"] for d in documents], [d["results"] for d in again])  # same seed, same PCs
        self.assertEqual([d["submissionId"] for d in documents], [d["submissionId"] for d in again])
        for document in documents:
            validate_payload(document)  # sample data must be acceptable to the real collection path
        with tempfile.TemporaryDirectory() as directory:
            data_dir = Path(directory)
            config, password = config_module.load_or_create(data_dir)
            app = Application(config, Database(data_dir / "results.sqlite3"), CATALOG, catalog_path=CATALOG_PATH,
                              client_dir=CLIENT_DIR, demo=True)
            self.assertEqual(load_demo(app, 12), 12)
            overview = build_overview(app.database, CATALOG)
            self.assertEqual(overview["device_count"], 12)
            self.assertEqual(overview["stale_count"], 1)
            self.assertEqual(sum(overview["grade_counts"].values()), 12)
            self.assertTrue(all(overview["grade_counts"][grade] for grade in ("good", "risk")), overview["grade_counts"])
            self.assertGreater(len(app.database.device_history("sample-27001-000")), 1)
            server = create_server(app, "127.0.0.1", 0)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                base = "http://127.0.0.1:%d" % server.server_address[1]
                opener = urllib.request.build_opener(NoRedirect)
                try:
                    opener.open(urllib.request.Request(base + "/login", data=f"user=admin&password={password}".encode()))
                except urllib.error.HTTPError as error:
                    cookie = error.headers["Set-Cookie"].split(";")[0]
                for path in ("/", "/inventory", "/report", "/login"):
                    request = urllib.request.Request(base + path, headers={"Cookie": cookie})
                    text = urllib.request.urlopen(request, timeout=10).read().decode("utf-8")
                    self.assertEqual(text.count(views.DEMO_NOTICE), 1, path)
            finally:
                server.shutdown()
                server.server_close()

    def test_normal_mode_has_no_demo_notice(self):
        from isoserver import views
        with tempfile.TemporaryDirectory() as directory:
            overview = build_overview(Database(Path(directory) / "empty.sqlite3"), CATALOG)
            self.assertNotIn("demo-notice", views.dashboard_page(overview, ""))


class PasswordTests(unittest.TestCase):
    def test_hash_roundtrip(self):
        stored = config_module.hash_password("correct horse")
        self.assertTrue(config_module.verify_password("correct horse", stored))
        self.assertFalse(config_module.verify_password("wrong", stored))
        self.assertFalse(config_module.verify_password("x", "garbage"))
        self.assertNotIn("correct horse", stored)


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        data_dir = Path(cls.directory.name)
        cls.config, cls.password = config_module.load_or_create(data_dir)
        cls.database = Database(data_dir / "results.sqlite3")
        cls.app = Application(cls.config, cls.database, CATALOG, catalog_path=CATALOG_PATH, client_dir=CLIENT_DIR)
        cls.server = create_server(cls.app, "127.0.0.1", 0)
        cls.base = "http://127.0.0.1:%d" % cls.server.server_address[1]
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.directory.cleanup()

    def request(self, path, *, method="GET", body=None, headers=None, cookie=""):
        request = urllib.request.Request(self.base + path, data=body, method=method, headers=headers or {})
        if cookie:
            request.add_header("Cookie", cookie)
        opener = urllib.request.build_opener(NoRedirect)
        try:
            with opener.open(request, timeout=10) as response:
                return response.status, response.headers, response.read()
        except urllib.error.HTTPError as error:
            return error.code, error.headers, error.read()

    def submit(self, document, token=None, raw=None):
        body = raw if raw is not None else json.dumps(document).encode("utf-8")
        headers = {"Content-Type": "application/json; charset=utf-8",
                   "Authorization": "Bearer " + (self.config.enrollment_token if token is None else token)}
        status, _, data = self.request("/api/v1/submissions", method="POST", body=body, headers=headers)
        return status, json.loads(data)

    def login(self):
        body = f"user=admin&password={self.password}".encode()
        status, headers, _ = self.request("/login", method="POST", body=body)
        self.assertEqual(status, 303)
        cookie = headers["Set-Cookie"].split(";")[0]
        self.assertIn("HttpOnly", headers["Set-Cookie"])
        self.assertIn("SameSite=Strict", headers["Set-Cookie"])
        return cookie

    def page(self, path, cookie):
        status, headers, data = self.request(path, cookie=cookie)
        return status, headers, data.decode("utf-8-sig")

    def test_01_health_and_security_headers(self):
        status, headers, data = self.request("/api/v1/health")
        self.assertEqual((status, json.loads(data)["status"]), (200, "ok"))
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")

    def test_02_submission_requires_token(self):
        self.assertEqual(self.submit(payload(), token="wrong")[0], 401)
        self.assertEqual(self.submit(payload(), token="")[0], 401)
        self.assertEqual(self.request("/api/v1/submissions")[0], 405)

    def test_03_submission_validation(self):
        self.assertEqual(self.submit(None, raw=b"not json")[0], 400)
        self.assertEqual(self.submit({"schemaVersion": 1})[0], 400)
        # An oversized body is refused from its declared length, before any of it is read.
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=10)
        connection.putrequest("POST", "/api/v1/submissions")
        connection.putheader("Authorization", "Bearer " + self.config.enrollment_token)
        connection.putheader("Content-Length", str(1024 * 1024 + 1))
        connection.endheaders()
        self.assertEqual(connection.getresponse().status, 413)
        connection.close()

    def test_04_submission_accept_duplicate_and_bom(self):
        status, document = self.submit(payload(fail=("AV-01", "Q-03")))
        self.assertEqual((status, document["status"], document["grade"]), (201, "accepted", "risk"))
        status, document = self.submit(payload(fail=("AV-01", "Q-03")))
        self.assertEqual((status, document["status"]), (200, "duplicate"))
        # second PC, sent with a byte order mark, hostile text in user-supplied fields
        hostile = payload(device="ffff0000aaaa", submission="aaaaaaaa-0000-0000-0000-000000000001",
                          fail=("USB-01", "PC-03", "PC-18"), unknown=("H-04",),
                          name="<script>alert(1)</script>", department="=HYPERLINK(\"x\")", hostname="PC-<b>02</b>",
                          employee="E2002", specs={**inventory(free_gigabytes=20, booted_days_ago=40),
                                                   "serialNumber": "<i>SN</i>", "cpuName": "=1+1"})
        status, document = self.submit(None, raw=b"\xef\xbb\xbf" + json.dumps(hostile).encode("utf-8"))
        self.assertEqual((status, document["grade"]), (201, "warn"))
        # the first PC is checked again and now passes everything: only the latest result counts
        status, document = self.submit(payload(submission="aaaaaaaa-0000-0000-0000-000000000002"))
        self.assertEqual((status, document["grade"], document["score"]), (201, "good", 100))

    def test_05_pages_require_login(self):
        for path in ("/", "/devices", "/inventory", "/checks", "/report", "/setup", "/setup/client.zip",
                     "/export/results.csv", "/export/inventory.csv", "/baseline", "/baseline/PC-03", "/export/baseline.csv"):
            status, headers, _ = self.request(path)
            self.assertEqual((status, headers["Location"]), (303, "/login"), path)
        self.assertEqual(self.request("/login", method="POST", body=b"user=admin&password=nope")[0], 401)

    def test_06_dashboard_and_report(self):
        cookie = self.login()
        overview = build_overview(self.database, CATALOG)
        self.assertEqual(overview["device_count"], 2)
        self.assertEqual(overview["grade_counts"], {"good": 1, "warn": 1, "risk": 0})
        self.assertEqual(overview["checks"]["USB-01"]["fail"], 1)
        self.assertEqual(overview["checks"]["AV-01"]["fail"], 0)
        self.assertEqual([entry["id"] for entry in overview["priorities"]], ["USB-01"])

        for path in ("/", "/devices", "/devices?grade=warn", "/inventory", "/checks", "/checks/USB-01", "/report", "/setup",
                     "/devices/ffff0000aaaa", "/devices/a1b2c3d4e5f6", "/baseline", "/baseline/PC-03"):
            status, _, text = self.page(path, cookie)
            self.assertEqual(status, 200, path)
            self.assertNotIn("<script>", text, path)
            self.assertNotIn("<b>02</b>", text, path)
            self.assertNotIn("<i>SN</i>", text, path)
        status, _, text = self.page("/report", cookie)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", text)
        self.assertIn("A.7.10", text)
        self.assertIn("총 <strong>2대</strong>", text)
        self.assertEqual((overview["low_disk_count"], overview["long_uptime_count"]), (1, 1))
        _, _, text = self.page("/inventory", cookie)
        for expected in ("E1001", "E2002", "SN-0001", "16.0 GB", "200.0 GB / 500.0 GB", "디스크 부족", "40일째 미재부팅"):
            self.assertIn(expected, text)
        _, _, text = self.page("/devices/a1b2c3d4e5f6", cookie)
        for expected in ("E1001", "Intel(R) Core(TM) i7-1360P (12코어 / 16스레드)", "02:00:00:00:00:01", "192.0.2.10", "60% 사용"):
            self.assertIn(expected, text)
        self.assertEqual(self.page("/devices/unknown-device", cookie)[0], 404)
        self.assertEqual(self.page("/checks/NOPE-1", cookie)[0], 404)

        # the vulnerability checklist is reported next to, not inside, the ISO figures
        self.assertNotIn("PC-03", overview["checks"])
        self.assertEqual(overview["overall_rate"], 98)       # 1 failure in 2 x 28 ISO results, as before the checklist
        figures = overview["baseline"]
        self.assertEqual((figures["device_count"], figures["average"], figures["fail_count"], figures["unknown_count"]),
                         (2, 97, 2, 1))                       # (100 + 94) / 2; PC-03 and PC-18 fail on one PC
        self.assertEqual({area["name"]: area["score"] for area in figures["areas"]},
                         {"계정 관리": 100, "서비스 관리": 84, "패치 관리": 100, "보안 관리": 100, "해킹 방지": 100})   # (100 + 69) / 2
        hostile = next(device for device in overview["devices"] if device["device_id"] == "ffff0000aaaa")
        self.assertEqual((hostile["baseline"]["score"], hostile["grade"]), (94, "warn"))
        _, _, text = self.page("/baseline", cookie)
        for expected in ("평균 보안수준", "97점", "공유 폴더 제거", "PC-18", "H-09", "해킹 방지", "/export/baseline.csv"):
            self.assertIn(expected, text)
        _, _, text = self.page("/baseline/PC-03", cookie)
        for expected in ("판단 기준", "AutoShareWks", "취약한 PC", "/devices/ffff0000aaaa"):
            self.assertIn(expected, text)
        self.assertNotIn("/devices/a1b2c3d4e5f6", text)
        _, _, text = self.page("/devices/ffff0000aaaa", cookie)
        for expected in ("Windows PC 취약점 점검 기준", "94점", "확인 필요", "PC-03=x", "서비스 관리 69점"):
            self.assertIn(expected, text)
        self.assertIn("6. Windows PC 취약점 점검 기준", self.page("/report", cookie)[2])
        self.assertEqual(self.page("/baseline/AV-01", cookie)[0], 404)

    def test_07_exports(self):
        cookie = self.login()
        status, headers, text = self.page("/export/devices.csv", cookie)
        self.assertEqual(status, 200)
        self.assertIn("attachment", headers["Content-Disposition"])
        self.assertIn("'=HYPERLINK", text)
        self.assertEqual(len(text.strip().splitlines()), 3)
        status, _, text = self.page("/export/inventory.csv", cookie)
        rows = list(csv.reader(io.StringIO(text)))
        self.assertEqual(len(rows), 3)
        by_employee = {row[0]: dict(zip(rows[0], row)) for row in rows[1:]}
        first = by_employee["E1001"]
        self.assertEqual((first["일련번호"], first["메모리(GB)"], first["디스크 여유(GB)"], first["MAC 주소"]),
                         ("SN-0001", "16.0", "200.0", "02:00:00:00:00:01"))
        self.assertEqual(by_employee["E2002"]["CPU"], "'=1+1")
        status, _, text = self.page("/export/results.csv", cookie)
        self.assertEqual(len(text.strip().splitlines()), 1 + 2 * len(CATALOG.items))
        status, _, text = self.page("/export/baseline.csv", cookie)
        rows = list(csv.reader(io.StringIO(text)))
        self.assertEqual(len(rows), 1 + 2 * len(CATALOG.baseline.items))
        failed = [dict(zip(rows[0], row)) for row in rows[1:] if row[rows[0].index("점검 결과")] == "취약"]
        self.assertEqual([(row["사번"], row["Code"], row["중요도"], row["가중치"], row["보안수준"]) for row in failed],
                         [("E2002", "PC-03", "상", "10", "94"), ("E2002", "PC-18", "하", "6", "94")])
        self.assertEqual(sum(1 for row in rows[1:] if "확인 필요" in row), 1)

    def test_08_client_package(self):
        cookie = self.login()
        status, _, data = self.request("/setup/client.zip", cookie=cookie)
        self.assertEqual(status, 200)
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = {name.split("/", 1)[1] for name in archive.namelist()}
            self.assertEqual(names, {"Start-Check.cmd", "Iso27001Check.ps1", "Iso27001Check.Core.psm1", "MainWindow.xaml",
                                     "strings.ko.json", "checks.json", "client-config.json", "README.txt"})
            client_config = json.loads(archive.read("pc-security-check/client-config.json"))
        self.assertEqual(client_config["serverUrl"], self.base)
        self.assertEqual(client_config["token"], self.config.enrollment_token)
        self.assertTrue(client_config["allowInsecureHttp"])

    def test_09_csrf_delete_and_logout(self):
        cookie = self.login()
        path = "/devices/ffff0000aaaa/delete"
        self.assertEqual(self.request(path, method="POST", body=b"confirm=yes&csrf=wrong", cookie=cookie)[0], 403)
        self.assertEqual(self.request(path, method="POST", body=b"confirm=yes")[0], 303)  # signed out -> login
        self.assertEqual(build_overview(self.database, CATALOG)["device_count"], 2)
        _, _, text = self.page("/devices/ffff0000aaaa", cookie)
        csrf = text.split('name="csrf" value="')[1].split('"')[0]
        status, headers, _ = self.request(path, method="POST", body=f"confirm=yes&csrf={csrf}".encode(), cookie=cookie)
        self.assertEqual((status, headers["Location"]), (303, "/devices"))
        self.assertEqual(build_overview(self.database, CATALOG)["device_count"], 1)
        self.assertEqual(self.request("/logout", method="POST", body=f"csrf={csrf}".encode(), cookie=cookie)[0], 303)
        self.assertEqual(self.request("/", cookie=cookie)[0], 303)

    def test_10_stale_devices(self):
        later = datetime.now(timezone.utc) + timedelta(days=31)
        self.assertEqual(build_overview(self.database, CATALOG, now=later)["stale_count"], 1)
        self.assertEqual(build_overview(self.database, CATALOG)["stale_count"], 0)

    def test_11_login_throttle(self):
        for _ in range(5):
            self.assertEqual(self.request("/login", method="POST", body=b"user=admin&password=bad")[0], 401)
        self.assertEqual(self.request("/login", method="POST", body=b"user=admin&password=bad")[0], 429)
        body = f"user=admin&password={self.password}".encode()
        self.assertEqual(self.request("/login", method="POST", body=body)[0], 429)
        self.app.throttle.clear("127.0.0.1")


if __name__ == "__main__":
    unittest.main()
