"""HTTP application: the collection API for clients and the administrator pages."""

from __future__ import annotations

import csv
import io
import json
import logging
import re
import secrets
import ssl
import threading
import time
import zipfile
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from . import __version__, views
from .config import Config
from .db import Database
from .report import build_overview
from .scoring import Catalog, PayloadError, score_results, validate_payload

LOG = logging.getLogger("isoserver")

MAX_SUBMISSION_BYTES = 1024 * 1024
MAX_FORM_BYTES = 10 * 1024
SESSION_SECONDS = 8 * 3600
LOGIN_WINDOW_SECONDS = 300
LOGIN_MAX_FAILURES = 5
COOKIE_NAME = "iso_session"

CLIENT_FILES = ("Start-Check.cmd", "Iso27001Check.ps1", "Iso27001Check.Core.psm1", "MainWindow.xaml", "strings.ko.json")
PACKAGE_FOLDER = "pc-security-check"
PACKAGE_README = (
    "PC 보안 점검 (ISO 27001 기초)\r\n\r\n"
    "1. Start-Check.cmd 를 더블클릭합니다.\r\n"
    "2. 사번과 이름을 입력하고 질문에 답한 뒤 [점검 시작]을 누릅니다.\r\n"
    "3. 1~2분 뒤 결과와 조치 방법이 나오고, 결과와 PC 사양 정보는 회사 보안 담당 서버로 자동 전송됩니다.\r\n\r\n"
    "이 프로그램은 PC 설정을 바꾸지 않으며 관리자 권한이 필요 없습니다.\r\n"
    "이 폴더의 파일을 지우거나 이름을 바꾸지 마세요.\r\n"
)

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
                               "frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

_HOST_HEADER = re.compile(r"^(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+)(:\d{1,5})?$")
_FORMULA_PREFIX = ("=", "+", "-", "@", "\t", "\r")


class Sessions:
    """In-memory administrator sessions (cleared when the server restarts)."""

    def __init__(self):
        self._lock = threading.Lock()
        self._items: dict[str, dict] = {}

    def create(self) -> str:
        session_id = secrets.token_urlsafe(32)
        with self._lock:
            now = time.monotonic()
            self._items = {key: item for key, item in self._items.items() if item["expires"] > now}
            self._items[session_id] = {"csrf": secrets.token_urlsafe(24), "expires": now + SESSION_SECONDS}
        return session_id

    def csrf(self, session_id: str) -> str | None:
        with self._lock:
            item = self._items.get(session_id)
            if not item or item["expires"] <= time.monotonic():
                self._items.pop(session_id, None)
                return None
            return item["csrf"]

    def delete(self, session_id: str) -> None:
        with self._lock:
            self._items.pop(session_id, None)


class LoginThrottle:
    """Slows down password guessing: a few failures per address per window."""

    def __init__(self):
        self._lock = threading.Lock()
        self._failures: dict[str, list[float]] = {}

    def blocked(self, address: str) -> bool:
        with self._lock:
            now = time.monotonic()
            recent = [stamp for stamp in self._failures.get(address, []) if now - stamp < LOGIN_WINDOW_SECONDS]
            self._failures[address] = recent
            return len(recent) >= LOGIN_MAX_FAILURES

    def fail(self, address: str) -> None:
        with self._lock:
            self._failures.setdefault(address, []).append(time.monotonic())

    def clear(self, address: str) -> None:
        with self._lock:
            self._failures.pop(address, None)


class Application:
    def __init__(self, config: Config, database: Database, catalog: Catalog, *, catalog_path: Path,
                 client_dir: Path, public_url: str = "", tls: bool = False, demo: bool = False):
        self.config = config
        self.database = database
        self.catalog = catalog
        self.catalog_path = Path(catalog_path)
        self.client_dir = Path(client_dir)
        self.public_url = public_url.rstrip("/")
        self.tls = tls
        self.demo = demo  # pages carry a notice that the data is invented
        self.sessions = Sessions()
        self.throttle = LoginThrottle()
        self.static_dir = Path(__file__).parent / "static"

    @property
    def secure_cookies(self) -> bool:
        return self.tls or self.public_url.startswith("https://")

    def accept_submission(self, payload, received_at: datetime | None = None) -> tuple[bool, dict]:
        """Validate, score and store one client document. Returns (created, summary).

        received_at is only set by demo mode, to place sample results in the past.
        """
        record = validate_payload(payload)
        results = record.pop("results")
        record["inventory_json"] = json.dumps(record.pop("inventory"), ensure_ascii=False)
        summary = score_results(results, self.catalog)
        record.update(summary)
        record["received_at"] = (received_at or datetime.now(timezone.utc)).isoformat(timespec="seconds")
        created = self.database.add_submission(record, results)
        return created, summary

    def client_package(self, server_url: str) -> bytes:
        """ZIP for staff PCs: the client, the check catalog and a ready-made configuration."""
        config = {
            "serverUrl": server_url,
            "token": self.config.enrollment_token,
            "allowInsecureHttp": server_url.startswith("http://"),
        }
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for name in CLIENT_FILES:
                archive.writestr(f"{PACKAGE_FOLDER}/{name}", (self.client_dir / name).read_bytes())
            archive.writestr(f"{PACKAGE_FOLDER}/checks.json", self.catalog_path.read_bytes())
            archive.writestr(f"{PACKAGE_FOLDER}/client-config.json", json.dumps(config, indent=2))
            # BOM so Notepad shows the Korean text correctly on every Windows version.
            archive.writestr(f"{PACKAGE_FOLDER}/README.txt", PACKAGE_README.encode("utf-8-sig"))
        return buffer.getvalue()


def csv_cell(value) -> str:
    """Neutralize spreadsheet formulas in exported, user-supplied text."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA_PREFIX) else text


def csv_bytes(header: list[str], rows: list[list]) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(header)
    for row in rows:
        writer.writerow([csv_cell(value) for value in row])
    # BOM so Excel opens the Korean text correctly.
    return buffer.getvalue().encode("utf-8-sig")


class Handler(BaseHTTPRequestHandler):
    server_version = "isoserver"
    sys_version = ""
    timeout = 20  # seconds a connection may stall before it is dropped
    app: Application  # set by create_server

    # ---- plumbing -----------------------------------------------------------------------------

    def log_message(self, format, *args):  # noqa: A002 - signature fixed by the base class
        LOG.info("%s %s", self.client_address[0], format % args)

    def _send(self, status: int, body: bytes, content_type: str, headers: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        merged = dict(SECURITY_HEADERS)
        if self.app.secure_cookies:
            merged["Strict-Transport-Security"] = "max-age=31536000"
        merged.update(headers or {})
        for name, value in merged.items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _html(self, page: str, status: int = 200, headers: dict | None = None) -> None:
        if self.app.demo:
            page = page.replace("<main>", "<main>" + views.DEMO_NOTICE, 1)
        self._send(status, page.encode("utf-8"), "text/html; charset=utf-8", headers)

    def _json(self, status: int, document: dict, headers: dict | None = None) -> None:
        self._send(status, json.dumps(document).encode("utf-8"), "application/json", headers)

    def _redirect(self, location: str, headers: dict | None = None) -> None:
        self._send(303, b"", "text/plain", {"Location": location, **(headers or {})})

    def _not_found(self) -> None:
        self._html(views.message_page("찾을 수 없습니다", "요청한 페이지가 없습니다.", self._csrf() or "",
                                      nav=bool(self._csrf())), 404)

    def _body(self, limit: int) -> bytes | None:
        """Read the request body, or answer with an error and return None."""
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._json(411, {"error": "Content-Length is required"})
            return None
        if length < 0 or length > limit:
            self._json(413, {"error": "request body is too large"})
            return None
        return self.rfile.read(length)

    def _session_id(self) -> str:
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except Exception:  # malformed cookie header: treat as signed out
            return ""
        morsel = cookie.get(COOKIE_NAME)
        return morsel.value if morsel else ""

    def _csrf(self) -> str | None:
        """CSRF token of the signed-in administrator, or None when not signed in."""
        session_id = self._session_id()
        return self.app.sessions.csrf(session_id) if session_id else None

    def _cookie(self, value: str, max_age: int) -> str:
        secure = "; Secure" if self.app.secure_cookies else ""
        return f"{COOKIE_NAME}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}"

    def _form(self) -> dict | None:
        body = self._body(MAX_FORM_BYTES)
        if body is None:
            return None
        try:
            fields = parse_qs(body.decode("utf-8"), keep_blank_values=True)
        except UnicodeDecodeError:
            fields = {}
        return {name: values[0] for name, values in fields.items()}

    def _server_url(self) -> str:
        if self.app.public_url:
            return self.app.public_url
        host = self.headers.get("Host", "")
        if not _HOST_HEADER.match(host):
            host = "{}:{}".format(*self.server.server_address[:2])
        return ("https://" if self.app.tls else "http://") + host

    # ---- routing ------------------------------------------------------------------------------

    def do_GET(self):  # noqa: N802 - name fixed by the base class
        self._route("GET")

    def do_HEAD(self):  # noqa: N802
        self._route("GET")

    def do_POST(self):  # noqa: N802
        self._route("POST")

    def _route(self, method: str) -> None:
        try:
            url = urlsplit(self.path)
            path = unquote(url.path)
            query = {name: values[0] for name, values in parse_qs(url.query).items()}
            self._dispatch(method, path, query)
        except (BrokenPipeError, ConnectionResetError, TimeoutError) as error:
            LOG.info("%s connection ended early for %s %s: %r", self.client_address[0], method, self.path.split("?")[0], error)
        except Exception:
            LOG.exception("unhandled error for %s %s", method, self.path.split("?")[0])
            try:
                self._json(500, {"error": "internal error"})
            except Exception:
                pass

    def _dispatch(self, method: str, path: str, query: dict) -> None:
        # Open endpoints: health, style sheet, client submissions, sign-in.
        if path == "/api/v1/health" and method == "GET":
            return self._json(200, {"status": "ok", "version": __version__})
        if path == "/static/app.css" and method == "GET":
            return self._send(200, (self.app.static_dir / "app.css").read_bytes(), "text/css; charset=utf-8",
                              {"Cache-Control": "max-age=300"})
        if path == "/api/v1/submissions":
            return self._submission() if method == "POST" else self._json(405, {"error": "use POST"})
        if path == "/login":
            return self._login() if method == "POST" else self._html(views.login_page())

        # Everything else is for the signed-in administrator.
        csrf = self._csrf()
        if csrf is None:
            return self._redirect("/login")
        if method == "POST":
            form = self._form()
            if form is None:
                return None
            if not secrets.compare_digest(form.get("csrf", ""), csrf):
                return self._html(views.message_page("요청을 처리할 수 없습니다", "페이지를 새로 고친 뒤 다시 시도해 주세요.", csrf), 403)
            return self._admin_post(path, form, csrf)
        return self._admin_get(path, query, csrf)

    # ---- client API ---------------------------------------------------------------------------

    def _submission(self) -> None:
        scheme, _, token = self.headers.get("Authorization", "").partition(" ")
        if scheme.lower() != "bearer" or not self.app.config.check_token(token.strip()):
            return self._json(401, {"error": "invalid token"}, {"WWW-Authenticate": "Bearer"})
        body = self._body(MAX_SUBMISSION_BYTES)
        if body is None:
            return None
        try:
            # utf-8-sig: Windows tools often prepend a byte order mark.
            payload = json.loads(body.decode("utf-8-sig"))
            created, summary = self.app.accept_submission(payload)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return self._json(400, {"error": "body must be UTF-8 JSON"})
        except PayloadError as error:
            return self._json(400, {"error": str(error)})
        document = {"status": "accepted" if created else "duplicate", "grade": summary["grade"], "score": summary["score"]}
        return self._json(201 if created else 200, document)

    # ---- administrator pages ------------------------------------------------------------------

    def _login(self) -> None:
        address = self.client_address[0]
        form = self._form()
        if form is None:
            return None
        if self.app.throttle.blocked(address):
            return self._html(views.login_page("로그인 시도가 너무 많습니다. 5분 뒤에 다시 시도해 주세요."), 429)
        if not self.app.config.check_admin(form.get("user", ""), form.get("password", "")):
            self.app.throttle.fail(address)
            LOG.warning("failed sign-in from %s", address)
            return self._html(views.login_page("아이디 또는 비밀번호가 올바르지 않습니다."), 401)
        self.app.throttle.clear(address)
        session_id = self.app.sessions.create()
        return self._redirect("/", {"Set-Cookie": self._cookie(session_id, SESSION_SECONDS)})

    def _admin_post(self, path: str, form: dict, csrf: str) -> None:
        if path == "/logout":
            self.app.sessions.delete(self._session_id())
            return self._redirect("/login", {"Set-Cookie": self._cookie("", 0)})
        match = re.fullmatch(r"/devices/([^/]+)/delete", path)
        if match and form.get("confirm") == "yes":
            removed = self.app.database.delete_device(match.group(1))
            LOG.info("device %s deleted (%d submissions)", match.group(1), removed)
            return self._redirect("/devices")
        return self._not_found()

    def _admin_get(self, path: str, query: dict, csrf: str) -> None:
        app = self.app
        if path == "/setup":
            url = self._server_url()
            return self._html(views.setup_page(url, app.config.enrollment_token, url.startswith("http://"), csrf))
        if path == "/setup/client.zip":
            return self._send(200, app.client_package(self._server_url()), "application/zip",
                              {"Content-Disposition": f'attachment; filename="{PACKAGE_FOLDER}.zip"'})

        overview = build_overview(app.database, app.catalog)
        if path == "/":
            return self._html(views.dashboard_page(overview, csrf))
        if path == "/devices":
            return self._html(views.devices_page(overview, csrf, query.get("grade", ""), query.get("department", "")))
        if path == "/checks":
            return self._html(views.checks_page(overview, csrf))
        if path == "/inventory":
            return self._html(views.inventory_page(overview, csrf))
        if path == "/export/inventory.csv":
            return self._csv("inventory.csv", *self._inventory_csv(overview))
        if path == "/report":
            return self._html(views.report_page(overview, app.catalog, csrf))
        if path == "/export/devices.csv":
            return self._csv("devices.csv", *self._devices_csv(overview))
        if path == "/export/results.csv":
            return self._csv("results.csv", *self._results_csv(overview))
        if path == "/baseline":
            return self._html(views.baseline_page(overview, app.catalog, csrf))
        if path == "/export/baseline.csv":
            return self._csv("baseline.csv", *self._baseline_csv(overview))

        match = re.fullmatch(r"/devices/([^/]+)", path)
        if match:
            device = next((item for item in overview["devices"] if item["device_id"] == match.group(1)), None)
            if device:
                history = app.database.device_history(device["device_id"])
                return self._html(views.device_page(device, device["results"], history, app.catalog, csrf))
        match = re.fullmatch(r"/checks/([^/]+)", path)
        if match and match.group(1) in overview["checks"]:
            return self._html(views.check_page(overview["checks"][match.group(1)], app.catalog, csrf))
        match = re.fullmatch(r"/baseline/([^/]+)", path)
        if match and match.group(1) in overview["baseline"]["checks"]:
            return self._html(views.baseline_check_page(overview["baseline"]["checks"][match.group(1)], csrf))
        return self._not_found()

    def _csv(self, name: str, header: list[str], rows: list[list]) -> None:
        self._send(200, csv_bytes(header, rows), "text/csv; charset=utf-8",
                   {"Content-Disposition": f'attachment; filename="{name}"'})

    @staticmethod
    def _devices_csv(overview: dict) -> tuple[list[str], list[list]]:
        header = ["PC 이름", "사번", "사용자", "부서", "Windows 계정", "등급", "점수", "양호", "조치 필요", "확인 불가",
                  "Windows", "빌드", "마지막 점검(UTC)", "장치 ID"]
        rows = [[d["hostname"], d["employee_id"], d["person_name"], d["department"], d["windows_user"],
                 views.GRADE_LABEL.get(d["grade"], d["grade"]),
                 d["score"], d["pass_count"], d["fail_count"], d["unknown_count"], d["os_caption"], d["os_build"],
                 d["received_at"], d["device_id"]] for d in overview["devices"]]
        return header, rows

    @staticmethod
    def _inventory_csv(overview: dict) -> tuple[list[str], list[list]]:
        header = ["사번", "사용자", "부서", "PC 이름", "제조사", "모델", "일련번호", "CPU", "코어", "논리 프로세서",
                  "메모리(GB)", "디스크 전체(GB)", "디스크 여유(GB)", "Windows", "빌드", "아키텍처", "도메인", "MAC 주소",
                  "IP 주소", "그래픽", "배터리", "Windows 설치일", "마지막 부팅", "가동 일수", "마지막 점검(UTC)", "장치 ID"]
        rows = []
        for d in overview["devices"]:
            i = d["inventory"]
            adapters = i.get("networkAdapters", [])
            rows.append([
                d["employee_id"], d["person_name"], d["department"], d["hostname"], d["manufacturer"], d["model"],
                i.get("serialNumber", ""), i.get("cpuName", ""), i.get("cpuCores", ""), i.get("cpuLogical", ""),
                views.gigabytes(i.get("memoryBytes")), views.gigabytes(i["diskSizeBytes"]), views.gigabytes(i["diskFreeBytes"]),
                d["os_caption"], d["os_build"], i.get("architecture", ""), i.get("domain", ""),
                " / ".join(a["mac"] for a in adapters if a["mac"]), " / ".join(a["ipv4"] for a in adapters if a["ipv4"]),
                " / ".join(i.get("gpus", [])), "있음" if i.get("hasBattery") else "없음", i.get("osInstallDate", ""),
                i.get("lastBootTime", ""), "" if i["uptimeDays"] is None else i["uptimeDays"], d["received_at"], d["device_id"],
            ])
        return header, rows

    def _results_csv(self, overview: dict) -> tuple[list[str], list[list]]:
        catalog = self.app.catalog
        header = ["PC 이름", "사번", "사용자", "부서", "항목 ID", "항목", "ISO 통제", "중요도", "결과", "확인된 값",
                  "마지막 점검(UTC)"]
        rows = []
        for device in overview["devices"]:
            for check_id, result in device["results"].items():
                item = catalog.items.get(check_id)
                rows.append([device["hostname"], device["employee_id"], device["person_name"], device["department"], check_id,
                             catalog.title(check_id), item.control if item else "",
                             views.SEVERITY_LABEL[catalog.severity(check_id)],
                             views.STATUS_LABEL.get(result["status"], result["status"]), result["value"],
                             device["received_at"]])
        return header, rows

    def _baseline_csv(self, overview: dict) -> tuple[list[str], list[list]]:
        """One row per PC and checklist item, in the checklist's order and wording."""
        baseline = self.app.catalog.baseline
        header = ["PC 이름", "사번", "사용자", "부서", "보안수준", "영역", "Code", "점검 항목", "중요도", "가중치",
                  "점검 결과", "설정 현황", "조치 방법", "마지막 점검(UTC)"]
        rows = []
        for device in overview["devices"]:
            if not device["baseline"]["reported"]:
                continue
            for item in baseline.items.values():
                result = device["baseline_results"].get(item.id, {})
                score = device["baseline"]["score"]
                rows.append([device["hostname"], device["employee_id"], device["person_name"], device["department"],
                             "" if score is None else score, item.area, item.id, item.title,
                             views.BASELINE_SEVERITY_LABEL[item.severity], baseline.weights[item.severity],
                             views.BASELINE_STATUS_LABEL.get(result.get("status"), "결과 없음"), result.get("value", ""),
                             item.fix, device["received_at"]])
        return header, rows


def create_server(app: Application, host: str, port: int, *, cert: str = "", key: str = "") -> ThreadingHTTPServer:
    handler = type("BoundHandler", (Handler,), {"app": app})
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    if cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key or None)
        # Handshake in the per-connection thread so one slow client cannot stall the accept loop.
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    return server
