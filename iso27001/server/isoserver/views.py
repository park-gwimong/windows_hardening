"""HTML pages. Every dynamic value goes through h(); pages use no JavaScript and no inline styles."""

from __future__ import annotations

from html import escape as h
from urllib.parse import quote

from .report import LONG_UPTIME_DAYS, LOW_DISK_PERCENT, STALE_DAYS, parse_time
from .scoring import Catalog, baseline_level

GRADE_LABEL = {"good": "양호", "warn": "주의", "risk": "위험"}
STATUS_LABEL = {"pass": "양호", "fail": "조치 필요", "unknown": "확인 불가"}
SEVERITY_LABEL = {"high": "높음", "medium": "보통", "low": "낮음"}
TYPE_LABEL = {"auto": "자동 점검", "question": "본인 응답", "manual": "담당자 확인"}
# The vulnerability checklist uses its own wording: 양호 / 취약 / N/A and 상 / 중 / 하.
BASELINE_STATUS_LABEL = {"pass": "양호", "fail": "취약", "unknown": "확인 필요"}
BASELINE_SEVERITY_LABEL = {"high": "상", "medium": "중", "low": "하"}

DEMO_NOTICE = ('<p class="demo-notice"><strong>샘플 데이터 모드</strong> 화면에 보이는 PC·사용자·결과는 모두 '
               '임의로 만든 예시이며, 서버를 끄면 사라집니다.</p>')

NAV = (("/", "대시보드"), ("/devices", "PC 목록"), ("/inventory", "자산 목록"), ("/checks", "점검 항목"), ("/baseline", "취약점 점검"),
       ("/report", "보고서"), ("/setup", "배포"))


def local_time(text: str) -> str:
    value = parse_time(text)
    return value.astimezone().strftime("%Y-%m-%d %H:%M") if value else "-"


def percent(value) -> str:
    return "-" if value is None else f"{value}%"


def rate_class(value) -> str:
    if value is None:
        return "none"
    return "good" if value >= 90 else "warn" if value >= 60 else "risk"


def gigabytes(value) -> str:
    """Bytes as GB with one decimal ('' when unknown); binary units, as Windows shows them."""
    return f"{value / 2 ** 30:.1f}" if value else ""


def days_ago(days: int) -> str:
    return "오늘" if days == 0 else f"{days}일 전"


def size_label(value) -> str:
    text = gigabytes(value)
    return f"{text} GB" if text else "-"


def bar(value, kind: str = "") -> str:
    """Horizontal bar drawn with SVG attributes, so the strict style policy needs no exception."""
    width = 0 if value is None else max(0, min(100, int(value)))
    return (
        '<svg class="bar" viewBox="0 0 100 10" preserveAspectRatio="none" aria-hidden="true">'
        '<rect class="bar-track" width="100" height="10"/>'
        f'<rect class="bar-fill {kind or rate_class(value)}" width="{width}" height="10"/></svg>'
    )


def inventory_badges(inventory: dict) -> str:
    badges = []
    if inventory["lowDisk"]:
        badges.append(badge("risk", "디스크 부족"))
    if inventory["longUptime"]:
        badges.append(badge("warn", f'{inventory["uptimeDays"]}일째 미재부팅'))
    return " ".join(badges)


def badge(kind: str, label: str) -> str:
    return f'<span class="badge {h(kind)}">{h(label)}</span>'


def grade_badge(grade: str) -> str:
    return badge(grade, GRADE_LABEL.get(grade, grade))


def status_badge(status: str) -> str:
    return badge({"pass": "good", "fail": "risk"}.get(status, "none"), STATUS_LABEL.get(status, status))


def severity_badge(severity: str) -> str:
    return badge("sev-" + severity, "중요도 " + SEVERITY_LABEL.get(severity, severity))


def baseline_status_badge(status: str) -> str:
    return badge({"pass": "good", "fail": "risk"}.get(status, "none"), BASELINE_STATUS_LABEL.get(status, status))


def baseline_severity_badge(severity: str) -> str:
    return badge("sev-" + severity, "중요도 " + BASELINE_SEVERITY_LABEL.get(severity, severity))


def level_text(score) -> str:
    return "-" if score is None else f"{score}점"


def level_badge(score) -> str:
    label, kind = baseline_level(score)
    return badge(kind, label) if score is not None else ""


def device_link(device: dict) -> str:
    label = device["hostname"] or device["device_id"]
    return f'<a href="/devices/{quote(device["device_id"], safe="")}">{h(label)}</a>'


def _active(condition: bool) -> str:
    return ' class="active"' if condition else ""


def layout(title: str, body: str, *, active: str = "", csrf: str = "", nav: bool = True) -> str:
    links = ""
    if nav:
        items = "".join(
            f'<a href="{href}"{_active(href == active)}>{label}</a>' for href, label in NAV
        )
        links = (
            f'<nav class="no-print">{items}<form method="post" action="/logout">'
            f'<input type="hidden" name="csrf" value="{h(csrf)}"><button class="link">로그아웃</button></form></nav>'
        )
    return (
        '<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f'<title>{h(title)} - PC 보안 점검</title><link rel="stylesheet" href="/static/app.css"></head>'
        f'<body><header><div class="brand">PC 보안 점검 <small>ISO 27001 기초</small></div>{links}</header>'
        f'<main>{body}</main></body></html>'
    )


def login_page(error: str = "") -> str:
    message = f'<p class="error">{h(error)}</p>' if error else ""
    body = (
        '<section class="card narrow"><h1>관리자 로그인</h1>' + message +
        '<form method="post" action="/login" class="stack">'
        '<label>아이디<input name="user" autocomplete="username" required autofocus></label>'
        '<label>비밀번호<input name="password" type="password" autocomplete="current-password" required></label>'
        '<button>로그인</button></form></section>'
    )
    return layout("로그인", body, nav=False)


def _kpi(label: str, value: str, hint: str = "", kind: str = "") -> str:
    return (
        f'<div class="kpi {kind}"><div class="kpi-label">{h(label)}</div>'
        f'<div class="kpi-value">{h(value)}</div><div class="kpi-hint">{h(hint)}</div></div>'
    )


def _kpis(overview: dict) -> str:
    counts = overview["grade_counts"]
    return '<div class="kpis">' + "".join((
        _kpi("점검한 PC", f'{overview["device_count"]}대'),
        _kpi("평균 점수", "-" if overview["average_score"] is None else f'{overview["average_score"]}점', "100점 만점"),
        _kpi("전체 준수율", percent(overview["overall_rate"]), "확인된 항목 중 양호 비율"),
        _kpi("양호 / 주의 / 위험", f'{counts["good"]} / {counts["warn"]} / {counts["risk"]}', "PC 수",
             "risk" if counts["risk"] else ""),
        _kpi(f"{STALE_DAYS}일 이상 미점검", f'{overview["stale_count"]}대', "다시 점검이 필요한 PC",
             "warn" if overview["stale_count"] else ""),
    )) + "</div>"


def _priority_rows(overview: dict, limit: int | None = None, with_fix: bool = False) -> str:
    rows = []
    for entry in overview["priorities"][:limit]:
        item = entry["item"]
        title = item.title if item else entry["id"]
        control = item.control if item else "-"
        fix = f'<div class="muted">조치: {h(item.fix)}</div>' if with_fix and item else ""
        rows.append(
            f'<tr><td><a href="/checks/{quote(entry["id"], safe="")}">{h(title)}</a>{fix}</td>'
            f'<td>{h(control)}</td><td>{severity_badge(entry["severity"])}</td>'
            f'<td class="num">{entry["fail"]}대</td></tr>'
        )
    if not rows:
        return '<p class="muted">조치가 필요한 항목이 없습니다.</p>'
    return (
        '<table><thead><tr><th>항목</th><th>ISO 통제</th><th>중요도</th><th class="num">해당 PC</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table>'
    )


def _control_table(overview: dict) -> str:
    rows = "".join(
        f'<tr><td>{h(control["id"])}</td><td>{h(control["name"])}</td>'
        f'<td class="barcell">{bar(control["rate"])}</td><td class="num">{percent(control["rate"])}</td>'
        f'<td class="num">{control["pass"]}</td><td class="num">{control["fail"]}</td>'
        f'<td class="num">{control["unknown"]}</td></tr>'
        for control in overview["controls"]
    )
    return (
        '<table><thead><tr><th>통제</th><th>이름</th><th>준수율</th><th class="num"></th>'
        '<th class="num">양호</th><th class="num">조치 필요</th><th class="num">확인 불가</th></tr></thead>'
        f'<tbody>{rows}</tbody></table>'
    )


def _department_table(overview: dict) -> str:
    rows = "".join(
        f'<tr><td><a href="/devices?department={quote(department["name"], safe="")}">{h(department["name"])}</a></td>'
        f'<td class="num">{department["count"]}</td><td class="num">{department["average"]}</td>'
        f'<td class="num">{department["good"]}</td><td class="num">{department["warn"]}</td>'
        f'<td class="num">{department["risk"]}</td></tr>'
        for department in overview["departments"]
    )
    return (
        '<table><thead><tr><th>부서</th><th class="num">PC</th><th class="num">평균 점수</th>'
        '<th class="num">양호</th><th class="num">주의</th><th class="num">위험</th></tr></thead>'
        f'<tbody>{rows}</tbody></table>'
    )


def _device_table(devices: list[dict]) -> str:
    if not devices:
        return '<p class="muted">해당하는 PC가 없습니다.</p>'
    rows = "".join(
        f'<tr><td>{device_link(device)}</td><td>{h(device["employee_id"])}</td><td>{h(device["person_name"])}</td>'
        f'<td>{h(device["department"])}</td>'
        f'<td>{grade_badge(device["grade"])}</td><td class="num">{device["score"]}</td>'
        f'<td class="num">{device["fail_count"]}</td><td class="num">{device["unknown_count"]}</td>'
        f'<td>{h(device["os_caption"])}</td>'
        f'<td>{h(local_time(device["received_at"]))}{" " + badge("warn", "미점검") if device["stale"] else ""}</td></tr>'
        for device in devices
    )
    return (
        '<table><thead><tr><th>PC 이름</th><th>사번</th><th>사용자</th><th>부서</th><th>등급</th><th class="num">점수</th>'
        '<th class="num">조치 필요</th><th class="num">확인 불가</th><th>Windows</th><th>마지막 점검</th></tr></thead>'
        f'<tbody>{rows}</tbody></table>'
    )


def _empty_state() -> str:
    return (
        '<section class="card"><h2>아직 수집된 점검 결과가 없습니다</h2>'
        '<p><a href="/setup">배포</a> 화면에서 점검 프로그램을 내려받아 직원에게 전달해 주세요. '
        '직원이 프로그램을 실행하면 결과가 자동으로 이곳에 모입니다.</p></section>'
    )


def dashboard_page(overview: dict, csrf: str) -> str:
    if not overview["device_count"]:
        return layout("대시보드", "<h1>대시보드</h1>" + _empty_state(), active="/", csrf=csrf)
    body = (
        "<h1>대시보드</h1>" + _kpis(overview) +
        '<section class="card"><h2>먼저 조치할 항목</h2>'
        '<p class="muted">중요도가 높고 해당 PC가 많은 순서입니다.</p>'
        f'{_priority_rows(overview, limit=6)}</section>'
        f'<section class="card"><h2>ISO 27001 통제별 준수 현황</h2>{_control_table(overview)}</section>'
        f'<section class="card"><h2>부서별 현황</h2>{_department_table(overview)}</section>'
    )
    return layout("대시보드", body, active="/", csrf=csrf)


def devices_page(overview: dict, csrf: str, grade: str = "", department: str = "") -> str:
    devices = overview["devices"]
    if grade in GRADE_LABEL:
        devices = [device for device in devices if device["grade"] == grade]
    if department:
        devices = [device for device in devices if (device["department"] or "(미입력)") == department]
    filters = f'<a href="/devices"{_active(not (grade or department))}>전체</a>' + "".join(
        f'<a href="/devices?grade={key}"{_active(grade == key)}>{label}</a>'
        for key, label in GRADE_LABEL.items()
    )
    note = f'<p class="muted">부서: {h(department)}</p>' if department else ""
    body = (
        f'<h1>PC 목록</h1><div class="filters no-print">{filters}'
        '<a class="right" href="/export/devices.csv">CSV 내려받기</a></div>'
        f'{note}<section class="card">{_device_table(devices)}</section>'
    )
    return layout("PC 목록", body, active="/devices", csrf=csrf)


def _result_rows(results: dict, catalog: Catalog, status: str) -> str:
    rows = []
    order = {check_id: index for index, check_id in enumerate(catalog.items)}
    for check_id in sorted(results, key=lambda key: order.get(key, len(order))):
        result = results[check_id]
        if result["status"] != status:
            continue
        item = catalog.items.get(check_id)
        detail = ""
        if item and status == "fail":
            detail = f'<div class="muted">이유: {h(item.why)}</div><div>조치: {h(item.fix)}</div>'
        evidence = f'<div class="evidence">{h(result["value"])}</div>' if result["value"] else ""
        rows.append(
            f'<tr><td>{status_badge(status)}</td><td><strong>{h(catalog.title(check_id))}</strong>{detail}{evidence}</td>'
            f'<td>{h(item.control if item else "-")}</td><td>{severity_badge(catalog.severity(check_id))}</td></tr>'
        )
    return "".join(rows)


def device_page(device: dict, results: dict, history: list, catalog: Catalog, csrf: str) -> str:
    rows = "".join(_result_rows(results, catalog, status) for status in ("fail", "unknown", "pass"))
    history_rows = "".join(
        f'<tr><td>{h(local_time(row["received_at"]))}</td><td>{grade_badge(row["grade"])}</td>'
        f'<td class="num">{row["score"]}</td><td class="num">{row["fail_count"]}</td>'
        f'<td>{h(row["employee_id"])} {h(row["person_name"])}</td></tr>'
        for row in history
    )
    facts = "".join(f"<dt>{h(label)}</dt><dd>{h(str(value) or '-')}</dd>" for label, value in (
        ("사번", device["employee_id"]), ("사용자", device["person_name"]), ("부서", device["department"]),
        ("Windows 계정", device["windows_user"]),
        ("Windows", f'{device["os_caption"]} (빌드 {device["os_build"]})'),
        ("제조사 / 모델", f'{device["manufacturer"]} {device["model"]}'.strip()),
        ("마지막 점검", local_time(device["received_at"])),
    ))
    body = (
        f'<p class="no-print"><a href="/devices">&larr; PC 목록</a></p>'
        f'<h1>{h(device["hostname"] or device["device_id"])} {grade_badge(device["grade"])}</h1>'
        f'<div class="kpis">{_kpi("점수", str(device["score"]) + "점")}'
        f'{_kpi("조치 필요", str(device["fail_count"]) + "개", kind="risk" if device["fail_count"] else "")}'
        f'{_kpi("확인 불가", str(device["unknown_count"]) + "개")}{_kpi("양호", str(device["pass_count"]) + "개")}</div>'
        f'<section class="card"><h2>사용자 및 PC 정보</h2><dl class="facts">{facts}</dl></section>'
        f'{_inventory_card(device["inventory"])}'
        '<section class="card"><h2>점검 결과</h2><table><thead><tr><th>결과</th><th>항목</th><th>ISO 통제</th>'
        f'<th>중요도</th></tr></thead><tbody>{rows}</tbody></table></section>'
        f'{_device_baseline_card(device, catalog)}'
        '<section class="card"><h2>점검 이력</h2><table><thead><tr><th>수신 일시</th><th>등급</th>'
        '<th class="num">점수</th><th class="num">조치 필요</th><th>사용자</th></tr></thead>'
        f'<tbody>{history_rows}</tbody></table></section>'
        '<section class="card no-print"><h2>PC 삭제</h2><p class="muted">폐기했거나 더 이상 관리하지 않는 PC의 '
        '기록을 모두 지웁니다. 되돌릴 수 없습니다.</p>'
        f'<form method="post" action="/devices/{quote(device["device_id"], safe="")}/delete">'
        f'<input type="hidden" name="csrf" value="{h(csrf)}">'
        '<label class="inline"><input type="checkbox" name="confirm" value="yes" required> 이 PC의 기록을 모두 삭제합니다</label> '
        '<button class="danger">삭제</button></form></section>'
    )
    return layout(device["hostname"] or "PC", body, active="/devices", csrf=csrf)


def _area_table(areas: list[dict]) -> str:
    rows = "".join(
        f'<tr><td>{h(area["name"])}</td><td class="barcell">{bar(area["score"])}</td>'
        f'<td class="num">{level_text(area["score"])}</td><td class="num">{area["pass"]}</td>'
        f'<td class="num">{area["fail"]}</td><td class="num">{area["unknown"]}</td></tr>'
        for area in areas
    )
    return (
        '<table><thead><tr><th>영역</th><th>보안수준</th><th class="num"></th><th class="num">양호</th>'
        f'<th class="num">취약</th><th class="num">확인 필요</th></tr></thead><tbody>{rows}</tbody></table>'
    )


def _device_baseline_card(device: dict, catalog: Catalog) -> str:
    baseline = catalog.baseline
    if not baseline.items:
        return ""
    summary, results = device["baseline"], device["baseline_results"]
    if not summary["reported"]:
        return (f'<section class="card"><h2>{h(baseline.name)}</h2><p class="muted">이 PC는 취약점 점검 기준 결과를 '
                '보내지 않았습니다. 최신 점검 프로그램으로 다시 점검하면 표시됩니다.</p></section>')
    areas = " · ".join(f'{h(area)} {level_text(summary["areas"][area])}' for area in baseline.areas)
    rows = []
    for item in baseline.items.values():
        result = results.get(item.id)
        status = baseline_status_badge(result["status"]) if result else badge("none", "결과 없음")
        detail = f'<div class="muted">{h(item.why)}</div>'
        if result and result["status"] != "pass":
            detail += f'<div>조치: {h(item.fix)}</div>'
        evidence = f'<div class="evidence">{h(result["value"])}</div>' if result and result["value"] else ""
        rows.append(
            f'<tr><td>{status}</td><td>{h(item.area)}</td><td><a href="/baseline/{quote(item.id, safe="")}">{h(item.id)}</a></td>'
            f'<td><strong>{h(item.title)}</strong>{detail}{evidence}</td><td>{baseline_severity_badge(item.severity)}</td></tr>'
        )
    return (
        f'<section class="card"><h2>{h(baseline.name)} {level_badge(summary["score"])}</h2>'
        f'<div class="kpis">{_kpi("보안수준", level_text(summary["score"]), "100점 기준")}'
        f'{_kpi("취약", str(summary["fail_count"]) + "개", kind="risk" if summary["fail_count"] else "")}'
        f'{_kpi("확인 필요", str(summary["unknown_count"]) + "개")}{_kpi("양호", str(summary["pass_count"]) + "개")}</div>'
        f'<p class="muted">영역별 보안수준: {areas}</p>'
        '<table><thead><tr><th>결과</th><th>영역</th><th>Code</th><th>점검 항목</th><th>중요도</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table></section>'
    )


def _baseline_matrix(overview: dict, catalog: Catalog) -> str:
    items = list(catalog.baseline.items.values())
    head = "".join(f'<th class="num" title="{h(item.title)}">{h(item.id)}</th>' for item in items)
    symbol = {"pass": ("good", "O"), "fail": ("risk", "X"), "unknown": ("none", "?")}
    rows = "".join(
        f'<tr><td>{device_link(device)}</td><td>{h(device["employee_id"])} {h(device["person_name"])}</td>'
        f'<td class="num">{level_text(device["baseline"]["score"])}</td>' + "".join(
            '<td class="num cell {0}">{1}</td>'.format(
                *symbol.get(device["baseline_results"].get(item.id, {}).get("status"), ("none", "-")))
            for item in items
        ) + "</tr>"
        for device in overview["devices"]
    )
    return (
        '<p class="muted">O 양호 · X 취약 · ? 확인 필요 · - 결과 없음</p>'
        '<div class="scroll"><table class="matrix"><thead><tr><th>PC</th><th>사용자</th><th class="num">보안수준</th>'
        f'{head}</tr></thead><tbody>{rows}</tbody></table></div>'
    )


def baseline_page(overview: dict, catalog: Catalog, csrf: str) -> str:
    baseline, figures = catalog.baseline, overview["baseline"]
    title = baseline.name or "취약점 점검"
    if not figures["device_count"]:
        empty = _empty_state() if not overview["device_count"] else (
            '<section class="card"><h2>취약점 점검 기준 결과가 아직 없습니다</h2><p>이 기준의 항목은 최신 점검 프로그램부터 '
            '점검합니다. <a href="/setup">배포</a> 화면에서 프로그램을 다시 내려받아 배포해 주세요.</p></section>')
        return layout(title, f"<h1>{h(title)}</h1>" + empty, active="/baseline", csrf=csrf)
    item_rows = "".join(
        f'<tr><td>{h(entry["item"].area)}</td><td>{h(entry["id"])}</td>'
        f'<td><a href="/baseline/{quote(entry["id"], safe="")}">{h(entry["item"].title)}</a>'
        f'<div class="muted">{h(TYPE_LABEL.get(entry["item"].type, entry["item"].type))}</div></td>'
        f'<td>{baseline_severity_badge(entry["severity"])}</td>'
        f'<td class="barcell">{bar(entry["rate"])}</td><td class="num">{percent(entry["rate"])}</td>'
        f'<td class="num">{entry["pass"]}</td><td class="num">{entry["fail"]}</td><td class="num">{entry["unknown"]}</td></tr>'
        for entry in figures["checks"].values()
    )
    label, _ = baseline_level(figures["average"])
    kpis = '<div class="kpis">' + "".join((
        _kpi("점검한 PC", f'{figures["device_count"]}대'),
        _kpi("평균 보안수준", level_text(figures["average"]), f"100점 기준 · {label}"),
        _kpi("취약", f'{figures["fail_count"]}건', "PC × 항목", "risk" if figures["fail_count"] else ""),
        _kpi("확인 필요", f'{figures["unknown_count"]}건', "담당자가 직접 확인할 항목"),
    )) + "</div>"
    body = (
        f'<h1>{h(title)}</h1><div class="filters no-print"><span class="muted">{h(baseline.description)}</span>'
        f'<a class="right" href="/export/baseline.csv">CSV 내려받기</a></div>{kpis}'
        f'<section class="card"><h2>영역별 보안수준</h2>{_area_table(figures["areas"])}'
        '<p class="muted">보안수준 90점 이상 우수 · 80점대 양호 · 70점대 보통 · 60점대 미흡 · 60점 미만 취약. '
        '"확인 필요"는 점수에서 제외합니다.</p></section>'
        '<section class="card"><h2>항목별 현황</h2><table><thead><tr><th>영역</th><th>Code</th><th>점검 항목</th>'
        '<th>중요도</th><th>양호율</th><th class="num"></th><th class="num">양호</th><th class="num">취약</th>'
        f'<th class="num">확인 필요</th></tr></thead><tbody>{item_rows}</tbody></table></section>'
        f'<section class="card"><h2>PC별 결과</h2>{_baseline_matrix(overview, catalog)}</section>'
    )
    return layout(title, body, active="/baseline", csrf=csrf)


def baseline_check_page(entry: dict, csrf: str) -> str:
    item = entry["item"]
    about = (
        f'<dl class="facts"><dt>영역</dt><dd>{h(item.area)}</dd>'
        f'<dt>확인 방식</dt><dd>{h(TYPE_LABEL.get(item.type, item.type))}</dd>'
        f'<dt>판단 기준</dt><dd>{h(item.why)}</dd><dt>조치 방법</dt><dd>{h(item.fix)}</dd></dl>'
    )
    body = (
        '<p class="no-print"><a href="/baseline">&larr; 취약점 점검</a></p>'
        f'<h1>{h(item.id)} {h(item.title)} {baseline_severity_badge(item.severity)}</h1>'
        f'<div class="kpis">{_kpi("양호율", percent(entry["rate"]))}{_kpi("양호", str(entry["pass"]) + "대")}'
        f'{_kpi("취약", str(entry["fail"]) + "대", kind="risk" if entry["fail"] else "")}'
        f'{_kpi("확인 필요", str(entry["unknown"]) + "대")}</div>'
        f'<section class="card"><h2>항목 설명</h2>{about}</section>'
        f'<section class="card"><h2>취약한 PC</h2>{_device_table(entry["failed_devices"])}</section>'
    )
    return layout(f"{item.id} {item.title}", body, active="/baseline", csrf=csrf)


def _inventory_card(inventory: dict) -> str:
    if not inventory["available"]:
        return ('<section class="card"><h2>PC 사양 및 상태</h2><p class="muted">이 PC는 사양 정보를 보내지 않았습니다. '
                '최신 점검 프로그램으로 다시 점검하면 표시됩니다.</p></section>')
    cores = f' ({inventory.get("cpuCores", 0)}코어 / {inventory.get("cpuLogical", 0)}스레드)' if inventory.get("cpuCores") else ""
    uptime = "-" if inventory["uptimeDays"] is None else f'{local_time(inventory.get("lastBootTime", ""))} ({days_ago(inventory["uptimeDays"])})'
    facts = "".join(f"<dt>{h(label)}</dt><dd>{h(value or '-')}</dd>" for label, value in (
        ("CPU", inventory.get("cpuName", "") + cores), ("메모리", size_label(inventory.get("memoryBytes"))),
        ("그래픽", ", ".join(inventory.get("gpus", []))), ("일련번호", inventory.get("serialNumber", "")),
        ("BIOS 버전", inventory.get("biosVersion", "")), ("아키텍처", inventory.get("architecture", "")),
        ("도메인 / 작업 그룹", inventory.get("domain", "") + (" (도메인 가입)" if inventory.get("partOfDomain") else "")),
        ("형태", "노트북 (배터리 있음)" if inventory.get("hasBattery") else "데스크톱 (배터리 없음)"),
        ("Windows 설치일", local_time(inventory.get("osInstallDate", ""))), ("마지막 부팅", uptime),
    ))
    disks = "".join(
        f'<tr><td>{h(disk["name"])}</td><td class="num">{size_label(disk["sizeBytes"])}</td>'
        f'<td class="num">{size_label(disk["freeBytes"])}</td>'
        f'<td class="barcell">{bar(100 - disk["freePercent"], "risk" if disk["freePercent"] < LOW_DISK_PERCENT else "neutral")}</td>'
        f'<td class="num">{100 - disk["freePercent"]}% 사용</td></tr>'
        for disk in inventory["disks"]
    )
    adapters = "".join(
        f'<tr><td>{h(adapter["name"])}</td><td><code>{h(adapter["mac"])}</code></td><td><code>{h(adapter["ipv4"])}</code></td></tr>'
        for adapter in inventory.get("networkAdapters", [])
    )
    return (
        f'<section class="card"><h2>PC 사양 및 상태 {inventory_badges(inventory)}</h2><dl class="facts">{facts}</dl>'
        '<h3>디스크</h3><table><thead><tr><th>드라이브</th><th class="num">전체</th><th class="num">여유</th>'
        f'<th>사용량</th><th class="num"></th></tr></thead><tbody>{disks}</tbody></table>'
        '<h3>네트워크</h3><table><thead><tr><th>어댑터</th><th>MAC 주소</th><th>IP 주소</th></tr></thead>'
        f'<tbody>{adapters}</tbody></table></section>'
    )


def inventory_page(overview: dict, csrf: str) -> str:
    if not overview["device_count"]:
        return layout("자산 목록", "<h1>자산 목록</h1>" + _empty_state(), active="/inventory", csrf=csrf)
    rows = []
    for device in overview["devices"]:
        inventory = device["inventory"]
        booted = "-" if inventory["uptimeDays"] is None else days_ago(inventory["uptimeDays"])
        rows.append(
            f'<tr><td>{h(device["employee_id"])}</td><td>{h(device["person_name"])}</td><td>{h(device["department"])}</td>'
            f'<td>{device_link(device)}</td><td>{h((device["manufacturer"] + " " + device["model"]).strip())}</td>'
            f'<td><code>{h(inventory.get("serialNumber", ""))}</code></td><td>{h(inventory.get("cpuName", ""))}</td>'
            f'<td class="num">{size_label(inventory.get("memoryBytes"))}</td>'
            f'<td class="num">{size_label(inventory["diskFreeBytes"])} / {size_label(inventory["diskSizeBytes"])}</td>'
            f'<td>{h(device["os_caption"])}</td><td class="num">{h(booted)}</td><td>{inventory_badges(inventory)}</td></tr>'
        )
    kpis = '<div class="kpis">' + "".join((
        _kpi("관리 중인 PC", f'{overview["device_count"]}대'),
        _kpi("디스크 부족", f'{overview["low_disk_count"]}대', f"여유 공간 {LOW_DISK_PERCENT}% 미만",
             "risk" if overview["low_disk_count"] else ""),
        _kpi("장기간 미재부팅", f'{overview["long_uptime_count"]}대', f"{LONG_UPTIME_DAYS}일 넘게 켜 둔 PC",
             "warn" if overview["long_uptime_count"] else ""),
    )) + "</div>"
    body = (
        '<h1>자산 목록</h1><div class="filters no-print"><span class="muted">각 PC가 마지막 점검 때 보낸 사양과 상태입니다.</span>'
        f'<a class="right" href="/export/inventory.csv">CSV 내려받기</a></div>{kpis}'
        '<section class="card"><div class="scroll"><table><thead><tr><th>사번</th><th>사용자</th><th>부서</th><th>PC 이름</th>'
        '<th>제조사 / 모델</th><th>일련번호</th><th>CPU</th><th class="num">메모리</th><th class="num">디스크 여유 / 전체</th>'
        f'<th>Windows</th><th class="num">마지막 부팅</th><th>상태</th></tr></thead><tbody>{"".join(rows)}</tbody></table>'
        '</div></section>'
    )
    return layout("자산 목록", body, active="/inventory", csrf=csrf)


def checks_page(overview: dict, csrf: str) -> str:
    rows = "".join(
        f'<tr><td><a href="/checks/{quote(entry["id"], safe="")}">{h(entry["item"].title if entry["item"] else entry["id"])}</a>'
        f'<div class="muted">{h(TYPE_LABEL.get(entry["item"].type, "") if entry["item"] else "카탈로그에 없는 항목")}</div></td>'
        f'<td>{h(entry["item"].control if entry["item"] else "-")}</td><td>{severity_badge(entry["severity"])}</td>'
        f'<td class="barcell">{bar(entry["rate"])}</td><td class="num">{percent(entry["rate"])}</td>'
        f'<td class="num">{entry["pass"]}</td><td class="num">{entry["fail"]}</td><td class="num">{entry["unknown"]}</td></tr>'
        for entry in overview["checks"].values()
    )
    body = (
        '<h1>점검 항목</h1><div class="filters no-print"><a class="right" href="/export/results.csv">'
        '전체 결과 CSV 내려받기</a></div><section class="card"><table><thead><tr><th>항목</th><th>ISO 통제</th>'
        '<th>중요도</th><th>준수율</th><th class="num"></th><th class="num">양호</th><th class="num">조치 필요</th>'
        f'<th class="num">확인 불가</th></tr></thead><tbody>{rows}</tbody></table></section>'
    )
    return layout("점검 항목", body, active="/checks", csrf=csrf)


def check_page(entry: dict, catalog: Catalog, csrf: str) -> str:
    item = entry["item"]
    title = item.title if item else entry["id"]
    about = ""
    if item:
        about = (
            f'<dl class="facts"><dt>ISO 통제</dt><dd>{h(item.control)} {h(catalog.controls[item.control])}</dd>'
            f'<dt>확인 방식</dt><dd>{h(TYPE_LABEL.get(item.type, item.type))}</dd>'
            f'<dt>왜 중요한가</dt><dd>{h(item.why)}</dd><dt>조치 방법</dt><dd>{h(item.fix)}</dd></dl>'
        )
    body = (
        '<p class="no-print"><a href="/checks">&larr; 점검 항목</a></p>'
        f'<h1>{h(title)} {severity_badge(entry["severity"])}</h1>'
        f'<div class="kpis">{_kpi("준수율", percent(entry["rate"]))}{_kpi("양호", str(entry["pass"]) + "대")}'
        f'{_kpi("조치 필요", str(entry["fail"]) + "대", kind="risk" if entry["fail"] else "")}'
        f'{_kpi("확인 불가", str(entry["unknown"]) + "대")}</div>'
        f'<section class="card"><h2>항목 설명</h2>{about}</section>'
        f'<section class="card"><h2>조치가 필요한 PC</h2>{_device_table(entry["failed_devices"])}</section>'
    )
    return layout(title, body, active="/checks", csrf=csrf)


def _report_baseline_section(overview: dict, catalog: Catalog) -> str:
    figures = overview["baseline"]
    heading = f'<section class="card"><h2>6. {h(catalog.baseline.name or "취약점 점검 기준")}</h2>'
    if not figures["device_count"]:
        return heading + '<p class="muted">이 기준으로 점검한 PC가 아직 없습니다.</p></section>'
    label, _ = baseline_level(figures["average"])
    return (
        f'{heading}<p>{figures["device_count"]}대의 평균 보안수준은 <strong>{level_text(figures["average"])}</strong>'
        f'({h(label)})이며, 취약 {figures["fail_count"]}건, 확인 필요 {figures["unknown_count"]}건입니다. '
        'ISO 27001 점수와는 따로 계산합니다.</p>'
        f'{_area_table(figures["areas"])}{_baseline_matrix(overview, catalog)}</section>'
    )


def report_page(overview: dict, catalog: Catalog, csrf: str) -> str:
    if not overview["device_count"]:
        return layout("보고서", "<h1>보고서</h1>" + _empty_state(), active="/report", csrf=csrf)
    counts = overview["grade_counts"]
    generated = overview["generated_at"].astimezone().strftime("%Y-%m-%d %H:%M")
    matrix_head = "".join(f'<th class="num" title="{h(item.title)}">{h(item.id)}</th>' for item in catalog.items.values())
    symbol = {"pass": ("good", "O"), "fail": ("risk", "X"), "unknown": ("none", "?")}
    matrix_rows = "".join(
        f'<tr><td>{device_link(device)}</td><td>{h(device["employee_id"])} {h(device["person_name"])}</td>'
        f'<td>{grade_badge(device["grade"])}</td>' + "".join(
            '<td class="num cell {0}">{1}</td>'.format(*symbol.get(device["results"].get(item.id, {}).get("status"), ("none", "-")))
            for item in catalog.items.values()
        ) + "</tr>"
        for device in overview["devices"]
    )
    legend = "".join(f"<li><strong>{h(item.id)}</strong> {h(item.title)} ({h(item.control)})</li>" for item in catalog.items.values())
    body = (
        '<div class="filters no-print"><span class="muted">브라우저의 인쇄(Ctrl+P) 기능으로 PDF로 저장할 수 있습니다.</span>'
        '<a class="right" href="/export/results.csv">전체 결과 CSV</a><a href="/export/devices.csv">PC 목록 CSV</a></div>'
        '<h1>PC 보안 점검 보고서</h1>'
        f'<p class="muted">기준: {h(catalog.standard)} · 점검 항목 버전 {h(catalog.version)} · 작성 일시 {h(generated)}</p>'
        '<section class="card"><h2>1. 요약</h2>'
        f'<p>총 <strong>{overview["device_count"]}대</strong>의 PC를 점검했습니다. 평균 점수는 '
        f'<strong>{overview["average_score"]}점</strong>, 확인된 항목의 전체 준수율은 '
        f'<strong>{percent(overview["overall_rate"])}</strong>입니다. 등급별로는 양호 {counts["good"]}대, '
        f'주의 {counts["warn"]}대, 위험 {counts["risk"]}대이며, {STALE_DAYS}일 이상 점검하지 않은 PC는 '
        f'{overview["stale_count"]}대입니다.</p>{_kpis(overview)}</section>'
        f'<section class="card"><h2>2. ISO 27001 통제별 준수 현황</h2>{_control_table(overview)}</section>'
        '<section class="card"><h2>3. 우선 조치 권고</h2><p class="muted">중요도가 높고 해당 PC가 많은 순서입니다.</p>'
        f'{_priority_rows(overview, with_fix=True)}</section>'
        f'<section class="card"><h2>4. 부서별 현황</h2>{_department_table(overview)}</section>'
        '<section class="card"><h2>5. PC별 결과</h2><p class="muted">O 양호 · X 조치 필요 · ? 확인 불가 · - 결과 없음</p>'
        '<div class="scroll"><table class="matrix"><thead><tr><th>PC</th><th>사용자</th><th>등급</th>'
        f'{matrix_head}</tr></thead><tbody>{matrix_rows}</tbody></table></div>'
        f'<ul class="legend">{legend}</ul></section>'
        f'{_report_baseline_section(overview, catalog)}'
        '<section class="card"><h2>7. 이 보고서의 한계</h2><ul>'
        '<li>이 점검은 ISO 27001 부속서 A 통제 중 개인 PC에서 확인할 수 있는 기초 항목만 다룹니다. '
        '인증 심사를 대신하거나 인증 적합성을 보증하지 않습니다.</li>'
        '<li>"본인 응답" 항목은 사용자가 직접 답한 내용이며 사실 여부를 따로 검증하지 않았습니다.</li>'
        '<li>"확인 불가"는 권한이나 환경 문제로 자동 확인하지 못한 항목으로, 준수율 계산에서 제외했습니다. '
        'IT 담당자의 확인이 필요합니다.</li>'
        '<li>취약점 점검 기준의 "해킹 방지" 항목은 정해진 규칙으로 의심 징후만 찾습니다. 악성 여부의 최종 판단과 '
        '"확인 필요" 항목은 보안 담당자의 확인이 필요합니다.</li>'
        '<li>각 PC의 가장 최근 점검 결과만 반영했습니다.</li></ul></section>'
    )
    return layout("보고서", body, active="/report", csrf=csrf)


def setup_page(server_url: str, token: str, insecure: bool, csrf: str) -> str:
    warning = ""
    if insecure:
        warning = (
            '<p class="error">현재 서버 주소가 http:// 입니다. 점검 결과와 토큰이 암호화되지 않은 채 전송되므로 '
            '시험 용도로만 사용하고, 실제 운영에서는 HTTPS로 서버를 실행해 주세요.</p>'
        )
    body = (
        '<h1>점검 프로그램 배포</h1><section class="card"><h2>1. 점검 프로그램 내려받기</h2>'
        '<p>아래 파일에는 이 서버의 주소와 등록 토큰이 이미 들어 있습니다. 압축을 풀어 직원에게 전달해 주세요.</p>'
        f'{warning}<p><a class="button" href="/setup/client.zip">점검 프로그램 내려받기 (ZIP)</a></p>'
        f'<dl class="facts"><dt>서버 주소</dt><dd><code>{h(server_url)}</code></dd>'
        f'<dt>등록 토큰</dt><dd><code>{h(token)}</code></dd></dl>'
        '<p class="muted">토큰이 외부에 알려졌다면 서버에서 <code>run_server.py --rotate-token</code>을 실행해 새 토큰을 '
        '만들고, 프로그램을 다시 내려받아 배포해 주세요.</p></section>'
        '<section class="card"><h2>2. 직원에게 안내할 내용</h2><ol>'
        '<li>받은 폴더에서 <strong>Start-Check.cmd</strong>를 더블클릭합니다.</li>'
        '<li>사번과 이름을 입력하고, 질문에 답한 뒤 [점검 시작]을 누릅니다.</li>'
        '<li>1~2분 뒤 결과와 조치 방법이 화면에 나오고, 결과와 PC 사양 정보는 자동으로 이 서버에 전송됩니다.</li></ol>'
        '<p class="muted">점검 프로그램은 설정을 바꾸지 않으며 관리자 권한이 필요 없습니다. '
        '"Windows의 PC 보호" 창이 뜨면 [추가 정보] &gt; [실행]을 누르도록 안내해 주세요.</p></section>'
        '<section class="card"><h2>3. IT 담당자용: 화면 없이 실행</h2>'
        '<p>예약 작업이나 원격 배포 도구에서는 질문 없이 자동 점검만 수행할 수 있습니다.</p>'
        '<pre>powershell.exe -NoProfile -ExecutionPolicy Bypass -File Iso27001Check.ps1 -Silent -EmployeeId "E1024" -Name "홍길동" -Department "영업팀"</pre>'
        '</section>'
    )
    return layout("배포", body, active="/setup", csrf=csrf)


def message_page(title: str, message: str, csrf: str = "", nav: bool = True) -> str:
    return layout(title, f'<section class="card narrow"><h1>{h(title)}</h1><p>{h(message)}</p></section>', csrf=csrf, nav=nav)
