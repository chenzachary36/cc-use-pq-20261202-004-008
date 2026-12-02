"""通过回环入口演示认领、分类核验、补正和签章。"""

from hashlib import sha256
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
from threading import Thread
import time

from .contracts import Refusal
from .httpd import Server
from .service import Desk
from .store import Store
from .terminal import Client


def fixture():
    offices = [
        ("demo-stall", "合成接访点", "demo-area"),
        ("demo-registry", "合成户籍核验点", "demo-area"),
        ("demo-drawing", "合成图纸核验点", "demo-area"),
        ("demo-safety", "合成结构核验点", "demo-area"),
        ("demo-survey", "合成地点核验点", "demo-area"),
    ]
    members = [
        ("desk-clerk", "demo-stall", "stall"),
        ("desk-coordinator", "demo-stall", "coordinator"),
        ("desk-auditor", "demo-stall", "auditor"),
        ("house-reviewer", "demo-registry", "registrar"),
        ("house-office-auditor", "demo-registry", "auditor"),
        ("drawing-reviewer", "demo-drawing", "design_reader"),
        ("drawing-office-auditor", "demo-drawing", "auditor"),
        ("safety-reviewer", "demo-safety", "safety_reader"),
        ("safety-office-auditor", "demo-safety", "auditor"),
        ("site-reviewer", "demo-survey", "surveyor"),
        ("site-office-auditor", "demo-survey", "auditor"),
        ("resident-alpha", None, "resident"),
    ]
    return {
        "offices": [{"code": code, "name": name, "area": area} for code, name, area in offices],
        "people": [{"code": code, "name": f"合成人员 {code}", "role": role, "password": secrets.token_urlsafe(18),
                    **({"office": office} if office else {})} for code, office, role in members],
    }


def material_hash(label):
    return sha256(label.encode("utf-8")).hexdigest()


def ensure(condition, issue):
    if not condition:
        raise RuntimeError(issue)


def confirm_group(now, client, categories, number):
    owner = client["resident-alpha"]
    for kind, reviewer in categories:
        current = owner.call("view-case", "read-version", {"case": "consult-demo"})
        if kind == "drawing" and number == 2:
            text = "更新图样"
        else:
            text = f"合成材料 {kind}"
        document = material_hash(text)
        deposit = owner.call("attach-material", f"deposit-{kind}-{number}", {
            "case": "consult-demo", "version": current["version"], "category": kind, "digest": document,
        })
        permission = f"permit-{kind}-{number}"
        owner.call("grant-review", f"grant-{kind}-{number}", {
            "case": "consult-demo", "version": deposit["version"], "category": kind,
            "reviewer": reviewer, "permission": permission, "expires": now + 960,
        })
        peek = client[reviewer].call("open-review", f"open-{kind}-{number}", {"permission": permission})
        ensure(peek["digest"] == document, "材料披露范围有误")
        client[reviewer].call("enter-finding", f"confirm-{kind}-{number}", {
            "permission": permission, "digest": document, "result": "verified", "reason": "source_confirmed",
        })


def run_disclosure(desk, clients, clock, passwords):
    """合成两类授权均已结束但只有一类实际打开，并核对撤回后的请求与更正说明。"""
    start = clock[0]
    clerk, owner = clients["desk-clerk"], clients["resident-alpha"]
    coordinator = clients["desk-coordinator"]

    def refresh(*codes):
        for code in codes:
            clients[code].post("/v1/recheck", {"password": passwords[code]})

    refresh("desk-clerk", "resident-alpha", "desk-coordinator", "drawing-office-auditor", "safety-office-auditor",
            "drawing-reviewer", "safety-reviewer")
    slip = clerk.call("record-consultation", "disclosure-print",
                      {"code": "consult-disclosure", "topic": "extension"})
    owner.call("claim-consultation", "disclosure-claim",
               {"consultation": slip["consultation"], "claim_card": slip["claim_card"]})
    drawing = material_hash("合成披露核对图纸")
    safety = material_hash("合成披露核对安全材料")
    case_view = owner.call("view-case", "disclosure-read", {"case": "consult-disclosure"})
    owner.call("attach-material", "disclosure-attach-drawing", {
        "case": "consult-disclosure", "version": case_view["version"],
        "category": "drawing", "digest": drawing,
    })
    owner.call("attach-material", "disclosure-attach-safety", {
        "case": "consult-disclosure", "version": owner.call(
            "view-case", "disclosure-read-two", {"case": "consult-disclosure"})["version"],
        "category": "safety", "digest": safety,
    })
    opened_permit = "permit-opened-disclosure"
    withdrawn_permit = "permit-withdrawn-disclosure"
    owner.call("grant-review", "disclosure-grant-open", {
        "case": "consult-disclosure",
        "version": owner.call("view-case", "disclosure-read-three", {"case": "consult-disclosure"})["version"],
        "category": "drawing", "reviewer": "drawing-reviewer",
        "permission": opened_permit, "expires": clock[0] + 960,
    })
    owner.call("grant-review", "disclosure-grant-withdraw", {
        "case": "consult-disclosure",
        "version": owner.call("view-case", "disclosure-read-four", {"case": "consult-disclosure"})["version"],
        "category": "safety", "reviewer": "safety-reviewer",
        "permission": withdrawn_permit, "expires": clock[0] + 960,
    })
    clients["drawing-reviewer"].call("open-review", "disclosure-open", {"permission": opened_permit})
    clients["drawing-reviewer"].call("enter-finding", "disclosure-finding", {
        "permission": opened_permit, "digest": drawing,
        "result": "verified", "reason": "source_confirmed",
    })
    owner.call("revoke-review", "disclosure-revoke", {"permission": withdrawn_permit})
    try:
        clients["safety-reviewer"].call("open-review", "disclosure-open-after-revoke",
                                        {"permission": withdrawn_permit})
    except Refusal as err:
        ensure(err.code == "permission_unavailable", "撤回后的读取未被拦截")
    else:
        raise RuntimeError("撤回后的授权仍然被披露")
    event_time = clock[0]
    clock[0] += 120
    now = clock[0]
    refresh("resident-alpha", "desk-coordinator", "drawing-office-auditor", "safety-office-auditor")

    def reconcile(code, permit, auditor_code, lo, hi):
        refresh("resident-alpha", "desk-coordinator", auditor_code)
        check = owner.call("request-disclosure", f"disclosure-req-{code}", {
            "check": code, "permission": permit, "window_start": lo, "window_end": hi,
        })
        confirmed = coordinator.call("confirm-disclosure", f"disclosure-confirm-{code}", {"check": code})
        ensure(confirmed["state"] == "coordinator_confirmed", "协调员核对状态有误")
        attested = clients[auditor_code].call("attest-disclosure", f"disclosure-attest-{code}", {"check": code})
        ensure(attested["state"] == "attested", "审计员确认状态有误")
        return check

    opened_check = reconcile("check-opened", opened_permit, "drawing-office-auditor", start, now)
    opened_doc = coordinator.call("issue-disclosure", "disclosure-issue-opened", {
        "check": "check-opened", "statement": "statement-opened",
    })
    ensure(opened_doc["payload"]["conclusion"] == "opened_within_validity", "已打开授权的结论有误")
    ensure(len(opened_doc["payload"]["disclosures"]) == 1, "打开事实数量有误")
    ensure(opened_doc["payload"]["findings"][0]["at"] == event_time, "结论事实未进入说明")
    ensure(drawing not in str(opened_doc) and safety not in str(opened_doc), "说明泄露了材料摘要")

    withdrawn_check = reconcile("check-withdrawn", withdrawn_permit, "safety-office-auditor", start, now)
    withdrawn_doc = coordinator.call("issue-disclosure", "disclosure-issue-withdrawn", {
        "check": "check-withdrawn", "statement": "statement-withdrawn",
    })
    payload = withdrawn_doc["payload"]
    ensure(payload["conclusion"] == "withdrawn_requests_not_disclosed", "撤回授权的结论有误")
    ensure(payload["disclosures"] == [], "撤回后不应出现打开事实")
    notice_codes = {item["code"] for item in payload["notices"]}
    ensure("refusal_attempts_not_recorded" in notice_codes, "缺少拒绝未登记的限制说明")
    ensure(desk.verify_disclosure({"payload": payload, "signature": withdrawn_doc["signature"]})["valid"],
           "撤回说明无法离线核对")

    # 撤回之后再申请一次核对，并把范围延伸到说明出具时刻之后，当日只能标记无法判定。
    later_check = reconcile("check-later", withdrawn_permit, "safety-office-auditor", start, now + 7200)
    pending = coordinator.call("issue-disclosure", "disclosure-issue-later", {
        "check": "check-later", "statement": "statement-later",
    })
    ensure(pending["payload"]["conclusion"] == "indeterminate_at_cutoff", "跨截至时刻的结论有误")
    ensure(pending["payload"]["window_complete"] is False, "未完成窗口的标记有误")

    # 更正说明沿用同一申请引用：窗口闭合后重新走两人确认，保留原证明并写清前后差异。
    refresh("resident-alpha", "desk-coordinator", "safety-office-auditor")
    correction = owner.call("request-disclosure", "disclosure-req-correction", {
        "check": "check-correction", "permission": withdrawn_permit,
        "window_start": start, "window_end": now,
        "supersedes": "statement-later", "reason": "range_clarification",
    })
    ensure(correction["supersedes"] == "statement-later", "更正申请未引用原说明")
    coordinator.call("confirm-disclosure", "disclosure-confirm-correction", {"check": "check-correction"})
    clients["safety-office-auditor"].call("attest-disclosure", "disclosure-attest-correction",
                                   {"check": "check-correction"})
    corrected = coordinator.call("issue-disclosure", "disclosure-issue-correction", {
        "check": "check-correction", "statement": "statement-corrected",
    })
    body = corrected["payload"]
    ensure(body["supersedes"] == "statement-later", "更正说明未保留原证明引用")
    ensure(body["difference"]["conclusion_before"] == "indeterminate_at_cutoff"
           and body["difference"]["conclusion_after"] == "withdrawn_requests_not_disclosed",
           "更正差异未说明前后结论")
    original = owner.call("view-disclosure", "disclosure-view-original", {"statement": "statement-later"})
    ensure(original["status"] == "superseded" and original["successor"] == "statement-corrected",
           "原说明应可随原答复再次查看并标注已被更正")
    again = owner.call("view-disclosure", "disclosure-view-corrected", {"statement": "statement-corrected"})
    ensure(again["status"] == "current", "更正后的说明状态有误")
    ensure(desk.verify_disclosure(corrected)["valid"], "更正说明无法离线核对")
    ensure(desk.inspect()["ok"], "披露核对后的离线对账失败")
    ensure(owner.call("view-case", "disclosure-case-still-live",
                      {"case": "consult-disclosure"})["state"] == "collecting", "核对申请不应停止普通办理")
    return {"opened": opened_doc["payload"]["conclusion"],
            "withdrawn": withdrawn_doc["payload"]["conclusion"],
            "pending": pending["payload"]["conclusion"],
            "correction": body["difference"],
            "checks": [opened_check["check"], withdrawn_check["check"], later_check["check"], correction["check"]]}


def run_workflow(desk, clients, now):
    clerk, owner = clients["desk-clerk"], clients["resident-alpha"]
    auditor, coordinator = clients["desk-auditor"], clients["desk-coordinator"]
    slip = clerk.call("record-consultation", "console-print", {"code": "consult-demo", "topic": "extension"})
    claim = {"consultation": slip["consultation"], "claim_card": slip["claim_card"]}
    consumed = owner.call("claim-consultation", "accept-card", claim)
    ensure(owner.call("claim-consultation", "accept-card", claim) == consumed, "重试未保留认领结果")
    groups = [("household", "house-reviewer"), ("drawing", "drawing-reviewer"), ("safety", "safety-reviewer")]
    confirm_group(now, clients, groups, 1)
    before = owner.call("view-case", "read-before", {"case": consumed["case"]})
    ensure(all(row["status"] == "verified" for row in before["items"]), "首轮材料未全部核验")
    issue = coordinator.call("issue-certificate", "sign-first", {
        "case": consumed["case"], "version": before["version"], "certificate": "first-document",
    })
    ensure(desk.verify(issue)["status"] == "current", "首轮签章无法核对")
    owner.call("reopen-case", "begin-correction", {"case": consumed["case"], "version": before["version"] + 1})
    ensure(desk.verify(issue)["status"] == "historical", "补正后旧公告状态有误")
    confirm_group(now, clients, [("drawing", "drawing-reviewer")], 2)
    after = coordinator.call("view-case", "read-correction", {"case": consumed["case"]})
    ensure(all("digest" not in kind for kind in after["items"]), "协调端看到受控摘要")
    second = coordinator.call("issue-certificate", "sign-second", {
        "case": consumed["case"], "version": after["version"], "certificate": "second-document",
    })
    try:
        clients["safety-reviewer"].call("open-review", "other-field", {"permission": "permit-drawing-2"})
    except Refusal as err:
        ensure(err.code == "forbidden", "跨类别试查结果不符")
    else:
        raise RuntimeError("跨类别读取了未授权材料")
    audits = auditor.call("view-audit", "report-audit", {"limit": 100})
    final = desk.inspect()
    ensure(final["ok"] and desk.verify(second)["status"] == "current", "业务状态或审计链核对失败")
    return {"case": consumed["case"], "current": second["payload"], "old": desk.verify(issue), "integrity": final,
            "visible_audit_entries": len(audits["items"])}


def run():
    with TemporaryDirectory(prefix="marketdesk-demo-") as path:
        database = Store(Path(path) / "demo.sqlite3")
        database.initialize()
        clock = [int(time.time())]
        service = Desk(database, secrets.token_bytes(32), lambda: clock[0])
        manifest = fixture()
        service.import_registry(manifest)
        with Server(0, service) as server:
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
            thread.start()
            try:
                clients = {}
                for person in manifest["people"]:
                    response = Client(server.server_port).post("/v1/session", {
                        "code": person["code"], "password": person["password"],
                    })
                    client = Client(server.server_port, response["session"])
                    client.post("/v1/recheck", {"password": person["password"]})
                    clients[person["code"]] = client
                outcome = run_workflow(service, clients, clock[0])
                clock[0] += 300
                passwords = {person["code"]: person["password"] for person in manifest["people"]}
                outcome["disclosure"] = run_disclosure(service, clients, clock, passwords)
                return outcome
            finally:
                server.shutdown()
                thread.join(timeout=3)
