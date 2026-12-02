"""居民本人申请的披露核对：协调员核对授权状态，参与机构审计员核对披露事实。

一次核对申请固定一项授权和一个左闭右开的时间范围。协调员与审计员在同一申请行
上先后确认，出具的说明只描述该授权在该范围内的记录事实，不包含材料摘要、其他
居民数据或机构完整审计流。被拒绝的打开尝试本系统不留记录，因此凡依赖记录缺席
的结论都同时给出限制说明，缺席不被解释为“从未请求”。
"""

from hashlib import sha256
import hmac
import json

from . import audit, identity, materials, review
from .contracts import (
    canonical, choose, digest, fields, fingerprint, forbidden, identifier, integer, missing, refuse, stale,
)

DOMAIN = b"marketdesk/disclosure-statement/v1\0"
MAX_WINDOW = 31 * 86_400
CORRECTION_REASONS = frozenset({"later_change", "correction_of_error", "range_clarification"})
NOTICES = {
    "refusal_attempts_not_recorded": "系统不登记被拒绝的打开尝试，记录缺席不能证明从未发生请求。",
    "no_open_recorded": "所选时间范围内未记录到授权打开；缺席不能证明核验员从未尝试请求。",
    "withdrawn_requests_not_disclosed": "授权撤回后没有已记录的披露；撤回后的拒绝尝试未登记，不能据此证明没有请求。",
    "indeterminate_at_cutoff": "所选范围的截止时刻晚于说明截至时刻，范围内后续事项当日无法从现有记录判定。",
}
CONCLUSIONS = frozenset({
    "no_open_recorded", "opened_within_validity",
    "withdrawn_requests_not_disclosed", "indeterminate_at_cutoff",
})


def sign(key, payload):
    return hmac.new(key, DOMAIN + canonical(payload).encode(), sha256).hexdigest()


def check_row(db, code):
    row = db.execute(
        "SELECT * FROM disclosure_checks WHERE code=?", (identifier(code, "核对编号"),),
    ).fetchone()
    if row is None:
        missing()
    return row


def statement_row(db, code):
    row = db.execute(
        "SELECT * FROM disclosure_statements WHERE code=?", (identifier(code, "说明编号"),),
    ).fetchone()
    if row is None:
        missing()
    return row


def scope_fingerprint(permission_code, start, end):
    return fingerprint({"permission": permission_code, "window_start": start, "window_end": end})


def read_window(data, now):
    start = integer(data["window_start"], "范围开始")
    end = integer(data["window_end"], "范围结束")
    if not start < end <= start + MAX_WINDOW:
        refuse("disclosure_window", "核对时段须为正且最多 31 天")
    if start > now:
        refuse("disclosure_window", "范围开始不能晚于当前时刻")
    return start, end


def check_view(db, row):
    item = {
        "check": row["code"], "case": row["case_id"], "permission": row["permission"],
        "window_start": row["window_start"], "window_end": row["window_end"], "state": row["state"],
        "created": row["created"], "changed": row["changed"],
        "supersedes": row["replaces"], "correction_reason": row["correction_reason"],
    }
    issued = db.execute(
        "SELECT code FROM disclosure_statements WHERE check_code=? ORDER BY seq DESC LIMIT 1",
        (row["code"],),
    ).fetchone()
    if issued:
        item["statement"] = issued["code"]
    return item


def authorization_snapshot(permit, now):
    view = review.permission_view(permit, now)
    return {
        "permission": view["permission"], "case": view["case"], "category": view["category"],
        "material_revision": view["material_revision"], "reviewer": permit["reviewer"],
        "office": permit["office"], "issued": permit["issued"], "expires": view["expires"],
        "opened": permit["opened"], "ended": permit["ended"], "state": view["state"],
        "reason": view["reason"],
    }


def request(db, who, now, data):
    fields(data, ("check", "permission", "window_start", "window_end"), ("supersedes", "reason"))
    if who.role != "resident":
        forbidden()
    identity.require_fresh(db, who, now)
    code = identifier(data["check"], "核对编号")
    if db.execute("SELECT 1 FROM disclosure_checks WHERE code=?", (code,)).fetchone():
        stale("disclosure_exists", "核对编号已使用")
    permit = review.read_permission(db, data["permission"])
    if permit["owner"] != who.code:
        forbidden()
    case = materials.case(db, permit["case_id"])
    start, end = read_window(data, now)
    replaces = None
    reason = None
    if "supersedes" in data:
        previous = statement_row(db, data["supersedes"])
        if previous["owner"] != who.code:
            forbidden()
        prior_check = check_row(db, previous["check_code"])
        if prior_check["permission"] != permit["code"]:
            stale("disclosure_scope", "更正说明必须针对同一项授权")
        replaces = previous["code"]
        reason = choose(data.get("reason", ""), CORRECTION_REASONS, "更正原因")
    db.execute(
        """INSERT INTO disclosure_checks(code,case_id,owner,permission,window_start,window_end,scope_fingerprint,
                                          state,replaces,correction_reason,created,changed,office)
           VALUES(?,?,?,?,?,?,?,'requested',?,?,?,?,?)""",
        (code, case["code"], who.code, permit["code"], start, end,
         scope_fingerprint(permit["code"], start, end), replaces, reason, now, now, case["office"]),
    )
    audit.log(db, now, who.code, "disclosure_requested", code, cid=case["code"],
              offices=(case["office"],),
              detail={"permission": permit["code"], "window_start": start, "window_end": end,
                      **({"supersedes": replaces} if replaces else {})})
    return check_view(db, check_row(db, code))


def require_state(row, expected):
    if row["state"] != expected:
        stale("disclosure_state", "该核对申请的当前状态不允许此操作")


def confirm(db, who, now, data):
    fields(data, ("check",))
    row = check_row(db, data["check"])
    case = materials.case(db, row["case_id"])
    if who.role != "coordinator" or who.office != case["office"]:
        forbidden()
    identity.require_fresh(db, who, now)
    require_state(row, "requested")
    permit = review.read_permission(db, row["permission"])
    if permit["case_id"] != row["case_id"] or permit["owner"] != row["owner"]:
        stale("disclosure_scope", "授权与核对申请的范围不再一致")
    snapshot = authorization_snapshot(permit, now)
    db.execute(
        """UPDATE disclosure_checks SET state='coordinator_confirmed',coordinator=?,office=?,confirmed_at=?,
               changed=?,authorization_snapshot=? WHERE code=?""",
        (who.code, who.office, now, now, canonical(snapshot), row["code"]),
    )
    audit.log(db, now, who.code, "disclosure_confirmed", row["code"], cid=row["case_id"],
              offices=(who.office,), detail={"permission": row["permission"], "state": snapshot["state"]})
    return check_view(db, check_row(db, row["code"])) | {"authorization": snapshot}


def assemble_facts(db, row, permit):
    """从审计员本机构可见且主体恰为该授权的事件中提取打开、退回和结束事实。"""
    events = db.execute(
        """SELECT a.occurred,a.action,a.details FROM audit a
           JOIN audience v ON v.seq=a.seq
           WHERE v.office=? AND a.subject=? AND a.occurred>=? AND a.occurred<?
           ORDER BY a.seq""",
        (permit["office"], permit["code"], row["window_start"], row["window_end"]),
    ).fetchall()
    openings, returns, endings = [], [], []
    granted = None
    for event in events:
        details = json.loads(event["details"])
        if event["action"] == "material_disclosed":
            openings.append({"at": event["occurred"]})
        elif event["action"] == "review_returned":
            returns.append({"at": event["occurred"], "reason": details.get("reason")})
        elif event["action"] == "permission_ended":
            endings.append({"at": event["occurred"], "reason": details.get("reason")})
        elif event["action"] == "permission_granted":
            granted = event["occurred"]
    finding_rows = db.execute(
        """SELECT seq,result,reason,decided FROM findings
           WHERE permission=? AND decided>=? AND decided<? ORDER BY seq""",
        (permit["code"], row["window_start"], row["window_end"]),
    ).fetchall()
    findings = [{"seq": item["seq"], "at": item["decided"], "result": item["result"],
                 "reason": item["reason"]} for item in finding_rows]
    return {"granted": granted, "openings": openings, "returns": returns,
            "endings": endings, "findings": findings}


def attest(db, who, now, data):
    fields(data, ("check",))
    row = check_row(db, data["check"])
    if who.role != "auditor":
        forbidden()
    if row["state"] not in {"coordinator_confirmed", "attested"}:
        stale("disclosure_state", "该核对申请的当前状态不允许此操作")
    permit = review.read_permission(db, row["permission"])
    if who.office != permit["office"]:
        forbidden()
    identity.require_fresh(db, who, now)
    if scope_fingerprint(permit["code"], row["window_start"], row["window_end"]) != row["scope_fingerprint"]:
        stale("disclosure_scope", "授权与核对申请的范围不再一致")
    facts = assemble_facts(db, row, permit)
    tail = db.execute("SELECT seq,fingerprint FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
    record = {
        "at": now, "auditor": who.code, "office": who.office,
        "scope": {"permission": permit["code"], "window_start": row["window_start"],
                  "window_end": row["window_end"]},
        "audit_tail": tail["seq"] if tail else 0, "facts": facts,
    }
    db.execute(
        """UPDATE disclosure_checks SET state='attested',auditor=?,auditor_office=?,attested_at=?,
               audit_tail=?,attestation=?,changed=? WHERE code=?""",
        (who.code, who.office, now, record["audit_tail"], canonical(record), now, row["code"]),
    )
    audit.log(db, now, who.code, "disclosure_attested", row["code"], cid=row["case_id"],
              offices=(who.office, row["office"]),
              detail={"permission": row["permission"], "openings": len(facts["openings"]),
                      "findings": len(facts["findings"]), "audit_tail": record["audit_tail"]})
    return check_view(db, check_row(db, row["code"])) | {"attestation": record}


def conclude(row, permit, facts, now):
    if row["window_end"] > now:
        return "indeterminate_at_cutoff"
    if facts["openings"]:
        return "opened_within_validity"
    withdrew = (
        permit["state"] == "withdrawn" and permit["close_reason"] == "resident_withdrew"
        and permit["ended"] is not None
        and row["window_start"] <= permit["ended"] < row["window_end"]
    )
    if withdrew:
        return "withdrawn_requests_not_disclosed"
    return "no_open_recorded"


def notices_for(conclusion):
    items = [{"code": "refusal_attempts_not_recorded",
              "text": NOTICES["refusal_attempts_not_recorded"]}]
    if conclusion != "opened_within_validity":
        items.append({"code": conclusion, "text": NOTICES.get(conclusion, NOTICES["no_open_recorded"])})
    return items


def statement_difference(previous, current):
    old_openings = {item["at"] for item in previous["disclosures"]}
    old_findings = {item["seq"] for item in previous["findings"]}
    return {
        "previous_statement": previous["statement"],
        "window_before": previous["window"],
        "window_after": current["window"],
        "window_changed": previous["window"] != current["window"],
        "conclusion_before": previous["conclusion"],
        "conclusion_after": current["conclusion"],
        "authorization_state_before": previous["authorization"]["state"],
        "authorization_state_after": current["authorization"]["state"],
        "added_disclosures": [item for item in current["disclosures"] if item["at"] not in old_openings],
        "added_findings": [item for item in current["findings"] if item["seq"] not in old_findings],
    }


def issue(db, who, now, data, key):
    fields(data, ("check", "statement"))
    row = check_row(db, data["check"])
    case = materials.case(db, row["case_id"])
    if who.role != "coordinator" or who.office != case["office"]:
        forbidden()
    identity.require_fresh(db, who, now)
    require_state(row, "attested")
    permit = review.read_permission(db, row["permission"])
    facts = assemble_facts(db, row, permit)
    stored = json.loads(row["attestation"])
    # 授权结束（撤回、过期、停用）可能发生在审计确认之后，属于允许的后续变化，
    # 由 authorization 快照差异与 endings 反映；新的打开、退回或结论必须重新确认。
    substantive = ("openings", "returns", "findings", "granted")
    if any(stored["facts"][name] != facts[name] for name in substantive):
        stale("disclosure_reattest_required", "核对范围内出现新记录，请由审计员重新确认")
    code = identifier(data["statement"], "说明编号")
    if db.execute("SELECT 1 FROM disclosure_statements WHERE code=?", (code,)).fetchone():
        stale("statement_exists", "说明编号已使用")
    earlier = db.execute(
        """SELECT count(*) FROM disclosure_statements s JOIN disclosure_checks c ON c.code=s.check_code
           WHERE c.permission=?""",
        (permit["code"],),
    ).fetchone()[0]
    snapshot_now = authorization_snapshot(permit, now)
    snapshot_then = json.loads(row["authorization_snapshot"])
    changed_fields = [name for name in snapshot_now if snapshot_now[name] != snapshot_then[name]]
    conclusion = conclude(row, permit, facts, now)
    body = {
        "format": 1,
        "statement": code,
        "check": row["code"],
        "case": case["code"],
        "owner": row["owner"],
        "office": case["office"],
        "permission": {
            "permission": permit["code"], "category": permit["category"],
            "material_revision": permit["material_revision"], "reviewer": permit["reviewer"],
            "office": permit["office"], "issued": permit["issued"], "expires": permit["expires"],
        },
        "window": {"start": row["window_start"], "end": row["window_end"]},
        "issued": now,
        "cutoff": now,
        "window_complete": row["window_end"] <= now,
        "version": earlier + 1,
        "authorization": snapshot_now,
        "subsequent_change": bool(changed_fields),
        "changed_fields": changed_fields,
        "disclosures": facts["openings"],
        "returns": facts["returns"],
        "endings": facts["endings"],
        "findings": facts["findings"],
        "conclusion": conclusion,
        "notices": notices_for(conclusion),
    }
    if row["replaces"]:
        previous = statement_row(db, row["replaces"])
        prior_payload = json.loads(previous["payload"])
        body["supersedes"] = previous["code"]
        body["correction_reason"] = row["correction_reason"]
        body["difference"] = statement_difference(prior_payload, body)
    mark = sign(key, body)
    db.execute(
        """INSERT INTO disclosure_statements(code,check_code,owner,office,version,supersedes,issuer,issued,
                                              cutoff,payload,signature)
           VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
        (code, row["code"], row["owner"], case["office"], earlier + 1, row["replaces"],
         who.code, now, now, canonical(body), mark),
    )
    db.execute(
        "UPDATE disclosure_checks SET state='statement_issued',changed=? WHERE code=?", (now, row["code"]),
    )
    audit.log(db, now, who.code, "disclosure_issued", code, cid=case["code"], offices=(case["office"],),
              detail={"check": row["code"], "permission": row["permission"], "conclusion": conclusion,
                      "version": earlier + 1, **({"supersedes": row["replaces"]} if row["replaces"] else {})})
    return {"payload": body, "signature": mark}


def may_view(who, row, permit):
    if who.role == "resident":
        return who.code == row["owner"]
    if who.role == "coordinator":
        return who.office == row["office"]
    if who.role == "auditor":
        return who.office == permit["office"]
    return False


def view(db, who, now, data):
    fields(data, ("statement",))
    row = statement_row(db, data["statement"])
    check = check_row(db, row["check_code"])
    permit = review.read_permission(db, check["permission"])
    if not may_view(who, row, permit):
        missing()
    successor = db.execute(
        "SELECT code FROM disclosure_statements WHERE supersedes=? ORDER BY seq LIMIT 1", (row["code"],),
    ).fetchone()
    return {"payload": json.loads(row["payload"]), "signature": row["signature"],
            "status": "superseded" if successor else "current",
            "successor": successor["code"] if successor else None}


def list_checks(db, who, now, data):
    fields(data, optional=("after", "limit", "state", "case"))
    after = identifier(data["after"], "游标") if "after" in data else ""
    limit = integer(data.get("limit", 30), "页长", low=1, high=100)
    if who.role == "resident":
        where, args = "c.owner=?", [who.code]
    elif who.role == "coordinator":
        where, args = "c.office=?", [who.office]
    elif who.role == "auditor":
        where, args = "p.office=?", [who.office]
    else:
        forbidden()
    if "state" in data:
        chosen = choose(data["state"],
                        {"requested", "coordinator_confirmed", "attested", "statement_issued"}, "核对状态")
        where += " AND c.state=?"
        args.append(chosen)
    if "case" in data:
        where += " AND c.case_id=?"
        args.append(identifier(data["case"], "申请编号"))
    rows = db.execute(
        f"""SELECT c.* FROM disclosure_checks c
            JOIN permissions p ON p.code=c.permission
            WHERE {where} AND c.code>? ORDER BY c.code LIMIT ?""",
        (*args, after, limit + 1),
    ).fetchall()
    entries = [check_view(db, item) for item in rows[:limit]]
    return {"items": entries, "next_after": entries[-1]["check"] if len(rows) > limit else None}


def verify(db, document, key):
    fields(document, ("payload", "signature"))
    body = document["payload"]
    fields(body, ("format", "statement", "check", "case", "owner", "office", "permission", "window",
                  "issued", "cutoff", "version", "authorization", "subsequent_change", "changed_fields",
                  "disclosures", "returns", "endings", "findings", "conclusion", "notices"),
           ("window_complete", "supersedes", "correction_reason", "difference"))
    supplied = digest(document["signature"])
    if not hmac.compare_digest(supplied, sign(key, body)):
        return {"valid": False, "reason": "signature"}
    identifier(body["statement"], "说明编号")
    if body["conclusion"] not in CONCLUSIONS:
        return {"valid": False, "reason": "format"}
    row = db.execute("SELECT * FROM disclosure_statements WHERE code=?", (body["statement"],)).fetchone()
    if not row or row["payload"] != canonical(body) or not hmac.compare_digest(row["signature"], supplied):
        return {"valid": False, "reason": "unknown_receipt"}
    successor = db.execute(
        "SELECT code FROM disclosure_statements WHERE supersedes=? ORDER BY seq LIMIT 1", (row["code"],),
    ).fetchone()
    return {"valid": True, "statement": row["code"], "check": row["check_code"],
            "version": body["version"], "status": "superseded" if successor else "current",
            "successor": successor["code"] if successor else None}
