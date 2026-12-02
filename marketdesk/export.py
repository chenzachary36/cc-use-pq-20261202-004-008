"""将机构有权查阅的审计片段生成独立可复核的签章件。"""

import hashlib
import hmac
import json

from . import audit, identity
from .contracts import canonical, digest, fields, forbidden, identifier, integer, refuse

DOMAIN = b"marketdesk/audit-selection/v1\0"
MAXIMUM_EVENTS = 180
TIME_RANGE = 31 * 86_400


def sign(key, bundle):
    return hmac.digest(key, DOMAIN + canonical(bundle).encode(), hashlib.sha256).hex()


def selection(data):
    fields(data, ("start", "end"), ("case",))
    start = integer(data["start"], "开始时刻")
    finish = integer(data["end"], "结束时刻")
    if not start < finish <= start + TIME_RANGE:
        refuse("export_window", "导出时段须为正且最多 31 天")
    case = identifier(data["case"], "申请编号") if "case" in data else None
    return start, finish, case


def present(row):
    return {
        "seq": row["seq"], "at": row["occurred"], "event": row["action"], "actor": row["actor"],
        "subject": row["subject"], "case": row["case_id"], "details": json.loads(row["details"]),
        "fingerprint": row["fingerprint"],
    }


def make(db, who, now, data, key):
    if who.role != "auditor":
        forbidden()
    identity.require_fresh(db, who, now)
    start, end, scope = selection(data)
    values = [who.office, start, end]
    criterion = ""
    if scope is not None:
        criterion = " AND a.case_id=?"
        values.append(scope)
    rows = db.execute(
        f"""SELECT a.* FROM audit a JOIN audience v ON a.seq=v.seq
            WHERE v.office=? AND a.occurred>=? AND a.occurred<? {criterion}
            ORDER BY a.seq LIMIT ?""",
        (*values, MAXIMUM_EVENTS + 1),
    ).fetchall()
    if len(rows) > MAXIMUM_EVENTS:
        refuse("too_many_events", "所选时段的记录过多，请缩小范围", 422)
    tail = db.execute("SELECT seq,fingerprint FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
    body = {
        "format": 1, "office": who.office, "issued": now, "selection": dict(data),
        "tail": tail["seq"] if tail else 0, "head": tail["fingerprint"] if tail else audit.GENESIS,
        "events": [present(event) for event in rows],
    }
    mark = sign(key, body)
    audit.log(db, now, who.code, "audit_selected", who.office, offices=(who.office,),
              detail={"covered": len(rows), "start": start, "end": end, "tail": body["tail"]})
    return {"bundle": body, "signature": mark}


def check_event(prev, tail, item, start, end, scope):
    fields(item, ("seq", "at", "event", "actor", "subject", "case", "details", "fingerprint"))
    number = integer(item["seq"], "事件序号", low=1, high=2**63 - 1)
    when = integer(item["at"], "事件时刻")
    if not prev < number <= tail or not start <= when < end or (scope is not None and item["case"] != scope):
        refuse("export_event_scope", "导出文件的记录超出已签范围")
    digest(item["fingerprint"])
    return number


def verify(db, document, key):
    fields(document, ("bundle", "signature"))
    bundle = document["bundle"]
    fields(bundle, ("format", "office", "issued", "selection", "tail", "head", "events"))
    supplied = digest(document["signature"])
    if not hmac.compare_digest(supplied, sign(key, bundle)):
        return {"valid": False, "reason": "signature"}
    integer(bundle["format"], "格式版本", low=1, high=1)
    office = identifier(bundle["office"], "机构")
    integer(bundle["issued"], "签发时间")
    tail = integer(bundle["tail"], "导出水位", high=2**63 - 1)
    head = digest(bundle["head"])
    start, end, scope = selection(bundle["selection"])
    items = bundle["events"]
    if not isinstance(items, list) or len(items) > MAXIMUM_EVENTS:
        refuse("export_limit", "导出文件的事件数量无效")
    checkpoint = db.execute("SELECT fingerprint FROM audit WHERE seq=?", (tail,)).fetchone()
    correct_head = checkpoint[0] if checkpoint else audit.GENESIS if tail == 0 else None
    if head != correct_head:
        return {"valid": False, "reason": "source_head"}
    previous = 0
    for event in items:
        previous = check_event(previous, tail, event, start, end, scope)
        actual = db.execute(
            """SELECT a.* FROM audit a JOIN audience v ON a.seq=v.seq
               WHERE v.office=? AND a.seq=?""",
            (office, previous),
        ).fetchone()
        if actual is None or present(actual) != event:
            return {"valid": False, "reason": "source_event"}
    return {"valid": True, "office": office, "events": len(items), "tail": tail}
