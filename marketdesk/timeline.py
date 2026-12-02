"""按案件身份重建已发生的咨询认领后事件，不推测原材料。"""

import json

from . import materials
from .contracts import ROLE_CATEGORY, category, choose, fields, forbidden, integer, missing
from .views import case_access

MATERIAL_EVENTS = {
    "material_attached", "permission_granted", "permission_ended",
    "material_disclosed", "finding_entered", "review_returned",
}
DISCLOSURE_EVENTS = {
    "disclosure_requested", "disclosure_confirmed", "disclosure_attested", "disclosure_issued",
}
EVENTS = MATERIAL_EVENTS | DISCLOSURE_EVENTS | {
    "consultation_claimed", "case_closed", "case_reopened", "certificate_issued"}


def query_policy(db, who, row):
    if case_access(who, row):
        return "", ()
    if who.role in ROLE_CATEGORY:
        matched = db.execute(
            "SELECT 1 FROM permissions WHERE case_id=? AND reviewer=? LIMIT 1",
            (row["code"], who.code),
        ).fetchone()
        if matched:
            return """AND EXISTS(
                 SELECT 1 FROM permissions p WHERE p.case_id=a.case_id
                  AND p.code=a.subject AND p.reviewer=?)""", (who.code,)
    missing()


def visible_details(who, details):
    if who.role == "coordinator":
        return {field: details[field] for field in
                ("category", "revision", "cycle", "previous_cycle", "covered", "result", "expires")
                if field in details}
    return details


def list_events(db, who, now, data):
    fields(data, ("case",), ("after", "limit", "kind", "category"))
    row = materials.case(db, data["case"])
    criterion, auth = query_policy(db, who, row)
    after = integer(data.get("after", 0), "游标", high=2**63 - 1)
    limit = integer(data.get("limit", 40), "页长", low=1, high=100)
    where = ["a.case_id=?", "a.seq>?"]
    args = [row["code"], after]
    if "kind" in data:
        kind = choose(data["kind"], EVENTS, "事件类型")
        where.append("a.action=?")
        args.append(kind)
    if "category" in data:
        selected = category(data["category"])
        if who.role in ROLE_CATEGORY and selected != ROLE_CATEGORY[who.role]:
            forbidden()
        where.append("json_extract(a.details,'$.category')=?")
        args.append(selected)
    predicate = " AND ".join(where)
    rows = db.execute(
        f"""SELECT a.seq,a.occurred,a.action,a.actor,a.subject,a.details
            FROM audit a WHERE {predicate} {criterion} ORDER BY a.seq LIMIT ?""",
        (*args, *auth, limit + 1),
    ).fetchall()
    results = [dict(item) | {"details": visible_details(who, json.loads(item["details"]))} for item in rows[:limit]]
    return {"items": results, "next_after": results[-1]["seq"] if len(rows) > limit else None}


def cycle_comparison(db, who, now, data):
    fields(data, ("case", "from_cycle", "to_cycle"))
    row = materials.case(db, data["case"])
    if not case_access(who, row):
        missing()
    first = integer(data["from_cycle"], "原入证轮次", low=1)
    second = integer(data["to_cycle"], "目标入证轮次", low=first + 1)
    docs = db.execute(
        "SELECT cycle,payload FROM certificates WHERE case_id=? AND cycle IN (?,?) ORDER BY cycle",
        (row["code"], first, second),
    ).fetchall()
    if len(docs) != 2:
        missing()
    entries = [
        {item["category"]: (item["revision"], item["finding"]) for item in json.loads(doc["payload"])["checks"]}
        for doc in docs
    ]
    before, after = entries
    changes = []
    for key in sorted(set(before) | set(after)):
        left, right = before.get(key), after.get(key)
        changes.append({
            "category": key, "previous_revision": left[0] if left else None,
            "current_revision": right[0] if right else None,
            "same_finding": left == right,
        })
    return {"case": row["code"], "from_cycle": first, "to_cycle": second, "changes": changes}
