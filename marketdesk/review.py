"""按人、用途、材料版本和时限核对授权，记录不可改写的结论。"""

from . import audit, identity, materials
from .contracts import ROLE_CATEGORY, category, choose, digest, fields, forbidden, identifier, integer, missing, stale

MAX_HOURS = 48
REASONS = {
    "verified": {"source_confirmed"},
    "needs_correction": {"document_unreadable", "identifier_disagrees", "signature_absent"},
}


def read_permission(db, code):
    row = db.execute("SELECT * FROM permissions WHERE code=?", (identifier(code, "授权编号"),)).fetchone()
    if row is None:
        missing()
    return row


def reviewer_role(db, resident_case, target, now, kind):
    person = identity.lookup(db, target)
    if not identity.available(person) or ROLE_CATEGORY.get(person["role"]) != kind:
        forbidden()
    if identity.office(db, resident_case["office"])["area"] != person["area"]:
        forbidden()
    return person


def grant(db, who, now, data):
    fields(data, ("case", "version", "category", "reviewer", "permission", "expires"))
    row = materials.case(db, data["case"])
    materials.owner(who, row)
    identity.require_fresh(db, who, now)
    materials.accepting(row)
    materials.check_version(row, data["version"])
    kind = category(data["category"])
    reviewer = reviewer_role(db, row, identifier(data["reviewer"], "核验人"), now, kind)
    item = materials.current(db, row["code"], kind)
    if item is None:
        stale("missing_material", "请先提交对应材料摘要")
    if materials.latest_finding(db, row["code"], kind, item["revision"]):
        stale("material_already_checked", "该版材料已有结论，补正需先提交新版")
    code = identifier(data["permission"], "授权编号")
    end = integer(data["expires"], "授权截止", low=now + 1, high=now + MAX_HOURS * 3600)
    active = db.execute(
        """SELECT * FROM permissions WHERE case_id=? AND category=? AND state IN ('issued','viewed')""",
        (row["code"], kind),
    ).fetchone()
    if active:
        if active["expires"] > now:
            stale("permission_open", "当前类别已有待用授权")
        materials.withdraw_matching(db, now, "code=?", (active["code"],), "expired")
    if db.execute("SELECT 1 FROM permissions WHERE code=?", (code,)).fetchone():
        stale("permission_exists", "授权编号已使用")
    db.execute(
        """INSERT INTO permissions(code,case_id,owner,reviewer,office,category,material_revision,
                                   material_digest,issued,expires,state)
           VALUES(?,?,?,?,?,?,?,?,?,?,'issued')""",
        (code, row["code"], who.code, reviewer["code"], reviewer["office"], kind,
         item["revision"], item["digest"], now, end),
    )
    audit.log(db, now, who.code, "permission_granted", code, cid=row["code"],
              offices=(row["office"], reviewer["office"]), detail={"category": kind, "expires": end})
    return permission_view(read_permission(db, code), now)


def permission_view(row, now):
    state = row["state"]
    if state in {"issued", "viewed"} and now >= row["expires"]:
        state = "expired"
    return {
        "permission": row["code"], "case": row["case_id"], "reviewer": row["reviewer"],
        "office": row["office"], "category": row["category"], "material_revision": row["material_revision"],
        "expires": row["expires"], "state": state, "reason": row["close_reason"],
    }


def revoke(db, who, now, data):
    fields(data, ("permission",))
    row = read_permission(db, data["permission"])
    if row["owner"] != who.code or who.role != "resident":
        forbidden()
    identity.require_fresh(db, who, now)
    if row["state"] == "used":
        stale("finding_already_issued", "已形成核验结论的授权无法撤回")
    materials.withdraw_matching(db, now, "code=?", (row["code"],), "resident_withdrew")
    return permission_view(read_permission(db, row["code"]), now)


def live(db, who, now, grant_row):
    if (who.code != grant_row["reviewer"] or who.office != grant_row["office"]
            or ROLE_CATEGORY.get(who.role) != grant_row["category"]):
        forbidden()
    if grant_row["state"] not in {"issued", "viewed"}:
        stale("permission_unavailable", "授权已结束")
    if not grant_row["issued"] <= now < grant_row["expires"]:
        stale("permission_expired", "授权已过期")
    row = materials.case(db, grant_row["case_id"])
    materials.accepting(row)
    identity.office(db, row["office"])
    if not identity.available(identity.lookup(db, row["owner"])):
        stale("resident_unavailable", "该居民账号当前无法授权")
    current = materials.current(db, row["code"], grant_row["category"])
    if (current is None or current["revision"] != grant_row["material_revision"]
            or current["digest"] != grant_row["material_digest"]):
        stale("stale_material", "授权材料与当前版本不符")
    return row


def open_grant(db, who, now, data):
    fields(data, ("permission",))
    item = read_permission(db, data["permission"])
    row = live(db, who, now, item)
    identity.require_fresh(db, who, now)
    if item["state"] == "issued":
        db.execute("UPDATE permissions SET state='viewed',opened=? WHERE code=?", (now, item["code"]))
        audit.log(db, now, who.code, "material_disclosed", item["code"], cid=row["code"],
                  offices=(row["office"], who.office), detail={"category": item["category"]})
    return permission_view(read_permission(db, item["code"]), now) | {"digest": item["material_digest"]}


def decide(db, who, now, data):
    fields(data, ("permission", "digest", "result", "reason"))
    item = read_permission(db, data["permission"])
    row = live(db, who, now, item)
    identity.require_fresh(db, who, now)
    if item["state"] != "viewed":
        stale("disclosure_required", "核验人需先查看授权范围")
    if digest(data["digest"]) != item["material_digest"]:
        stale("digest_changed", "结论与已查看的材料摘要不一致")
    result = choose(data["result"], REASONS, "结论")
    reason = choose(data["reason"], REASONS[result], "说明代码")
    seq = db.execute(
        """INSERT INTO findings(permission,case_id,category,material_revision,digest,reviewer,office,result,reason,decided)
           VALUES(?,?,?,?,?,?,?,?,?,?) RETURNING seq""",
        (item["code"], row["code"], item["category"], item["material_revision"], item["material_digest"],
         who.code, who.office, result, reason, now),
    ).fetchone()[0]
    db.execute("UPDATE permissions SET state='used',ended=? WHERE code=?", (now, item["code"]))
    changed = materials.next_version(db, now, row["code"])
    audit.log(db, now, who.code, "finding_entered", item["code"], cid=row["code"],
              offices=(who.office, row["office"]), detail={"seq": seq, "result": result, "category": item["category"]})
    return {"finding": seq, "case": row["code"], "version": changed["version"],
            "category": item["category"], "material_revision": item["material_revision"], "result": result}


def return_grant(db, who, now, data):
    fields(data, ("permission", "reason"))
    item = read_permission(db, data["permission"])
    row = live(db, who, now, item)
    identity.require_fresh(db, who, now)
    reason = choose(data["reason"], {"temporary_absence", "conflict_declared", "incorrect_routing"}, "退回原因")
    db.execute(
        "UPDATE permissions SET state='withdrawn',ended=?,close_reason=? WHERE code=?",
        (now, reason, item["code"]),
    )
    audit.log(db, now, who.code, "review_returned", item["code"], cid=row["code"],
              offices=(who.office, row["office"]), detail={"category": item["category"], "reason": reason})
    return permission_view(read_permission(db, item["code"]), now)
