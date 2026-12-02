"""维护当前材料版本、用途和按项撤回的关系。"""

from . import audit, identity
from .contracts import CHECKLISTS, category, digest, fields, forbidden, identifier, missing, revision, stale


def case(db, cid):
    row = db.execute("SELECT * FROM cases WHERE code=?", (identifier(cid, "申请编号"),)).fetchone()
    if row is None:
        missing()
    return row


def owner(who, row):
    if who.role != "resident" or who.code != row["owner"]:
        forbidden()


def check_version(row, value):
    if revision(value) != row["version"]:
        stale("case_changed", "申请版本已变化，请重新读取")


def accepting(row):
    if row["state"] != "collecting":
        stale("case_locked", "申请当前不接收此操作")


def current(db, cid, kind):
    return db.execute(
        """SELECT * FROM material WHERE case_id=? AND category=? AND retired IS NULL""",
        (cid, kind),
    ).fetchone()


def latest_finding(db, cid, kind, version):
    return db.execute(
        """SELECT * FROM findings WHERE case_id=? AND category=? AND material_revision=?
           ORDER BY seq DESC LIMIT 1""",
        (cid, kind, version),
    ).fetchone()


def withdraw_matching(db, now, where, arguments, reason):
    rows = db.execute(
        f"""SELECT * FROM permissions WHERE state IN ('issued','viewed') AND ({where}) ORDER BY code""",
        arguments,
    ).fetchall()
    for row in rows:
        db.execute(
            "UPDATE permissions SET state='withdrawn',ended=?,close_reason=? WHERE code=?",
            (now, reason, row["code"]),
        )
        case_row = case(db, row["case_id"])
        audit.log(db, now, "system", "permission_ended", row["code"], cid=row["case_id"],
                  offices=(row["office"], case_row["office"]), detail={"reason": reason, "category": row["category"]})
    return [row["code"] for row in rows]


def next_version(db, now, case_id):
    db.execute("UPDATE cases SET version=version+1,changed=? WHERE code=?", (now, case_id))
    return case(db, case_id)


def expected_categories(row):
    return sorted(CHECKLISTS[row["topic"]])


def attach(db, who, now, data):
    fields(data, ("case", "version", "category", "digest"))
    row = case(db, data["case"])
    owner(who, row)
    accepting(row)
    check_version(row, data["version"])
    identity.office(db, row["office"])
    kind = category(data["category"])
    hashed = digest(data["digest"])
    if kind not in CHECKLISTS[row["topic"]]:
        stale("category_not_requested", "当前业务清单不要求这类材料")
    prior = current(db, row["code"], kind)
    if prior is not None and prior["digest"] == hashed:
        return {"case": row["code"], "version": row["version"], "category": kind,
                "material_revision": prior["revision"], "unchanged": True}
    next_revision = prior["revision"] + 1 if prior else 1
    if prior:
        db.execute("UPDATE material SET retired=? WHERE case_id=? AND category=? AND revision=?",
                   (now, row["code"], kind, prior["revision"]))
    revoked = withdraw_matching(db, now, "case_id=? AND category=?", (row["code"], kind), "material_replaced")
    db.execute(
        "INSERT INTO material(case_id,category,revision,digest,deposited) VALUES(?,?,?,?,?)",
        (row["code"], kind, next_revision, hashed, now),
    )
    changed = next_version(db, now, row["code"])
    audit.log(db, now, who.code, "material_attached", kind, cid=row["code"], offices=(row["office"],),
              detail={"category": kind, "revision": next_revision})
    return {"case": row["code"], "version": changed["version"], "category": kind,
            "material_revision": next_revision, "invalidated_permissions": revoked}


def dispose(db, who, now, data):
    fields(data, ("case", "version"))
    row = case(db, data["case"])
    owner(who, row)
    identity.require_fresh(db, who, now)
    check_version(row, data["version"])
    if row["state"] == "closed":
        stale("case_closed", "申请已关闭")
    withdraw_matching(db, now, "case_id=?", (row["code"],), "case_closed")
    db.execute("UPDATE cases SET state='closed',version=version+1,changed=? WHERE code=?", (now, row["code"]))
    audit.log(db, now, who.code, "case_closed", row["code"], cid=row["code"], offices=(row["office"],),
              detail={"cycle": row["cycle"]})
    return {"case": row["code"], "version": row["version"] + 1, "state": "closed"}


def reopen(db, who, now, data):
    fields(data, ("case", "version"))
    row = case(db, data["case"])
    owner(who, row)
    identity.require_fresh(db, who, now)
    check_version(row, data["version"])
    if row["state"] != "certified":
        stale("no_certificate_cycle", "只有已入证的申请可开始新一轮核验")
    identity.office(db, row["office"])
    db.execute(
        "UPDATE cases SET state='collecting',cycle=cycle+1,version=version+1,changed=? WHERE code=?",
        (now, row["code"]),
    )
    audit.log(db, now, who.code, "case_reopened", row["code"], cid=row["code"], offices=(row["office"],),
              detail={"previous_cycle": row["cycle"]})
    return {"case": row["code"], "version": row["version"] + 1, "cycle": row["cycle"] + 1, "state": "collecting"}


def progress(db, row, include_material=False):
    result = []
    for kind in expected_categories(row):
        item = current(db, row["code"], kind)
        if item is None:
            result.append({"category": kind, "status": "missing"})
            continue
        finding = latest_finding(db, row["code"], kind, item["revision"])
        entry = {"category": kind, "revision": item["revision"], "deposited": item["deposited"],
                 "status": finding["result"] if finding else "pending"}
        if include_material:
            entry["digest"] = item["digest"]
            if finding:
                entry["reason"] = finding["reason"]
                entry["reviewer"] = finding["reviewer"]
        result.append(entry)
    return result
