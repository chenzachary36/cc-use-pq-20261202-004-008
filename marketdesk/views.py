"""用身份限定居民办件、经办工作清单与隐私投影。"""

from . import materials, review
from .contracts import choose, fields, forbidden, identifier, integer, missing


def case_access(who, row):
    return who.code == row["owner"] or who.role in {"coordinator", "auditor"} and who.office == row["office"]


def overview(db, who, row):
    return {
        "case": row["code"], "topic": row["topic"], "state": row["state"], "version": row["version"],
        "cycle": row["cycle"], "office": row["office"], "created": row["created"], "changed": row["changed"],
        "items": materials.progress(db, row, include_material=who.code == row["owner"]),
    }


def one(db, who, now, data):
    fields(data, ("case",))
    row = materials.case(db, data["case"])
    if not case_access(who, row):
        missing()
    return overview(db, who, row)


def case_list(db, who, now, data):
    fields(data, optional=("after", "limit", "state"))
    marker = identifier(data["after"], "游标") if "after" in data else ""
    limit = integer(data.get("limit", 30), "页长", low=1, high=100)
    if who.role == "resident":
        column, key = "owner", who.code
    elif who.role in {"coordinator", "auditor"}:
        column, key = "office", who.office
    else:
        forbidden()
    arguments = [key, marker]
    query = ""
    if "state" in data:
        query = "AND state=?"
        arguments.append(choose(data["state"], {"collecting", "certified", "closed"}, "申请状态"))
    rows = db.execute(
        f"SELECT * FROM cases WHERE {column}=? AND code>? {query} ORDER BY code LIMIT ?",
        (*arguments, limit + 1),
    ).fetchall()
    entries = [overview(db, who, row) for row in rows[:limit]]
    return {"items": entries, "next_after": entries[-1]["case"] if len(rows) > limit else None}


def permission_index(db, who, now, data):
    fields(data, optional=("after", "limit", "case"))
    after = identifier(data["after"], "游标") if "after" in data else ""
    limit = integer(data.get("limit", 40), "页长", low=1, high=100)
    column = "owner" if who.role == "resident" else "reviewer"
    args = [who.code, after]
    extra = ""
    if "case" in data:
        extra = "AND case_id=?"
        args.append(identifier(data["case"], "申请编号"))
    rows = db.execute(
        f"""SELECT * FROM permissions WHERE {column}=? AND code>? {extra}
            ORDER BY code LIMIT ?""",
        (*args, limit + 1),
    ).fetchall()
    entries = [review.permission_view(row, now) for row in rows[:limit]]
    return {"items": entries, "next_after": entries[-1]["permission"] if len(rows) > limit else None}


def findings(db, who, now, data):
    fields(data, ("case",), ("after", "limit"))
    row = materials.case(db, data["case"])
    after = integer(data.get("after", 0), "游标", high=2**63 - 1)
    limit = integer(data.get("limit", 30), "页长", low=1, high=100)
    own = who.role == "resident" and who.code == row["owner"]
    if case_access(who, row):
        criterion, params = "", ()
    else:
        criterion, params = "AND reviewer=?", (who.code,)
    result = db.execute(
        f"""SELECT seq,category,material_revision,reviewer,permission,result,reason,decided
            FROM findings WHERE case_id=? AND seq>? {criterion} ORDER BY seq LIMIT ?""",
        (row["code"], after, *params, limit + 1),
    ).fetchall()
    if not result and not case_access(who, row):
        if not db.execute("SELECT 1 FROM findings WHERE case_id=? AND reviewer=?", (row["code"], who.code)).fetchone():
            missing()
    entries = []
    for item in result[:limit]:
        entry = dict(item)
        if not own and who.code != item["reviewer"]:
            del entry["reason"]
        current = materials.current(db, row["code"], item["category"])
        entry["current_material"] = current is not None and item["material_revision"] == current["revision"]
        entries.append(entry)
    return {"items": entries, "next_after": entries[-1]["seq"] if len(result) > limit else None}
