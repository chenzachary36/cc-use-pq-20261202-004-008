"""提供不含材料摘要的办件等待与核验到期清单。"""

from . import materials, review
from .contracts import ROLE_CATEGORY, choose, fields, forbidden, identifier, integer

TWENTY_FOUR_HOURS = 86_400
TURNAROUND = 3 * TWENTY_FOUR_HOURS
LABELS = {"awaiting_material", "awaiting_consent", "awaiting_check", "needs_correction", "ready_to_certify"}


def todo(db, row, now):
    by_category = {
        item["category"]: item for item in materials.progress(db, row)
    }
    opens = {
        item["category"]: item for item in db.execute(
            """SELECT * FROM permissions WHERE case_id=? AND state IN ('issued','viewed')
               AND expires>? ORDER BY code""",
            (row["code"], now),
        )
    }
    distribution = []
    for topic in materials.expected_categories(row):
        present = by_category[topic]
        consent = opens.get(topic)
        if present["status"] == "verified":
            label = "verified"
        elif present["status"] == "needs_correction":
            label = "needs_correction"
        elif present["status"] == "missing":
            label = "awaiting_material"
        elif consent is None:
            label = "awaiting_consent"
        else:
            label = "awaiting_check"
        entry = {"category": topic, "state": label}
        if consent and label == "awaiting_check":
            entry["consent_until"] = consent["expires"]
        distribution.append(entry)
    all_ready = all(item["state"] == "verified" for item in distribution)
    return {"case": row["code"], "cycle": row["cycle"], "changed": row["changed"],
            "target_followup": row["changed"] + TURNAROUND, "overdue": now >= row["changed"] + TURNAROUND,
            "ready_to_certify": all_ready, "categories": distribution}


def queue(db, who, now, data):
    fields(data, optional=("after", "limit", "status", "overdue"))
    if who.role != "coordinator":
        forbidden()
    after = identifier(data["after"], "游标") if "after" in data else ""
    limit = integer(data.get("limit", 25), "页长", low=1, high=60)
    wanted = choose(data["status"], LABELS, "待办状态") if "status" in data else None
    from .contracts import boolean
    overdue = boolean(data["overdue"]) if "overdue" in data else False
    rows = db.execute(
        """SELECT * FROM cases WHERE office=? AND state='collecting' AND code>?
           ORDER BY code LIMIT ?""",
        (who.office, after, limit + 1),
    ).fetchall()
    items = []
    for row in rows[:limit]:
        status = todo(db, row, now)
        if overdue and not status["overdue"]:
            continue
        if wanted is not None:
            gathered = {item["state"] for item in status["categories"]}
            if status["ready_to_certify"]:
                gathered.add("ready_to_certify")
            if wanted not in gathered:
                continue
        items.append(status)
    return {"items": items, "scanned": min(len(rows), limit),
            "next_after": rows[limit - 1]["code"] if len(rows) > limit else None}


def due_soon(db, who, now, data):
    fields(data, optional=("seconds", "after", "limit"))
    if who.role not in ROLE_CATEGORY:
        forbidden()
    seconds = integer(data.get("seconds", 7200), "复核区间", low=1, high=48 * 3600)
    after = identifier(data["after"], "游标") if "after" in data else ""
    count = integer(data.get("limit", 40), "页长", low=1, high=80)
    result = db.execute(
        """SELECT * FROM permissions WHERE reviewer=? AND code>? AND state IN ('issued','viewed')
           AND expires>? AND expires<=? ORDER BY code LIMIT ?""",
        (who.code, after, now, now + seconds, count + 1),
    ).fetchall()
    items = [review.permission_view(row, now) | {"seconds_left": row["expires"] - now}
             for row in result[:count]]
    return {"items": items, "next_after": items[-1]["permission"] if len(result) > count else None}
