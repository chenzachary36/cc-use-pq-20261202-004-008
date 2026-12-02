"""冻结查阅机构和事件指纹，以支持离线核对。"""

import json

from .contracts import canonical, fingerprint, forbidden, integer, fields

GENESIS = "0" * 64


def event(seq, now, actor, action, subject, cid, detail, offices):
    return {"seq": seq, "occurred": now, "actor": actor, "action": action, "subject": subject,
            "case_id": cid, "details": detail, "offices": sorted(set(offices))}


def log(db, now, actor, action, subject, *, cid=None, detail=None, offices=()):
    tail = db.execute("SELECT seq,fingerprint FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
    seq = tail["seq"] + 1 if tail else 1
    older = tail["fingerprint"] if tail else GENESIS
    value = event(seq, now, actor, action, subject, cid, detail or {}, offices)
    current = fingerprint([older, value])
    db.execute(
        "INSERT INTO audit VALUES(?,?,?,?,?,?,?,?,?,?)",
        (seq, now, action, actor, subject, cid, canonical(value["details"]),
         canonical(value["offices"]), older, current),
    )
    db.executemany("INSERT INTO audience(office,seq) VALUES(?,?)", ((org, seq) for org in value["offices"]))


def visible(db, who, now, data):
    fields(data, optional=("after", "limit"))
    if who.role != "auditor":
        forbidden()
    after = integer(data.get("after", 0), "游标", high=2**63 - 1)
    limit = integer(data.get("limit", 40), "页长", low=1, high=100)
    rows = db.execute(
        """SELECT a.seq,a.occurred,a.actor,a.action,a.subject,a.case_id,a.details FROM audit a
           JOIN audience v ON v.seq=a.seq WHERE v.office=? AND v.seq>? ORDER BY v.seq LIMIT ?""",
        (who.office, after, limit + 1),
    ).fetchall()
    entries = [dict(row) | {"details": json.loads(row["details"])} for row in rows[:limit]]
    return {"items": entries, "next_after": entries[-1]["seq"] if len(rows) > limit else None}


def inspect(db):
    seq, prior = 1, GENESIS
    for row in db.execute("SELECT * FROM audit ORDER BY seq"):
        if row["seq"] != seq or row["previous"] != prior:
            return {"valid": False, "position": seq, "reason": "chain"}
        audience = [item[0] for item in db.execute(
            "SELECT office FROM audience WHERE seq=? ORDER BY office", (seq,),
        )]
        try:
            detail, actual = json.loads(row["details"]), json.loads(row["offices"])
        except (ValueError, TypeError):
            return {"valid": False, "position": seq, "reason": "format"}
        if not isinstance(detail, dict) or actual != audience:
            return {"valid": False, "position": seq, "reason": "audience"}
        value = event(seq, row["occurred"], row["actor"], row["action"], row["subject"],
                      row["case_id"], detail, audience)
        if fingerprint([prior, value]) != row["fingerprint"]:
            return {"valid": False, "position": seq, "reason": "digest"}
        prior = row["fingerprint"]
        seq += 1
    return {"valid": True, "size": seq - 1, "head": prior}
