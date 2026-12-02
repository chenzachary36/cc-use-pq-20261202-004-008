"""让匿名询问与经核验的居民认领保持独立。"""

import base64
import hmac

from . import audit, identity
from .contracts import SERVICE_KINDS, choose, fields, forbidden, identifier, missing, secret, stale

CARD_LIFETIME = 7 * 86_400


def card_for(master, code, generation):
    value = hmac.digest(master, f"marketdesk/consultation-card/v1/{code}/{generation}".encode("ascii"), "sha256")
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def load(db, cid):
    row = db.execute("SELECT * FROM consultations WHERE code=?", (identifier(cid, "咨询编号"),)).fetchone()
    if row is None:
        missing()
    return row


def exclusive_booth(who, row):
    if who.role != "stall" or row["booth"] != who.office:
        forbidden()


def record(db, who, now, data, key):
    fields(data, ("code", "topic"))
    if who.role != "stall":
        forbidden()
    identity.require_fresh(db, who, now)
    cid = identifier(data["code"], "咨询编号")
    topic = choose(data["topic"], SERVICE_KINDS, "业务")
    old = db.execute("SELECT * FROM consultations WHERE code=?", (cid,)).fetchone()
    if old:
        exclusive_booth(who, old)
        if old["creator"] != who.code or old["state"] != "open" or old["topic"] != topic or old["card_generation"] != 1 or now >= old["card_until"]:
            stale("consultation_exists", "咨询已存在，不能重新打印原卡")
        return issue_result(old, key)
    text = card_for(key, cid, 1)
    db.execute(
        """INSERT INTO consultations(code,booth,creator,topic,card_hash,card_until,card_issued,state,created)
           VALUES(?,?,?,?,?,?,?,'open',?)""",
        (cid, who.office, who.code, topic, identity.hash_token(text), now + CARD_LIFETIME, now, now),
    )
    audit.log(db, now, who.code, "consultation_created", cid, offices=(who.office,), detail={"topic": topic})
    return issue_result(load(db, cid), key)


def issue_result(row, key):
    return {"consultation": row["code"], "claim_card": card_for(key, row["code"], row["card_generation"]),
            "topic": row["topic"], "topic_revision": row["topic_revision"], "card_until": row["card_until"],
            "generation": row["card_generation"]}


def verify_card(row, now, text):
    if (not row or row["state"] != "open" or not secret(text)
            or not row["card_issued"] <= now < row["card_until"]):
        missing()
    if not hmac.compare_digest(identity.hash_token(text), row["card_hash"]):
        missing()


def revise(db, who, now, data, key, request):
    fields(data, ("consultation", "topic", "previous_card"))
    cid = identifier(data["consultation"], "咨询编号")
    row = load(db, cid)
    exclusive_booth(who, row)
    identity.require_fresh(db, who, now)
    original = data["previous_card"]
    topic = choose(data["topic"], SERVICE_KINDS, "业务")
    previous = db.execute(
        "SELECT * FROM card_updates WHERE operator=? AND request=?", (who.code, request),
    ).fetchone()
    if previous:
        if (cid != previous["consultation"] or topic != previous["topic"] or not secret(original)
                or not hmac.compare_digest(previous["previous_card_hash"], identity.hash_token(original))):
            stale("request_reused", "请求编号已用于其他卡片操作")
        if row["card_generation"] != previous["generation"] or row["state"] != "open" or now >= row["card_until"]:
            stale("card_replay_ended", "原卡片操作已经不适用")
        return issue_result(row, key)
    verify_card(row, now, original)
    generation = row["card_generation"] + 1
    db.execute("INSERT INTO card_updates VALUES(?,?,?,?,?,?)",
               (cid, generation, identity.hash_token(original), who.code, request, topic))
    new_card = card_for(key, cid, generation)
    db.execute(
        """UPDATE consultations SET topic=?,topic_revision=topic_revision+1,card_hash=?,card_until=?,
               card_issued=?,card_generation=? WHERE code=?""",
        (topic, identity.hash_token(new_card), now + CARD_LIFETIME, now, generation, cid),
    )
    audit.log(db, now, who.code, "consultation_revised", cid, offices=(who.office,), detail={"topic": topic})
    return issue_result(load(db, cid), key)


def discard(db, who, now, data):
    fields(data, ("consultation",))
    row = load(db, data["consultation"])
    exclusive_booth(who, row)
    if row["state"] != "open":
        stale("consultation_final", "只有未认领的咨询可撤回")
    identity.require_fresh(db, who, now)
    db.execute("UPDATE consultations SET state='discarded',card_hash=NULL WHERE code=?", (row["code"],))
    audit.log(db, now, who.code, "consultation_discarded", row["code"], offices=(who.office,))
    return {"consultation": row["code"], "state": "discarded"}


def claim(db, who, now, data):
    fields(data, ("consultation", "claim_card"))
    if who.role != "resident":
        forbidden()
    identity.require_fresh(db, who, now)
    row = load(db, data["consultation"])
    verify_card(row, now, data["claim_card"])
    identity.office(db, row["booth"])
    db.execute(
        """INSERT INTO cases(code,owner,office,topic,state,created,changed)
           VALUES(?,?,?,?,'collecting',?,?)""",
        (row["code"], who.code, row["booth"], row["topic"], now, now),
    )
    db.execute(
        """UPDATE consultations SET state='claimed',card_hash=NULL,claimed_by=?,claimed_at=?
           WHERE code=? AND state='open'""",
        (who.code, now, row["code"]),
    )
    audit.log(db, now, who.code, "consultation_claimed", row["code"], cid=row["code"], offices=(row["booth"],))
    return {"case": row["code"], "state": "collecting", "version": 1, "topic": row["topic"]}


def visible(db, who, now, data):
    fields(data, ("consultation",))
    row = load(db, data["consultation"])
    exclusive_booth(who, row)
    return {
        "consultation": row["code"], "topic": row["topic"], "created": row["created"],
        "expires": row["card_until"], "state": row["state"], "revision": row["topic_revision"],
    }


def queue(db, who, now, data):
    from .contracts import integer
    fields(data, optional=("after", "limit", "state"))
    if who.role != "stall":
        forbidden()
    cursor = identifier(data["after"], "游标") if "after" in data else ""
    size = integer(data.get("limit", 25), "页长", low=1, high=80)
    mark = choose(data["state"], {"open", "claimed", "discarded", "expired"}, "咨询状态") if "state" in data else None
    args = [who.office, cursor]
    clause = ""
    if mark in {"open", "expired"}:
        sign = ">" if mark == "open" else "<="
        clause = f"AND state='open' AND card_until{sign}?"
        args.append(now)
    elif mark:
        clause = "AND state=?"
        args.append(mark)
    rows = db.execute(
        f"""SELECT code,topic,topic_revision,card_until,created,state FROM consultations
            WHERE booth=? AND code>? {clause} ORDER BY code LIMIT ?""",
        (*args, size + 1),
    ).fetchall()
    result = []
    for row in rows[:size]:
        info = dict(row)
        if info["state"] == "open" and info["card_until"] <= now:
            info["state"] = "expired"
        result.append(info)
    return {"items": result, "next_after": rows[size - 1]["code"] if len(rows) > size else None}
