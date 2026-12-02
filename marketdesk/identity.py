"""面向本地授权登记者的机构和账号认证。"""

from dataclasses import asdict
import hashlib
import hmac
import secrets

from . import audit
from .contracts import (
    Person, STAFF_ROLES, boolean, choose, fields, forbidden, identifier, label, missing,
    password, refuse, secret, stale, unauthenticated,
)

SESSION_TTL = 3600
RECENT_TTL = 240
FAIL_LIMIT = 5
FAIL_WINDOW = 900
COOLDOWN = 300


def lookup(db, code):
    return db.execute(
        """SELECT p.*,o.area AS area,o.active AS office_active
           FROM people p LEFT JOIN offices o ON o.code=p.office WHERE p.code=?""",
        (code,),
    ).fetchone()


def available(row):
    return bool(row and row["active"] and (row["office"] is None or row["office_active"]))


def office(db, code, *, live=True):
    row = db.execute("SELECT * FROM offices WHERE code=?", (code,)).fetchone()
    if row is None:
        missing()
    if live and not row["active"]:
        forbidden()
    return row


def hash_token(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def signed_key(value, salt):
    return hashlib.scrypt(value.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)


def passwords(value):
    salt = secrets.token_bytes(16)
    return salt, signed_key(password(value), salt)


def add_office(db, now, data):
    fields(data, ("code", "name", "area"))
    code = identifier(data["code"], "机构编号")
    name = label(data["name"], "机构名称")
    area = identifier(data["area"], "服务片区")
    if db.execute("SELECT 1 FROM offices WHERE code=?", (code,)).fetchone():
        stale("office_exists", "机构编号已使用")
    db.execute("INSERT INTO offices(code,name,area) VALUES(?,?,?)", (code, name, area))
    audit.log(db, now, "registry", "office_added", code, offices=(code,))
    return {"code": code, "area": area}


def add_person(db, now, data):
    fields(data, ("code", "name", "role", "password"), ("office",))
    code = identifier(data["code"], "账号")
    name = label(data["name"], "名册显示名")
    role = choose(data["role"], STAFF_ROLES | {"resident"}, "岗位")
    org = identifier(data["office"], "机构") if "office" in data else None
    if (role == "resident") != (org is None):
        refuse("role_affiliation", "居民账号和机构岗位需分别登记")
    if org:
        office(db, org)
    if lookup(db, code):
        stale("person_exists", "账号已登记")
    salt, key = passwords(data["password"])
    db.execute(
        "INSERT INTO people(code,office,name,role,salt,key) VALUES(?,?,?,?,?,?)",
        (code, org, name, role, salt, key),
    )
    audit.log(db, now, "registry", "person_added", code, offices=(org,) if org else (), detail={"role": role})
    return {"code": code, "role": role, "office": org}


def import_people(db, now, data):
    fields(data, optional=("offices", "people"))
    if not data or not any(data.values()):
        refuse("empty_manifest", "名册没有登记项目")
    for group in data.values():
        if not isinstance(group, list) or len(group) > 80:
            refuse("manifest_limit", "每个名册数组最多 80 项")
    return {
        "offices": [add_office(db, now, item) for item in data.get("offices", [])],
        "people": [add_person(db, now, item) for item in data.get("people", [])],
    }


def authenticate_secret(db, now, code, value):
    prev = db.execute("SELECT * FROM attempts WHERE person=?", (code,)).fetchone()
    if prev and now < prev["until_time"]:
        return None, "limited"
    row = lookup(db, code)
    salt = row["salt"] if row else bytes(16)
    key = row["key"] if row else bytes(32)
    match = hmac.compare_digest(signed_key(value, salt), key)
    if match and available(row):
        db.execute("DELETE FROM attempts WHERE person=?", (code,))
        return row, None
    if prev and not prev["until_time"] and now < prev["from_time"] + FAIL_WINDOW:
        misses, started = prev["misses"] + 1, prev["from_time"]
    else:
        misses, started = 1, now
    until = now + COOLDOWN if misses >= FAIL_LIMIT else 0
    db.execute(
        """INSERT INTO attempts VALUES(?,?,?,?) ON CONFLICT(person) DO UPDATE
           SET from_time=excluded.from_time,misses=excluded.misses,until_time=excluded.until_time""",
        (code, started, misses, until),
    )
    return None, "failed"


def signin(db, now, data):
    fields(data, ("code", "password"))
    code = identifier(data["code"], "账号")
    row, error = authenticate_secret(db, now, code, password(data["password"]))
    if error:
        return None, error
    session = "ses_" + secrets.token_hex(16)
    token = secrets.token_urlsafe(32)
    end = now + SESSION_TTL
    db.execute(
        "INSERT INTO sessions(code,token_hash,person,epoch,created,expires) VALUES(?,?,?,?,?,?)",
        (session, hash_token(token), code, row["epoch"], now, end),
    )
    return {"person": code, "role": row["role"], "session": token, "expires": end}, None


def session_row(db, code):
    return db.execute("SELECT * FROM sessions WHERE code=?", (code,)).fetchone()


def resolve(db, now, token):
    if not secret(token):
        unauthenticated()
    match = db.execute("SELECT * FROM sessions WHERE token_hash=?", (hash_token(token),)).fetchone()
    if not match or match["ended"] is not None or not match["created"] <= now < match["expires"]:
        unauthenticated()
    row = lookup(db, match["person"])
    if not available(row) or row["epoch"] != match["epoch"]:
        unauthenticated()
    return Person(row["code"], row["office"], row["role"], row["epoch"], match["code"])


def profile(db, who, now, data):
    fields(data)
    row = session_row(db, who.session)
    return {"person": who.code, "role": who.role, "office": who.office,
            "expires": row["expires"], "renewed": row["renewed"]}


def recheck(db, now, who, data):
    fields(data, ("password",))
    _, error = authenticate_secret(db, now, who.code, password(data["password"]))
    if error:
        return None, error
    db.execute("UPDATE sessions SET renewed=? WHERE code=?", (now, who.session))
    return {"renewed": now, "valid_until": min(now + RECENT_TTL, session_row(db, who.session)["expires"])}, None


def require_fresh(db, who, now):
    row = session_row(db, who.session)
    if row["renewed"] is None or not 0 <= now - row["renewed"] < RECENT_TTL:
        refuse("fresh_proof_required", "本操作需先重新核验口令", 403)
    return row


def signout(db, who, now, data):
    fields(data)
    db.execute("UPDATE sessions SET ended=? WHERE code=?", (now, who.session))
    return {"ended": now}


def invalidate_person(db, code, now):
    db.execute("UPDATE people SET epoch=epoch+1 WHERE code=?", (code,))
    db.execute("UPDATE sessions SET ended=? WHERE person=? AND ended IS NULL", (now, code))


def reset(db, now, code, new):
    person = lookup(db, identifier(code))
    if not person:
        missing()
    salt, key = passwords(new)
    db.execute("UPDATE people SET salt=?,key=? WHERE code=?", (salt, key, code))
    db.execute("DELETE FROM attempts WHERE person=?", (code,))
    invalidate_person(db, code, now)
    audit.log(db, now, "registry", "password_reset", code, offices=(person["office"],) if person["office"] else ())
    return {"code": code, "at": now}


def toggle(db, now, kind, code, enabled):
    boolean(enabled)
    code = identifier(code)
    if kind == "office":
        orig = office(db, code, live=False)
        target = "offices"
        affected = [item[0] for item in db.execute("SELECT code FROM people WHERE office=?", (code,))]
        org = code
    elif kind == "person":
        orig = lookup(db, code)
        if orig is None:
            missing()
        target = "people"
        affected = [code]
        org = orig["office"]
        if enabled and org:
            office(db, org)
    else:
        refuse("registry_kind", "登记对象类别无效")
    changed = bool(orig["active"]) != enabled
    if changed:
        db.execute(f"UPDATE {target} SET active=? WHERE code=?", (int(enabled), code))
        for person in affected:
            invalidate_person(db, person, now)
        audit.log(db, now, "registry", "registry_changed", code, offices=(org,) if org else (),
                  detail={"kind": kind, "enabled": enabled})
    return {"code": code, "enabled": enabled, "changed": changed, "affected": affected if changed else []}


def clean(db, now):
    old = db.execute("DELETE FROM attempts WHERE from_time<=? AND until_time<=?", (now - FAIL_WINDOW, now))
    return {"attempts_removed": old.rowcount}


def list_staff(db, who, now, data):
    fields(data, ("office",))
    if who.role not in {"resident", "coordinator", "auditor"}:
        forbidden()
    unit = office(db, identifier(data["office"], "机构"))
    if who.office and office(db, who.office)["area"] != unit["area"]:
        forbidden()
    result = db.execute(
        """SELECT code,name,role FROM people WHERE office=? AND active=1
           AND role IN ('registrar','surveyor','design_reader','safety_reader') ORDER BY role,code LIMIT 300""",
        (unit["code"],),
    )
    return {"office": unit["code"], "reviewers": [dict(row) for row in result]}


def sessions(db, who, now, data):
    fields(data, optional=("limit",))
    from .contracts import integer
    limit = integer(data.get("limit", 30), "页长", low=1, high=100)
    rows = db.execute(
        """SELECT code,created,expires,renewed FROM sessions WHERE person=? AND epoch=?
           AND ended IS NULL AND created<=? AND expires>? ORDER BY created DESC,code LIMIT ?""",
        (who.code, who.epoch, now, now, limit + 1),
    ).fetchall()
    return {"items": [dict(row) | {"current": row["code"] == who.session} for row in rows[:limit]],
            "truncated": len(rows) > limit}


def retire_session(db, who, now, data):
    fields(data, ("session",))
    require_fresh(db, who, now)
    code = identifier(data["session"], "会话编号")
    row = session_row(db, code)
    if row is None or row["person"] != who.code:
        missing()
    if row["ended"] is None:
        db.execute("UPDATE sessions SET ended=? WHERE code=?", (now, code))
        audit.log(db, now, who.code, "session_retired", who.code, offices=(who.office,) if who.office else ())
    return {"ended": row["ended"] if row["ended"] is not None else now}


def change_password(db, who, now, data):
    fields(data, ("previous", "new"))
    previous, candidate = password(data["previous"]), password(data["new"])
    if hmac.compare_digest(previous.encode(), candidate.encode()):
        stale("same_password", "新口令与原口令相同")
    _, error = authenticate_secret(db, now, who.code, previous)
    if error:
        return None, error
    salt, key = passwords(candidate)
    db.execute("UPDATE people SET salt=?,key=? WHERE code=?", (salt, key, who.code))
    invalidate_person(db, who.code, now)
    audit.log(db, now, who.code, "password_changed", who.code, offices=(who.office,) if who.office else ())
    return {"person": who.code, "changed": now, "signin_required": True}, None
