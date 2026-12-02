"""生成签章核验凭据，并保留过去有效时的结论。"""

from hashlib import sha256
import hmac
import json

from . import audit, identity, materials
from .contracts import canonical, digest, fields, forbidden, identifier, integer, missing, stale

DOMAIN = b"marketdesk/certificate/v1\0"


def signature(key, payload):
    return hmac.new(key, DOMAIN + canonical(payload).encode(), sha256).hexdigest()


def current_checks(db, row):
    findings = []
    for entry in materials.progress(db, row):
        if entry["status"] != "verified":
            stale("material_unverified", "当前必需材料尚未通过核验")
        record = materials.latest_finding(db, row["code"], entry["category"], entry["revision"])
        findings.append({"category": entry["category"], "revision": entry["revision"], "finding": record["seq"]})
    return findings


def release(db, who, now, data, key):
    fields(data, ("case", "version", "certificate"))
    row = materials.case(db, data["case"])
    if who.role != "coordinator" or who.office != row["office"]:
        forbidden()
    identity.require_fresh(db, who, now)
    materials.accepting(row)
    materials.check_version(row, data["version"])
    evidence = current_checks(db, row)
    code = identifier(data["certificate"], "凭据编号")
    if db.execute("SELECT 1 FROM certificates WHERE code=?", (code,)).fetchone():
        stale("certificate_exists", "凭据编号已使用")
    body = {
        "format": 1, "certificate": code, "case": row["code"], "cycle": row["cycle"],
        "issued": now, "office": row["office"], "topic": row["topic"],
        "case_version": row["version"] + 1, "checks": evidence,
    }
    mark = signature(key, body)
    db.execute(
        """INSERT INTO certificates(code,case_id,cycle,case_version,issuer,owner,office,issued,payload,signature)
           VALUES(?,?,?,?,?,?,?,?,?,?)""",
        (code, row["code"], row["cycle"], row["version"] + 1, who.code, row["owner"],
         who.office, now, canonical(body), mark),
    )
    db.execute("UPDATE cases SET state='certified',version=version+1,changed=? WHERE code=?", (now, row["code"]))
    audit.log(db, now, who.code, "certificate_issued", code, cid=row["code"], offices=(who.office,),
              detail={"cycle": row["cycle"], "covered": len(evidence)})
    return {"payload": body, "signature": mark}


def allowed(who, row):
    return (
        who.role == "resident" and who.code == row["owner"]
        or who.role in {"coordinator", "auditor"} and who.office == row["office"]
    )


def certificate(db, code):
    row = db.execute("SELECT * FROM certificates WHERE code=?", (identifier(code, "凭据编号"),)).fetchone()
    if row is None:
        missing()
    return row


def state(db, row):
    parent = materials.case(db, row["case_id"])
    if parent["state"] == "certified" and parent["cycle"] == row["cycle"]:
        return "current"
    if parent["state"] == "closed":
        return "case_closed"
    return "historical"


def visible(db, who, now, data):
    fields(data, ("certificate",))
    row = certificate(db, data["certificate"])
    if not allowed(who, row):
        missing()
    return {"payload": json.loads(row["payload"]), "signature": row["signature"], "status": state(db, row)}


def history(db, who, now, data):
    fields(data, ("case",), ("after", "limit"))
    row = materials.case(db, data["case"])
    if not allowed(who, row):
        missing()
    after = integer(data.get("after", 0), "游标", high=2**63 - 1)
    limit = integer(data.get("limit", 30), "页长", low=1, high=100)
    rows = db.execute(
        """SELECT * FROM certificates WHERE case_id=? AND seq>? ORDER BY seq LIMIT ?""",
        (row["code"], after, limit + 1),
    ).fetchall()
    entries = [{"seq": item["seq"], "certificate": item["code"], "cycle": item["cycle"],
                "issued": item["issued"], "status": state(db, item)} for item in rows[:limit]]
    return {"items": entries, "next_after": entries[-1]["seq"] if len(rows) > limit else None}


def verify(db, data, key):
    fields(data, ("payload", "signature"))
    body = data["payload"]
    fields(body, ("format", "certificate", "case", "cycle", "issued", "office", "topic", "case_version", "checks"))
    code = identifier(body["certificate"], "签章编号")
    expected = signature(key, body)
    supplied = digest(data["signature"])
    if not hmac.compare_digest(expected, supplied):
        return {"valid": False, "reason": "signature"}
    row = db.execute("SELECT * FROM certificates WHERE code=?", (code,)).fetchone()
    if not row or row["payload"] != canonical(body) or not hmac.compare_digest(row["signature"], supplied):
        return {"valid": False, "reason": "unknown_receipt"}
    return {"valid": True, "status": state(db, row), "cycle": row["cycle"], "certificate": code}
