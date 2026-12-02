"""登记员复核活跃账号和可能影响办件的授权积压。"""

from . import identity
from .contracts import boolean, fields, identifier, integer


def staff(db, now, request):
    fields(request, ("office",), ("after", "limit", "active_only"))
    org = identity.office(db, identifier(request["office"], "机构"), live=False)
    after = identifier(request["after"], "游标") if "after" in request else ""
    size = integer(request.get("limit", 40), "页长", low=1, high=80)
    active_only = boolean(request.get("active_only", False))
    selected = db.execute(
        """SELECT code,role,active,epoch FROM people WHERE office=? AND code>?
           AND (?=0 OR active=1) ORDER BY code LIMIT ?""",
        (org["code"], after, int(active_only), size + 1),
    ).fetchall()
    rows = [worker(db, now, item) for item in selected[:size]]
    return {"office": org["code"], "active": bool(org["active"]), "items": rows,
            "next_after": rows[-1]["code"] if len(selected) > size else None}


def worker(db, now, row):
    counts = db.execute(
        """SELECT count(*) AS signed_in FROM sessions WHERE person=? AND epoch=?
           AND ended IS NULL AND created<=? AND expires>?""",
        (row["code"], row["epoch"], now, now),
    ).fetchone()
    expected = db.execute(
        """SELECT count(*) AS open_reviews,min(expires) AS nearest_expiry FROM permissions
           WHERE reviewer=? AND state IN ('issued','viewed') AND expires>?""",
        (row["code"], now),
    ).fetchone()
    return dict(row) | {"active": bool(row["active"]), **dict(counts), **dict(expected)}


def outages(db, now, request):
    fields(request, ("office",), ("limit",))
    org = identity.office(db, identifier(request["office"], "机构"), live=False)
    limit = integer(request.get("limit", 40), "结果数", low=1, high=80)
    reports = db.execute(
        """SELECT category,count(*) AS matches,min(ended) AS first_ended,max(ended) AS last_ended
           FROM permissions WHERE office=? AND close_reason='registry_disabled'
           GROUP BY category ORDER BY category LIMIT ?""",
        (org["code"], limit),
    ).fetchall()
    return {"office": org["code"], "active": bool(org["active"]), "categories": [dict(row) for row in reports]}
