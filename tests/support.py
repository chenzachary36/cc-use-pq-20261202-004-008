"""用固定时间、临时数据库和合成名册驱动公共业务入口。"""

from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest

from marketdesk.contracts import Refusal
from marketdesk.demo import fixture, material_hash
from marketdesk.service import Desk
from marketdesk.store import Store

NOW = 1_800_000_000
CASE = "market-application"
ORIGINAL = material_hash("合成原材料")
REPLACEMENT = material_hash("合成更新资料")


class Clock:
    def __init__(self):
        self.value = NOW

    def __call__(self):
        return self.value

    def advance(self, gap):
        self.value += gap


class Scenario(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        workspace = TemporaryDirectory()
        cls.addClassCleanup(workspace.cleanup)
        seeded = Store(Path(workspace.name) / "fixture.sqlite3")
        seeded.initialize()
        people = fixture()
        people["offices"].extend([
            {"code": "neighbor-stall", "name": "测试异片区", "area": "other-area"},
            {"code": "second-stall", "name": "测试同片区", "area": "demo-area"},
        ])
        members = [
            ("resident-beta", "resident", None),
            ("second-clerk", "stall", "demo-stall"),
            ("backup-drawing", "design_reader", "demo-drawing"),
            ("neighbor-drawing", "design_reader", "neighbor-stall"),
            ("neighbor-audit", "auditor", "neighbor-stall"),
            ("neighbor-coordinator", "coordinator", "neighbor-stall"),
            ("neighbor-clerk", "stall", "neighbor-stall"),
            ("drawing-auditor", "auditor", "demo-drawing"),
            ("safety-auditor", "auditor", "demo-safety"),
            ("house-auditor", "auditor", "demo-registry"),
        ]
        for code, role, unit in members:
            people["people"].append({"code": code, "name": "合成经办人与居民", "role": role,
                                      "password": secrets.token_urlsafe(20), **({"office": unit} if unit else {})})
        cls.passwords = {row["code"]: row["password"] for row in people["people"]}
        Desk(seeded, b"x" * 32, Clock()).import_registry(people)
        cx = seeded.connect()
        try:
            cx.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            cx.close()
        cls.seed = seeded.path.read_bytes()

    def setUp(self):
        archive = TemporaryDirectory()
        self.addCleanup(archive.cleanup)
        self.root = Path(archive.name)
        self.database = Store(self.root / "test.sqlite3")
        self.database.path.write_bytes(self.seed)
        self.clock = Clock()
        self.key = secrets.token_bytes(32)
        self.desk = Desk(self.database, self.key, self.clock)
        self.tokens = {}

    def login(self, role, *, recent=True):
        sign = self.desk.signin({"code": role, "password": self.passwords[role]})
        if recent:
            self.desk.recheck(sign["session"], {"password": self.passwords[role]})
        return sign["session"]

    def token(self, member):
        if member not in self.tokens:
            self.tokens[member] = self.login(member)
        return self.tokens[member]

    def action(self, member, action, data, request=None):
        return self.desk.invoke(self.token(member), {
            "action": action, "request": request or "req-" + secrets.token_hex(12), "body": data,
        })

    def error(self, code, handler, *args, **kwargs):
        with self.assertRaises(Refusal) as captured:
            handler(*args, **kwargs)
        self.assertEqual(captured.exception.code, code)
        return captured.exception

    def card(self, code=CASE, topic="extension"):
        return self.action("desk-clerk", "record-consultation", {"code": code, "topic": topic})

    def claim(self, code=CASE, owner="resident-alpha"):
        card = self.card(code)
        return self.action(owner, "claim-consultation", {"consultation": code, "claim_card": card["claim_card"]})

    def state(self, who="resident-alpha", cid=CASE):
        return self.action(who, "view-case", {"case": cid})

    def attach(self, kind="drawing", doc=ORIGINAL, cid=CASE):
        return self.action("resident-alpha", "attach-material", {
            "case": cid, "category": kind, "version": self.state(cid=cid)["version"], "digest": doc,
        })

    def grant(self, kind="drawing", name="drawing-reviewer", permission="permit-drawing", expires=None, cid=CASE):
        return self.action("resident-alpha", "grant-review", {
            "case": cid, "category": kind, "version": self.state(cid=cid)["version"], "reviewer": name,
            "permission": permission, "expires": expires or self.clock() + 7200,
        })

    def view_grant(self, who="drawing-reviewer", code="permit-drawing"):
        return self.action(who, "open-review", {"permission": code})

    def decide(self, who="drawing-reviewer", permit="permit-drawing", doc=ORIGINAL, result="verified", request=None):
        reason = "source_confirmed" if result == "verified" else "identifier_disagrees"
        return self.action(who, "enter-finding", {
            "permission": permit, "digest": doc, "result": result, "reason": reason,
        }, request)

    def complete(self, category, who, *, permit=None, doc=ORIGINAL):
        code = permit or f"permit-{category}"
        self.attach(category, doc)
        self.grant(category, who, code)
        self.view_grant(who, code)
        return self.decide(who, code, doc)

    def release(self, certificate="cert-first"):
        return self.action("desk-coordinator", "issue-certificate", {
            "case": CASE, "version": self.state()["version"], "certificate": certificate,
        })
