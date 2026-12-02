"""核对签章、范围切片和离线对账。"""

from copy import deepcopy
import os
import sqlite3

from marketdesk import archives
from marketdesk.service import Desk
from support import CASE, NOW, ORIGINAL, REPLACEMENT, Scenario


class Certificates(Scenario):
    def all_approved(self):
        self.claim()
        for kind, actor in (("household", "house-reviewer"), ("drawing", "drawing-reviewer"),
                            ("safety", "safety-reviewer")):
            self.complete(kind, actor)

    def test_signed_certificate_depends_on_current_verified_checks_only(self):
        self.claim()
        self.complete("household", "house-reviewer")
        self.error("material_unverified", self.release)
        self.complete("drawing", "drawing-reviewer")
        self.complete("safety", "safety-reviewer")
        self.error("forbidden", self.action, "neighbor-coordinator", "issue-certificate", {
            "case": CASE, "version": self.state()["version"], "certificate": "outsider-cert",
        })
        certificate = self.release()
        self.assertTrue(self.desk.verify(certificate)["valid"])
        self.assertEqual(self.desk.verify(certificate)["status"], "current")
        self.assertEqual({item["category"] for item in certificate["payload"]["checks"]},
                         {"household", "drawing", "safety"})
        self.assertNotIn(ORIGINAL, str(certificate))
        self.error("not_found", self.action, "resident-beta", "view-certificate", {"certificate": "cert-first"})
        self.assertEqual(self.state()["state"], "certified")

    def test_historical_certificate_has_immutable_meaning_after_partial_revision(self):
        self.all_approved()
        first = self.release()
        self.action("resident-alpha", "reopen-case", {"case": CASE, "version": self.state()["version"]})
        self.assertEqual(self.desk.verify(first)["status"], "historical")
        self.complete("drawing", "drawing-reviewer", permit="permit-redo", doc=REPLACEMENT)
        second = self.release("cert-now")
        self.assertEqual(self.desk.verify(second)["status"], "current")
        diff = self.action("resident-alpha", "compare-cycles", {"case": CASE, "from_cycle": 1, "to_cycle": 2})
        compare = {item["category"]: item for item in diff["changes"]}
        self.assertFalse(compare["drawing"]["same_finding"])
        self.assertTrue(compare["safety"]["same_finding"])
        self.assertTrue(compare["household"]["same_finding"])
        self.assertTrue(self.desk.verify(first)["valid"])
        forged = deepcopy(first)
        forged["payload"]["checks"][0]["finding"] = 99
        self.assertEqual(self.desk.verify(forged)["reason"], "signature")
        with self.assertRaises(sqlite3.IntegrityError):
            with self.database.transaction(write=True) as db:
                db.execute("UPDATE certificates SET case_version=1")
        self.assertTrue(self.desk.inspect()["ok"])

    def test_issuer_failure_rolls_back_certificate_and_state(self):
        self.all_approved()
        with self.database.transaction(write=True) as db:
            db.execute(
                """CREATE TRIGGER fail_issuance BEFORE INSERT ON audit
                   WHEN NEW.action='certificate_issued' BEGIN SELECT RAISE(ABORT,'injected failure'); END""",
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.release()
        self.assertEqual(self.state()["state"], "collecting")
        self.assertEqual(self.desk.inspect()["counts"]["certificates"], 0)
        with self.database.transaction(write=True) as db:
            db.execute("DROP TRIGGER fail_issuance")
        self.assertEqual(self.desk.verify(self.release())["status"], "current")
        self.assertTrue(self.desk.inspect()["ok"])

    def test_disclosed_audit_bundle_matches_scope_and_keeps_original_evidence(self):
        self.all_approved()
        home = {"start": NOW, "end": NOW + 100, "case": CASE}
        scope = self.action("drawing-auditor", "export-audit", home, "draw-snapshot")
        self.assertEqual(self.action("drawing-auditor", "export-audit", home, "draw-snapshot"), scope)
        kinds = {event["details"].get("category") for event in scope["bundle"]["events"]}
        self.assertEqual(kinds, {"drawing"})
        self.assertTrue(self.desk.verify_export(scope)["valid"])
        outsider = self.action("neighbor-audit", "export-audit", home)
        self.assertEqual(outsider["bundle"]["events"], [])
        self.assertTrue(self.desk.verify_export(outsider)["valid"])
        tampered = deepcopy(scope)
        tampered["bundle"]["selection"]["end"] += 10
        self.assertEqual(self.desk.verify_export(tampered)["reason"], "signature")
        self.assertNotIn(ORIGINAL, str(scope))

    def test_readonly_archive_remains_verifiable_after_more_events(self):
        self.all_approved()
        cert = self.release()
        backup = self.root / "copy.sqlite3"
        result = archives.produce(self.database, self.key, backup)
        self.assertTrue(result["ok"])
        stored = archives.check(backup, self.key)
        self.assertEqual(stored["sha256"], result["sha256"])
        self.action("resident-alpha", "reopen-case", {"case": CASE, "version": self.state()["version"]})
        self.assertEqual(self.desk.verify(cert)["status"], "historical")
        self.assertEqual(archives.check(backup, self.key), stored)
        self.error("file_exists", archives.produce, self.database, self.key, backup)
        os.chmod(backup, 0o644)
        self.error("file_access", archives.check, backup, self.key)

    def test_integrity_finds_unmatched_authorization_and_wrong_signing_key(self):
        self.all_approved()
        stamp = self.release()
        self.assertEqual(Desk(self.database, b"y" * 32, self.clock).verify(stamp)["reason"], "signature")
        self.assertFalse(Desk(self.database, b"y" * 32, self.clock).inspect()["ok"])
        with self.database.transaction(write=True) as db:
            db.execute("UPDATE permissions SET material_digest=?", (REPLACEMENT,))
        proof = self.desk.inspect()
        self.assertFalse(proof["ok"])
        self.assertTrue(proof["audit"]["valid"])
        self.assertIn("permission_digest", {item["check"] for item in proof["issues"]})
