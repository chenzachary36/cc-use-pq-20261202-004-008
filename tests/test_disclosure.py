"""核对居民发起的披露申请、两人确认、四类结论、更正与隐私边界。"""

import json
from copy import deepcopy
from threading import Thread

from marketdesk import audit
from marketdesk.httpd import Server
from marketdesk.terminal import Client
from support import CASE, ORIGINAL, REPLACEMENT, Scenario


class Disclosure(Scenario):
    def prepare(self, *, open_it=True, revoke=False, second_category=None):
        self.claim()
        self.attach("drawing")
        permit = self.grant("drawing", "drawing-reviewer", "permit-drawing")
        if open_it:
            self.view_grant()
        if revoke:
            self.action("resident-alpha", "revoke-review", {"permission": "permit-drawing"})
        return permit

    def open_check(self, code="check-one", permit="permit-drawing", start=None, end=None,
                   auditor="drawing-auditor"):
        now = self.clock()
        check = self.action("resident-alpha", "request-disclosure", {
            "check": code, "permission": permit,
            "window_start": now - 600 if start is None else start,
            "window_end": now + 60 if end is None else end,
        })
        confirmed = self.action("desk-coordinator", "confirm-disclosure", {"check": code})
        self.assertEqual(confirmed["state"], "coordinator_confirmed")
        attested = self.action(auditor, "attest-disclosure", {"check": code})
        self.assertEqual(attested["state"], "attested")
        return check, confirmed, attested

    def issue(self, code="check-one", statement="statement-one"):
        return self.action("desk-coordinator", "issue-disclosure",
                           {"check": code, "statement": statement})

    def test_resident_scope_and_two_person_workflow_gates(self):
        permit = self.prepare()
        self.error("forbidden", self.action, "resident-beta", "request-disclosure", {
            "check": "check-other", "permission": permit["permission"],
            "window_start": self.clock(), "window_end": self.clock() + 60,
        })
        bad = {"check": "check-bad", "permission": "permit-drawing",
               "window_start": self.clock(), "window_end": self.clock() + 32 * 86400}
        self.error("disclosure_window", self.action, "resident-alpha", "request-disclosure", bad)
        request = {"check": "check-one", "permission": "permit-drawing",
                   "window_start": self.clock() - 600, "window_end": self.clock() + 60}
        check = self.action("resident-alpha", "request-disclosure", request, "fixed-request")
        self.assertEqual(self.action("resident-alpha", "request-disclosure", request, "fixed-request"), check)
        self.error("forbidden", self.action, "neighbor-coordinator", "confirm-disclosure", {"check": "check-one"})
        self.error("disclosure_state", self.action, "drawing-auditor", "attest-disclosure", {"check": "check-one"})
        self.error("disclosure_state", self.action, "desk-coordinator", "issue-disclosure",
                   {"check": "check-one", "statement": "statement-one"})
        self.action("desk-coordinator", "confirm-disclosure", {"check": "check-one"}, "fixed-confirm")
        self.error("forbidden", self.action, "desk-auditor", "attest-disclosure", {"check": "check-one"})
        self.error("forbidden", self.action, "neighbor-audit", "attest-disclosure", {"check": "check-one"})
        self.error("disclosure_state", self.action, "desk-coordinator", "issue-disclosure",
                   {"check": "check-one", "statement": "statement-one"})
        self.action("drawing-auditor", "attest-disclosure", {"check": "check-one"})
        doc = self.issue()
        self.assertEqual(doc["payload"]["conclusion"], "indeterminate_at_cutoff")
        self.assertFalse(doc["payload"]["window_complete"])
        self.assertTrue(self.desk.verify_disclosure(doc)["valid"])
        self.assertEqual(self.desk.inspect()["counts"]["disclosure_statements"], 1)

    def test_opened_within_validity_records_openings_and_findings_without_digests(self):
        permit = self.prepare()
        self.clock.advance(120)
        self.open_check(end=self.clock())
        doc = self.issue()
        body = doc["payload"]
        self.assertEqual(body["conclusion"], "opened_within_validity")
        self.assertTrue(body["window_complete"])
        self.assertEqual(len(body["disclosures"]), 1)
        self.assertEqual(body["findings"], [])
        self.assertNotIn("digest", json.dumps(body))
        self.assertNotIn(ORIGINAL, str(doc))
        self.assertFalse(body["subsequent_change"])
        self.assertEqual([note["code"] for note in body["notices"]], ["refusal_attempts_not_recorded"])

    def test_unopened_ended_permission_is_distinguished_from_opened_one(self):
        self.claim()
        self.attach("drawing")
        self.grant("drawing", "drawing-reviewer", "permit-quiet")
        self.clock.advance(120)
        self.open_check(code="check-quiet", permit="permit-quiet", auditor="drawing-auditor",
                        end=self.clock())
        doc = self.action("desk-coordinator", "issue-disclosure",
                          {"check": "check-quiet", "statement": "statement-quiet"})
        self.assertEqual(doc["payload"]["conclusion"], "no_open_recorded")
        self.assertEqual(doc["payload"]["disclosures"], [])
        codes = {note["code"] for note in doc["payload"]["notices"]}
        self.assertIn("no_open_recorded", codes)
        self.assertIn("refusal_attempts_not_recorded", codes)

    def test_withdrawn_permission_states_requests_were_not_disclosed(self):
        self.prepare(open_it=False, revoke=True)
        self.error("permission_unavailable", self.view_grant)
        self.clock.advance(120)
        self.open_check(end=self.clock())
        doc = self.issue()
        body = doc["payload"]
        self.assertEqual(body["conclusion"], "withdrawn_requests_not_disclosed")
        self.assertEqual(body["disclosures"], [])
        ending = body["endings"][0]
        self.assertEqual(ending["reason"], "resident_withdrew")
        codes = {note["code"] for note in body["notices"]}
        self.assertEqual(codes, {"withdrawn_requests_not_disclosed", "refusal_attempts_not_recorded"})

    def test_indeterminate_when_window_extends_past_cutoff(self):
        self.prepare()
        self.clock.advance(120)
        self.open_check(end=self.clock() + 7200)
        doc = self.issue()
        self.assertEqual(doc["payload"]["conclusion"], "indeterminate_at_cutoff")
        self.assertFalse(doc["payload"]["window_complete"])
        self.assertIn("indeterminate_at_cutoff", {n["code"] for n in doc["payload"]["notices"]})

    def test_subsequent_change_is_marked_when_authorization_ends_before_issue(self):
        self.prepare(open_it=False)
        self.open_check(end=self.clock() + 60)
        self.action("resident-alpha", "revoke-review", {"permission": "permit-drawing"})
        doc = self.issue(statement="statement-changing")
        self.assertTrue(doc["payload"]["subsequent_change"])
        self.assertIn("state", doc["payload"]["changed_fields"])
        self.assertEqual(doc["payload"]["authorization"]["reason"], "resident_withdrew")

    def test_issue_requires_reattestation_when_new_facts_arrive(self):
        self.prepare()
        self.open_check()
        with self.database.transaction(write=True) as db:
            audit.log(db, self.clock() + 1, "drawing-reviewer", "material_disclosed", "permit-drawing",
                      cid=CASE, offices=("demo-drawing", "demo-stall"), detail={"category": "drawing"})
        self.error("disclosure_reattest_required", self.issue)
        self.action("drawing-auditor", "attest-disclosure", {"check": "check-one"}, "reattest")
        doc = self.issue()
        self.assertEqual(len(doc["payload"]["disclosures"]), 2)
        self.assertTrue(self.desk.inspect()["ok"])

    def test_correction_keeps_original_and_documents_difference(self):
        self.prepare(open_it=False, revoke=True)
        self.clock.advance(120)
        self.open_check(end=self.clock() + 7200)
        first = self.issue(statement="statement-first")
        self.assertEqual(first["payload"]["conclusion"], "indeterminate_at_cutoff")
        correction = self.action("resident-alpha", "request-disclosure", {
            "check": "check-corrected", "permission": "permit-drawing",
            "window_start": self.clock() - 600, "window_end": self.clock(),
            "supersedes": "statement-first", "reason": "range_clarification",
        })
        self.assertEqual(correction["supersedes"], "statement-first")
        self.error("forbidden", self.action, "resident-beta", "request-disclosure", {
            "check": "check-not-own", "permission": "permit-drawing",
            "window_start": self.clock() - 10, "window_end": self.clock(),
            "supersedes": "statement-first", "reason": "range_clarification",
        })
        self.action("desk-coordinator", "confirm-disclosure", {"check": "check-corrected"})
        self.action("drawing-auditor", "attest-disclosure", {"check": "check-corrected"})
        second = self.action("desk-coordinator", "issue-disclosure",
                             {"check": "check-corrected", "statement": "statement-second"})
        self.assertEqual(second["payload"]["version"], 2)
        self.assertEqual(second["payload"]["supersedes"], "statement-first")
        diff = second["payload"]["difference"]
        self.assertTrue(diff["window_changed"])
        self.assertEqual(diff["conclusion_before"], "indeterminate_at_cutoff")
        self.assertEqual(diff["conclusion_after"], "withdrawn_requests_not_disclosed")
        original = self.action("resident-alpha", "view-disclosure", {"statement": "statement-first"})
        self.assertEqual(original["status"], "superseded")
        self.assertEqual(original["successor"], "statement-second")
        self.assertTrue(self.desk.verify_disclosure(
            {"payload": original["payload"], "signature": original["signature"]})["valid"])
        current = self.action("resident-alpha", "view-disclosure", {"statement": "statement-second"})
        self.assertEqual(current["status"], "current")
        self.assertTrue(self.desk.inspect()["ok"])

    def test_correction_must_target_the_same_authorization(self):
        self.claim()
        self.attach("drawing")
        self.attach("safety")
        self.grant("drawing", "drawing-reviewer", "permit-drawing")
        self.grant("safety", "safety-reviewer", "permit-safety")
        self.view_grant("drawing-reviewer", "permit-drawing")
        self.clock.advance(120)
        self.open_check(code="check-first", permit="permit-drawing", auditor="drawing-auditor",
                        end=self.clock())
        self.action("desk-coordinator", "issue-disclosure",
                    {"check": "check-first", "statement": "statement-first"})
        self.error("disclosure_scope", self.action, "resident-alpha", "request-disclosure", {
            "check": "check-wrong-permit", "permission": "permit-safety",
            "window_start": self.clock() - 600, "window_end": self.clock(),
            "supersedes": "statement-first", "reason": "later_change",
        })
        self.error("choice", self.action, "resident-alpha", "request-disclosure", {
            "check": "check-no-reason", "permission": "permit-drawing",
            "window_start": self.clock() - 600, "window_end": self.clock(),
            "supersedes": "statement-first",
        })

    def test_view_and_list_are_isolated_by_role(self):
        self.prepare()
        self.open_check()
        self.issue()
        self.error("not_found", self.action, "resident-beta", "view-disclosure",
                   {"statement": "statement-one"})
        self.error("not_found", self.action, "neighbor-audit", "view-disclosure",
                   {"statement": "statement-one"})
        resident_list = self.action("resident-alpha", "list-disclosure", {})
        self.assertEqual([item["check"] for item in resident_list["items"]], ["check-one"])
        coordinator_list = self.action("desk-coordinator", "list-disclosure",
                                       {"state": "statement_issued"})
        self.assertEqual(coordinator_list["items"][0]["statement"], "statement-one")
        auditor_list = self.action("drawing-auditor", "list-disclosure", {})
        self.assertEqual(auditor_list["items"][0]["permission"], "permit-drawing")
        self.assertEqual(self.action("neighbor-audit", "list-disclosure", {})["items"], [])
        self.error("forbidden", self.action, "drawing-reviewer", "list-disclosure", {})

    def test_two_ended_authorizations_contrast_opened_against_unopened(self):
        self.claim()
        self.attach("drawing")
        self.attach("safety")
        opened = self.grant("drawing", "drawing-reviewer", "permit-drawing")
        quiet = self.grant("safety", "safety-reviewer", "permit-safety")
        self.view_grant("drawing-reviewer", "permit-drawing")
        self.decide("drawing-reviewer", "permit-drawing")
        self.action("resident-alpha", "revoke-review", {"permission": quiet["permission"]})
        self.clock.advance(120)
        self.open_check(code="check-open", permit="permit-drawing", auditor="drawing-auditor",
                        end=self.clock())
        open_doc = self.action("desk-coordinator", "issue-disclosure",
                               {"check": "check-open", "statement": "statement-open"})
        self.open_check(code="check-quiet", permit="permit-safety", auditor="safety-auditor",
                        end=self.clock())
        quiet_doc = self.action("desk-coordinator", "issue-disclosure",
                                {"check": "check-quiet", "statement": "statement-quiet"})
        self.assertEqual(open_doc["payload"]["conclusion"], "opened_within_validity")
        self.assertEqual(quiet_doc["payload"]["conclusion"], "withdrawn_requests_not_disclosed")
        self.assertNotEqual(open_doc["payload"]["statement"], quiet_doc["payload"]["statement"])
        self.assertEqual(
            self.action("safety-auditor", "list-disclosure", {})["items"][0]["permission"],
            "permit-safety",
        )

    def test_returned_permission_without_opening_is_no_open_recorded_with_return_fact(self):
        self.prepare(open_it=False)
        self.action("drawing-reviewer", "return-review", {
            "permission": "permit-drawing", "reason": "conflict_declared",
        })
        self.clock.advance(120)
        self.open_check(end=self.clock())
        doc = self.issue(statement="statement-returned")
        self.assertEqual(doc["payload"]["conclusion"], "no_open_recorded")
        self.assertEqual(doc["payload"]["returns"][0]["reason"], "conflict_declared")
        self.assertEqual(doc["payload"]["disclosures"], [])

    def test_material_replacement_before_issue_marks_subsequent_change_but_keeps_history(self):
        self.prepare()
        self.open_check()
        self.attach("drawing", REPLACEMENT)
        doc = self.issue(statement="statement-replaced")
        body = doc["payload"]
        self.assertTrue(body["subsequent_change"])
        self.assertEqual(len(body["disclosures"]), 1)
        self.assertEqual(body["permission"]["material_revision"], 1)
        self.assertEqual(body["authorization"]["state"], "withdrawn")
        self.assertEqual(body["authorization"]["reason"], "material_replaced")

    def test_timeline_lists_disclosure_events_for_case_participants_only(self):
        self.prepare()
        self.open_check()
        self.issue()
        events = self.action("resident-alpha", "case-timeline", {"case": CASE})["items"]
        kinds = {item["action"] for item in events}
        self.assertIn("disclosure_requested", kinds)
        self.assertIn("disclosure_confirmed", kinds)
        self.assertIn("disclosure_attested", kinds)
        self.assertIn("disclosure_issued", kinds)
        self.assertEqual(
            self.action("desk-coordinator", "case-timeline",
                        {"case": CASE, "kind": "disclosure_issued"})["items"][0]["action"],
            "disclosure_issued",
        )
        self.error("not_found", self.action, "resident-beta", "case-timeline", {"case": CASE})

    def test_disclosure_request_does_not_stop_normal_handling(self):
        self.claim()
        self.attach("drawing")
        self.grant()
        self.open_check()
        self.view_grant()
        finding = self.decide()
        self.assertEqual(finding["result"], "verified")
        self.action("drawing-auditor", "attest-disclosure", {"check": "check-one"}, "reattest-normal")
        doc = self.issue()
        self.assertEqual(doc["payload"]["findings"][0]["result"], "verified")
        self.assertEqual(self.action("resident-alpha", "view-case", {"case": CASE})["state"], "collecting")

    def test_signed_statement_detects_tampering_and_unknown_receipts(self):
        self.prepare()
        self.open_check()
        doc = self.issue()
        tampered = deepcopy(doc)
        tampered["payload"]["conclusion"] = "no_open_recorded"
        self.assertEqual(self.desk.verify_disclosure(tampered)["reason"], "signature")
        unknown = deepcopy(doc)
        unknown["payload"]["statement"] = "statement-unknown"
        self.assertIn(self.desk.verify_disclosure(unknown)["reason"],
                      {"unknown_receipt", "signature"})
        self.assertTrue(self.desk.inspect()["ok"])


class DisclosureTerminal(Scenario):
    def setUp(self):
        super().setUp()
        self.server = Server(0, self.desk)
        self.thread = Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
        self.thread.start()
        self.addCleanup(self.shutdown)
        self.port = self.server.server_port

    def shutdown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def client(self, who):
        sign = Client(self.port).post("/v1/session",
                                      {"code": who, "password": self.passwords[who]})
        client = Client(self.port, sign["session"])
        client.post("/v1/recheck", {"password": self.passwords[who]})
        return client

    def test_save_evidence_exports_only_signed_statement(self):
        self.claim()
        self.attach()
        self.grant()
        self.view_grant()
        self.clock.advance(120)
        resident, coordinator = self.client("resident-alpha"), self.client("desk-coordinator")
        auditor = self.client("drawing-auditor")
        resident.call("request-disclosure", "term-request", {
            "check": "check-term", "permission": "permit-drawing",
            "window_start": self.clock() - 600, "window_end": self.clock(),
        })
        coordinator.call("confirm-disclosure", "term-confirm", {"check": "check-term"})
        auditor.call("attest-disclosure", "term-attest", {"check": "check-term"})
        issued = coordinator.call("issue-disclosure", "term-issue",
                                  {"check": "check-term", "statement": "statement-term"})
        query = self.root / "query.json"
        output = self.root / "statement.evidence"
        from marketdesk import files, terminal
        session_file = self.root / "resident.session"
        files.write_document(query, {"statement": "statement-term"})
        files.write_document(session_file, {
            "person": "resident-alpha", "bearer": resident.bearer,
            "expires": self.clock() + 3600, "port": self.port,
        })
        parser = terminal.options()
        args = parser.parse_args(["--port", str(self.port), "--session", str(session_file),
                                  "save-evidence", "view-disclosure", "term-save",
                                  str(query), str(output)])
        result = terminal.terminal(args)
        self.assertEqual(result["action"], "view-disclosure")
        saved = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(set(saved), {"payload", "signature"})
        self.assertEqual(saved["payload"]["statement"], "statement-term")
        self.assertEqual(self.desk.verify_disclosure(saved)["valid"], True)
        self.assertEqual(issued["payload"], saved["payload"])
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
