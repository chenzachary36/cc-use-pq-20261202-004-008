"""核对分类披露、材料换版、审核退回和并发。"""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from marketdesk.contracts import Refusal
from support import CASE, ORIGINAL, REPLACEMENT, Scenario


class Reviews(Scenario):
    def test_transfer_of_digest_is_limited_to_named_and_recently_verified_reviewer(self):
        self.claim()
        self.attach()
        self.error("forbidden", self.grant, name="neighbor-drawing")
        self.error("forbidden", self.grant, name="safety-reviewer")
        permit = self.grant()
        self.assertNotIn("digest", permit)
        progress = self.state("desk-coordinator")
        self.assertTrue(all("digest" not in item for item in progress["items"]))
        self.error("not_found", self.state, "drawing-reviewer")
        self.error("forbidden", self.view_grant, "backup-drawing")
        redacted = self.action("drawing-reviewer", "reviews-due", {"seconds": 7200})
        self.assertEqual(redacted["items"][0]["permission"], permit["permission"])
        self.assertNotIn("digest", redacted["items"][0])
        late = self.login("drawing-reviewer", recent=False)
        self.error("fresh_proof_required", self.desk.invoke, late, {
            "action": "open-review", "request": "not-fresh-req", "body": {"permission": permit["permission"]},
        })
        opened = self.view_grant()
        self.assertEqual(opened["digest"], ORIGINAL)
        self.assertEqual(self.view_grant(), opened)

    def test_material_replacement_invalidates_only_linked_permission(self):
        self.claim()
        self.attach("drawing")
        self.attach("safety")
        keep = self.grant("safety", "safety-reviewer", "permit-safety")
        stale = self.grant()
        self.view_grant()
        unchanged = self.attach("drawing")
        self.assertTrue(unchanged["unchanged"])
        new = self.attach("drawing", REPLACEMENT)
        self.assertEqual(new["invalidated_permissions"], [stale["permission"]])
        self.assertEqual(new["material_revision"], 2)
        self.error("permission_unavailable", self.view_grant)
        self.error("permission_unavailable", self.decide)
        opened = self.view_grant("safety-reviewer", keep["permission"])
        self.assertEqual(opened["digest"], ORIGINAL)
        checked = self.decide("safety-reviewer", keep["permission"])
        self.assertEqual(checked["material_revision"], 1)
        grant = self.grant(name="backup-drawing", permission="permit-replacement")
        self.assertEqual(grant["material_revision"], 2)
        self.assertEqual(self.view_grant("backup-drawing", "permit-replacement")["digest"], REPLACEMENT)
        self.assertTrue(self.desk.inspect()["ok"])

    def test_review_return_releases_scope_without_recording_finding(self):
        self.claim()
        self.attach()
        current = self.grant()
        self.view_grant()
        data = {"permission": current["permission"], "reason": "conflict_declared"}
        returned = self.action("drawing-reviewer", "return-review", data, "returned-default")
        self.assertEqual(returned["state"], "withdrawn")
        self.assertEqual(self.action("drawing-reviewer", "return-review", data, "returned-default"), returned)
        self.assertEqual(self.action("resident-alpha", "list-findings", {"case": CASE})["items"], [])
        other = self.grant(name="backup-drawing", permission="second-review")
        self.assertEqual(other["state"], "issued")
        self.error("permission_unavailable", self.view_grant)
        self.assertEqual(self.view_grant("backup-drawing", "second-review")["digest"], ORIGINAL)
        events = self.action("drawing-reviewer", "case-timeline", {"case": CASE})["items"]
        self.assertEqual({item["subject"] for item in events}, {current["permission"]})
        self.assertIn("review_returned", [item["action"] for item in events])

    def test_expired_permission_cannot_disclose_or_block_a_fresh_grant(self):
        self.claim()
        self.attach()
        self.grant(expires=self.clock() + 30)
        self.clock.advance(30)
        self.error("permission_expired", self.view_grant)
        index = self.action("drawing-reviewer", "list-permissions", {"case": CASE})
        self.assertEqual(index["items"][0]["state"], "expired")
        prepared = self.grant(name="backup-drawing", permission="permit-renewal")
        self.assertEqual(prepared["state"], "issued")
        statuses = self.action("resident-alpha", "list-permissions", {"case": CASE})["items"]
        self.assertEqual([item["state"] for item in statuses], ["withdrawn", "issued"])
        self.assertEqual(self.desk.clean()["expired_permissions"], [])

    def test_disabling_office_blocks_live_grant_and_preserves_approved_facts(self):
        self.claim()
        self.complete("safety", "safety-reviewer")
        self.attach()
        self.grant()
        before = self.view_grant()
        freeze = self.desk.status("office", "demo-drawing", False)
        self.assertEqual(freeze["ended_permissions"], [before["permission"]])
        self.desk.status("office", "demo-drawing", True)
        self.error("not_authenticated", self.view_grant)
        self.tokens.pop("drawing-reviewer")
        self.error("permission_unavailable", self.view_grant)
        report = self.desk.registry_report("outages", {"office": "demo-drawing"})
        self.assertEqual(report["categories"][0]["matches"], 1)
        findings = self.action("resident-alpha", "list-findings", {"case": CASE})
        self.assertEqual(findings["items"][0]["result"], "verified")
        self.assertEqual(len(findings["items"]), 1)

    def test_confirmation_and_revocation_are_serialized(self):
        self.claim()
        self.attach()
        self.grant()
        self.view_grant()
        ready = Barrier(2)

        def perform(action):
            ready.wait(timeout=3)
            try:
                return action()
            except Refusal as exc:
                return exc.code

        def cancel():
            return self.action("resident-alpha", "revoke-review", {"permission": "permit-drawing"})

        with ThreadPoolExecutor(2) as threads:
            finding = threads.submit(perform, self.decide)
            revoke = threads.submit(perform, cancel)
            answers = (finding.result(), revoke.result())
        if isinstance(answers[0], dict):
            self.assertEqual(answers[1], "finding_already_issued")
            self.assertEqual(self.desk.inspect()["counts"]["findings"], 1)
        else:
            self.assertEqual(answers[0], "permission_unavailable")
            self.assertEqual(answers[1]["state"], "withdrawn")
            self.assertEqual(self.desk.inspect()["counts"]["findings"], 0)
        self.assertTrue(self.desk.inspect()["ok"])

    def test_failed_finding_requires_correction_and_changes_coordinator_wait_reason(self):
        self.claim()
        self.attach()
        self.grant()
        self.view_grant()
        status = self.decide(result="needs_correction", request="fixed-refusal")
        self.assertEqual(self.decide(result="needs_correction", request="fixed-refusal"), status)
        self.error("material_already_checked", self.grant, permission="duplicate-result")
        queue = self.action("desk-coordinator", "coordinator-queue", {"status": "needs_correction"})
        drawing = next(item for item in queue["items"][0]["categories"] if item["category"] == "drawing")
        self.assertEqual(drawing["state"], "needs_correction")
        self.error("forbidden", self.action, "resident-alpha", "coordinator-queue", {})
        self.attach("drawing", REPLACEMENT)
        queue = self.action("desk-coordinator", "coordinator-queue", {"status": "awaiting_consent"})
        self.assertEqual(queue["items"][0]["case"], CASE)
        history = self.action("resident-alpha", "list-findings", {"case": CASE})
        self.assertFalse(history["items"][0]["current_material"])
