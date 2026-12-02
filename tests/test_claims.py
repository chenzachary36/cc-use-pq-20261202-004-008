"""核对匿名咨询、凭据世代、登录控制和身份竞争。"""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from marketdesk import identity
from marketdesk.consultations import CARD_LIFETIME
from marketdesk.contracts import Refusal
from support import CASE, NOW, Scenario


class Claims(Scenario):
    def test_claim_requires_both_valid_card_and_resident_proof(self):
        original = self.card()
        self.assertEqual(original, self.card())
        self.error("consultation_exists", self.action, "second-clerk", "record-consultation",
                   {"code": CASE, "topic": "extension"})
        data = {"consultation": CASE, "claim_card": original["claim_card"]}
        self.error("forbidden", self.action, "desk-clerk", "claim-consultation", data)
        no_recent = self.login("resident-alpha", recent=False)
        self.error("fresh_proof_required", self.desk.invoke, no_recent, {
            "action": "claim-consultation", "request": "fresh-needed", "body": data,
        })
        self.error("not_found", self.action, "resident-beta", "claim-consultation",
                   {"consultation": CASE, "claim_card": "U" * 43})
        outcome = self.action("resident-alpha", "claim-consultation", data, "claim-fixed")
        self.assertEqual(outcome["version"], 1)
        self.assertEqual(self.action("resident-alpha", "claim-consultation", data, "claim-fixed"), outcome)
        self.error("not_found", self.action, "resident-beta", "claim-consultation", data)
        row = self.action("desk-clerk", "view-consultation", {"consultation": CASE})
        self.assertNotIn("claimed_by", row)
        self.assertNotIn("claim_card", row)
        self.error("not_found", self.state, "resident-beta")

    def test_rotating_card_is_consistent_after_lost_reply_but_old_card_cannot_claim(self):
        initial = self.card()
        request = {"consultation": CASE, "topic": "relocation", "previous_card": initial["claim_card"]}
        new = self.action("desk-clerk", "revise-consultation", request, "same-rotation")
        retry = self.action("desk-clerk", "revise-consultation", request, "same-rotation")
        self.assertEqual(new, retry)
        self.assertNotEqual(initial["claim_card"], new["claim_card"])
        self.assertEqual(new["generation"], 2)
        self.error("request_reused", self.action, "desk-clerk", "revise-consultation",
                   request | {"topic": "rebuild"}, "same-rotation")
        original = {"consultation": CASE, "claim_card": initial["claim_card"]}
        self.error("not_found", self.action, "resident-alpha", "claim-consultation", original)
        accepted = original | {"claim_card": new["claim_card"]}
        self.assertEqual(self.action("resident-alpha", "claim-consultation", accepted)["topic"], "relocation")
        self.error("card_replay_ended", self.action, "desk-clerk", "revise-consultation", request, "same-rotation")
        with self.database.transaction() as db:
            records = [str(tuple(row)) for row in db.execute("SELECT * FROM requests")]
            records += [str(tuple(row)) for row in db.execute("SELECT * FROM card_updates")]
        self.assertTrue(all(initial["claim_card"] not in r and new["claim_card"] not in r for r in records))

    def test_simultaneous_claims_create_only_one_owner(self):
        original = self.card()
        self.token("resident-alpha")
        self.token("resident-beta")
        gate = Barrier(2)
        data = {"consultation": CASE, "claim_card": original["claim_card"]}

        def try_to_claim(role):
            gate.wait(timeout=3)
            try:
                return self.action(role, "claim-consultation", data)
            except Refusal as failure:
                return failure.code

        with ThreadPoolExecutor(2) as workers:
            answers = list(workers.map(try_to_claim, ("resident-alpha", "resident-beta")))
        self.assertEqual(answers.count("not_found"), 1)
        self.assertEqual(self.desk.inspect()["counts"]["cases"], 1)
        available = [value for value in answers if isinstance(value, dict)]
        self.assertEqual(available[0]["case"], CASE)

    def test_expired_card_is_visible_as_expired_to_the_correct_booth(self):
        card = self.card()
        self.clock.advance(CARD_LIFETIME)
        self.error("not_authenticated", self.action, "desk-clerk", "list-consultations", {"state": "expired"})
        self.tokens.pop("desk-clerk")
        found = self.action("desk-clerk", "list-consultations", {"state": "expired"})
        self.assertEqual(len(found["items"]), 1)
        self.assertEqual(found["items"][0]["state"], "expired")
        self.assertEqual(self.action("neighbor-clerk", "list-consultations", {})["items"], [])
        data = {"consultation": CASE, "claim_card": card["claim_card"]}
        self.error("not_found", self.action, "resident-alpha", "claim-consultation", data)
        self.assertEqual(self.desk.inspect()["counts"]["cases"], 0)

    def test_failed_login_persists_but_does_not_revive_disabled_person(self):
        request = {"code": "resident-alpha", "password": "mismatched-synthetic-pass"}
        for _ in range(identity.FAIL_LIMIT):
            self.error("not_authenticated", self.desk.signin, request)
        correct = request | {"password": self.passwords["resident-alpha"]}
        self.error("login_limited", self.desk.signin, correct)
        self.clock.advance(identity.COOLDOWN)
        key = self.login("resident-alpha")
        self.desk.status("person", "resident-alpha", False)
        self.desk.status("person", "resident-alpha", True)
        self.error("not_authenticated", self.desk.invoke, key, {"action": "whoami", "request": "query-profile", "body": {}})
        updated = self.login("resident-alpha")
        self.assertNotEqual(updated, key)
        self.assertTrue(self.desk.inspect()["audit"]["valid"])

    def test_stopping_another_session_and_password_changes_keep_other_roles_safe(self):
        first = self.token("resident-alpha")
        other = self.login("resident-alpha")
        report = self.action("resident-alpha", "sessions", {})
        self.assertEqual(len(report["items"]), 2)
        selected = next(item for item in report["items"] if not item["current"])
        self.error("not_found", self.action, "resident-beta", "retire-session", {"session": selected["code"]})
        ended = self.action("resident-alpha", "retire-session", {"session": selected["code"]})
        self.assertEqual(ended["ended"], NOW)
        body = {"action": "whoami", "request": "view-other-session", "body": {}}
        self.error("not_authenticated", self.desk.invoke, other, body)
        update = self.desk.change_password(first, {
            "previous": self.passwords["resident-alpha"], "new": "new-synthetic-passphrase",
        })
        self.assertTrue(update["signin_required"])
        self.error("not_authenticated", self.desk.invoke, first, body)
        checked = self.desk.signin({"code": "resident-alpha", "password": "new-synthetic-passphrase"})
        self.assertEqual(checked["role"], "resident")
