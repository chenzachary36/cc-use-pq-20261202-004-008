"""在身份核验和业务事务之间提供一致的幂等语义。"""

from dataclasses import dataclass
import json
import time

from . import audit, certificates, consultations, disclosure, export, identity, integrity, materials, registry_report, review, timeline, views, workload
from .contracts import canonical, fields, fingerprint, identifier, integer, refuse, stale, unauthenticated


@dataclass(frozen=True)
class Action:
    handler: object
    write: bool
    replay: bool = False
    key: bool = False
    request_parameter: bool = False


ACTIONS = {
    "whoami": Action(identity.profile, False),
    "sessions": Action(identity.sessions, False),
    "retire-session": Action(identity.retire_session, True),
    "signout": Action(identity.signout, True),
    "staff-list": Action(identity.list_staff, False),
    "record-consultation": Action(consultations.record, True, key=True),
    "revise-consultation": Action(consultations.revise, True, key=True, request_parameter=True),
    "discard-consultation": Action(consultations.discard, True, True),
    "view-consultation": Action(consultations.visible, False),
    "list-consultations": Action(consultations.queue, False),
    "claim-consultation": Action(consultations.claim, True, True),
    "attach-material": Action(materials.attach, True, True),
    "close-case": Action(materials.dispose, True, True),
    "reopen-case": Action(materials.reopen, True, True),
    "grant-review": Action(review.grant, True, True),
    "revoke-review": Action(review.revoke, True, True),
    "open-review": Action(review.open_grant, True),
    "return-review": Action(review.return_grant, True, True),
    "enter-finding": Action(review.decide, True, True),
    "issue-certificate": Action(certificates.release, True, True, True),
    "view-certificate": Action(certificates.visible, False),
    "list-certificates": Action(certificates.history, False),
    "view-case": Action(views.one, False),
    "case-timeline": Action(timeline.list_events, False),
    "compare-cycles": Action(timeline.cycle_comparison, False),
    "list-cases": Action(views.case_list, False),
    "list-permissions": Action(views.permission_index, False),
    "list-findings": Action(views.findings, False),
    "view-audit": Action(audit.visible, False),
    "export-audit": Action(export.make, True, True, True),
    "coordinator-queue": Action(workload.queue, False),
    "reviews-due": Action(workload.due_soon, False),
    "request-disclosure": Action(disclosure.request, True, True),
    "confirm-disclosure": Action(disclosure.confirm, True, True),
    "attest-disclosure": Action(disclosure.attest, True, True),
    "issue-disclosure": Action(disclosure.issue, True, True, True),
    "view-disclosure": Action(disclosure.view, False),
    "list-disclosure": Action(disclosure.list_checks, False),
}


class Desk:
    """本机入口共用的身份和事务服务。"""

    def __init__(self, store, master, clock=time.time):
        if not isinstance(master, bytes) or len(master) != 32:
            raise ValueError("服务签章密钥必须为 32 字节")
        self.store, self.master, self.clock = store, master, clock

    def at(self):
        return integer(int(self.clock()), "服务时间")

    def invoke(self, token, request):
        fields(request, ("action", "request", "body"))
        name = identifier(request["action"], "操作")
        request_id = identifier(request["request"], "请求")
        action = ACTIONS.get(name)
        if action is None:
            refuse("unknown_action", "不支持该操作")
        body = request["body"]
        if not isinstance(body, dict):
            refuse("fields", "业务正文须为对象")
        with self.store.transaction(write=action.write) as db:
            now = self.at()
            who = identity.resolve(db, now, token)
            if not action.replay:
                return self.apply(action, db, who, now, body, request_id)
            wanted = fingerprint({"action": name, "body": body})
            older = db.execute("SELECT * FROM requests WHERE person=? AND request=?", (who.code, request_id)).fetchone()
            if older:
                if older["digest"] != wanted:
                    stale("request_reused", "请求编号已用于其他业务内容")
                return json.loads(older["response"])
            result = self.apply(action, db, who, now, body, request_id)
            db.execute(
                "INSERT INTO requests(person,request,digest,action,response,recorded) VALUES(?,?,?,?,?,?)",
                (who.code, request_id, wanted, name, canonical(result), now),
            )
            return result

    def apply(self, action, db, who, now, body, request_id):
        args = (self.master,) if action.key else ()
        if action.request_parameter:
            args += (request_id,)
        return action.handler(db, who, now, body, *args)

    @staticmethod
    def authenticating(result):
        body, refusal = result
        if refusal == "limited":
            refuse("login_limited", "身份核验暂缓，请稍后再试", 429)
        if refusal:
            unauthenticated()
        return body

    def signin(self, data):
        with self.store.transaction(write=True) as db:
            outcome = identity.signin(db, self.at(), data)
        return self.authenticating(outcome)

    def recheck(self, token, data):
        with self.store.transaction(write=True) as db:
            now = self.at()
            who = identity.resolve(db, now, token)
            outcome = identity.recheck(db, now, who, data)
        return self.authenticating(outcome)

    def import_registry(self, data):
        with self.store.transaction(write=True) as db:
            return identity.import_people(db, self.at(), data)

    def reset(self, code, password):
        with self.store.transaction(write=True) as db:
            return identity.reset(db, self.at(), code, password)

    def status(self, kind, code, enabled):
        with self.store.transaction(write=True) as db:
            now = self.at()
            result = identity.toggle(db, now, kind, code, enabled)
            affected = []
            if result["changed"] and not enabled:
                if kind == "office":
                    condition = "office=? OR case_id IN (SELECT code FROM cases WHERE office=?)"
                else:
                    condition = "reviewer=? OR owner=?"
                affected = materials.withdraw_matching(db, now, condition, (code, code), "registry_disabled")
            return result | {"ended_permissions": affected}

    def clean(self):
        with self.store.transaction(write=True) as db:
            now = self.at()
            return identity.clean(db, now) | {"expired_permissions": materials.withdraw_matching(
                db, now, "expires<=?", (now,), "expired",
            )}

    def inspect(self):
        with self.store.transaction() as db:
            return integrity.inspect(db, self.master)

    def verify(self, document):
        with self.store.transaction() as db:
            return certificates.verify(db, document, self.master)

    def change_password(self, token, data):
        with self.store.transaction(write=True) as db:
            now = self.at()
            who = identity.resolve(db, now, token)
            outcome = identity.change_password(db, who, now, data)
        return self.authenticating(outcome)

    def verify_export(self, document):
        with self.store.transaction() as db:
            return export.verify(db, document, self.master)

    def verify_disclosure(self, document):
        with self.store.transaction() as db:
            return disclosure.verify(db, document, self.master)

    def registry_report(self, name, request):
        operation = {"staff": registry_report.staff, "outages": registry_report.outages}.get(name)
        if operation is None:
            refuse("report_name", "不支持该名册报告")
        with self.store.transaction() as db:
            return operation(db, self.at(), request)
