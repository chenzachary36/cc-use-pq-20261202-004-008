"""验证回环服务、独占卡文件以及摘要不上传原件。"""

import hashlib
import http.client
import json
import os
from threading import Thread

from marketdesk import files, terminal
from marketdesk.httpd import REQUEST_LIMIT, Server
from support import CASE, NOW, Scenario


class Terminal(Scenario):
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

    def wire(self, method, path, body, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            conn.request(method, path, body=body, headers=headers or {"Content-Type": "application/json"})
            reply = conn.getresponse()
            return reply.status, reply.headers, json.loads(reply.read())
        finally:
            conn.close()

    def actual_session(self, who):
        client = terminal.Client(self.port)
        result = client.post("/v1/session", {"code": who, "password": self.passwords[who]})
        client.bearer = result["session"]
        client.post("/v1/recheck", {"password": self.passwords[who]})
        return client, terminal.SessionFile(who, result["session"], result["expires"], self.port)

    def test_terminal_print_replace_and_claim_do_not_display_card_secret(self):
        _, clerk = self.actual_session("desk-clerk")
        _, resident = self.actual_session("resident-alpha")
        host = self.root / "clerk.session"
        own = self.root / "resident.session"
        original, replacement = self.root / "original.card", self.root / "replacement.card"
        files.write_document(host, clerk.record())
        files.write_document(own, resident.record())
        parser = terminal.options()

        def run(session, *arguments):
            args = parser.parse_args(["--port", str(self.port), "--session", str(session), *arguments])
            return terminal.terminal(args)

        result = run(host, "print-card", "print-prompt", CASE, "extension", str(original))
        self.assertNotIn("claim_card", result)
        self.assertEqual(original.stat().st_mode & 0o777, 0o600)
        report = run(host, "replace-card", "record-replacement", str(original), "rebuild", str(replacement))
        self.assertEqual(report["consultation"], CASE)
        self.error("not_found", run, own, "claim-card", "claim-old-card", str(original))
        accepted = run(own, "claim-card", "claim-latest", str(replacement))
        self.assertEqual(accepted["topic"], "rebuild")
        self.assertEqual(run(own, "claim-card", "claim-latest", str(replacement)), accepted)
        self.error("file_exists", run, host, "print-card", "no-overwrite", CASE, "rebuild", str(original))

    def test_protocol_rejects_malformed_json_and_foreign_hosts(self):
        checks = [
            (self.wire("POST", "/v1/session", b'{"code":"a","code":"b"}'), 400, "json"),
            (self.wire("POST", "/v1/session", b'{"number":NaN}'), 400, "json"),
            (self.wire("POST", "/v1/session", b'{"text":"\\ud800"}'), 400, "json"),
            (self.wire("POST", "/v1/session", b"x" * (REQUEST_LIMIT + 1)), 413, "body_limit"),
            (self.wire("POST", "/v1/session", b"{}", {"Host": "test.invalid", "Content-Type": "application/json"}),
             400, "host"),
            (self.wire("POST", "/v1/session", b"{}", {"Content-Type": "text/plain"}), 415, "media"),
            (self.wire("POST", "/v1/call", b"{}"), 401, "not_authenticated"),
            (self.wire("GET", "/v1/session", None), 405, "method"),
        ]
        for (code, headers, document), expected, label in checks:
            with self.subTest(label=label):
                self.assertEqual(code, expected)
                self.assertEqual(document["error"]["code"], label)
                self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(self.desk.inspect()["counts"]["consultations"], 0)

    def test_local_digest_and_independent_port_session_binding(self):
        source = self.root / "sealed.local.json"
        content = b"synthetic physical declaration content"
        files.exclusive(source, content)
        recorded = files.document_digest(source)
        self.assertEqual(recorded["digest"], hashlib.sha256(content).hexdigest())
        self.assertEqual(recorded["bytes"], len(content))
        self.error("file_exists", files.exclusive, source, b"replacement")
        _, session = self.actual_session("resident-alpha")
        path = self.root / "device.session"
        files.write_document(path, session.record())
        self.assertEqual(terminal.load_session(path, self.port), session)
        self.error("session_file", terminal.load_session, path, self.port + 1)
        os.chmod(path, 0o644)
        self.error("file_access", terminal.load_session, path, self.port)

    def test_fresh_proof_boundary_on_live_service(self):
        resident, _ = self.actual_session("resident-alpha")
        clerk, _ = self.actual_session("desk-clerk")
        card = clerk.call("record-consultation", "issue-expiry-test", {"code": CASE, "topic": "extension"})
        self.clock.advance(240)
        data = {"consultation": CASE, "claim_card": card["claim_card"]}
        self.error("fresh_proof_required", resident.call, "claim-consultation", "expired-proof", data)
        resident.post("/v1/recheck", {"password": self.passwords["resident-alpha"]})
        self.assertEqual(resident.call("claim-consultation", "renewed-proof", data)["case"], CASE)
        self.assertEqual(resident.call("whoami", "local-profile", {})["renewed"], NOW + 240)
