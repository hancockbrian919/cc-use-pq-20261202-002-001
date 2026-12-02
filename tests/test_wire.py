"""从回环 HTTP 和终端客户端检验入口合同。"""

import http.client
import json
import os
from threading import Thread

from patent_gate import desk_client
from patent_gate.http import BODY_LIMIT, Server
from support import DOC, Scenario


class WireContract(Scenario):
    def setUp(self):
        super().setUp()
        self.server = Server(0, self.service)
        self.worker = Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
        self.worker.start()
        self.addCleanup(self.finish_server)
        self.client = desk_client.Client(self.server.server_port)

    def finish_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join(timeout=2)

    def wire(self, method, url, *, token=None, headers=None, body=None):
        combined = dict(headers or {})
        if token:
            combined["Authorization"] = f"Bearer {token}"
        client = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        try:
            client.request(method, url, body=body, headers=combined)
            response = client.getresponse()
            raw = response.read()
            return response.status, response.headers, json.loads(raw) if raw else {}
        finally:
            client.close()

    def connect_as(self, principal):
        signed = self.client.call("POST", "/v1/session",
                                  data={"person": principal, "password": self.passwords[principal]})
        session = desk_client.SessionFile(signed["session_token"], principal,
                                          signed["expires_at"], self.server.server_port)
        self.client.call("POST", "/v1/session/recheck", session=session,
                         data={"password": self.passwords[principal]})
        return session

    def test_live_http_projects_case_version_receipts_and_audit_chain(self):
        owner = self.connect_as("factory-owner")
        clerk = self.connect_as("center-clerk")
        registered = self.client.call("POST", "/v1/cases", session=owner, data={
            "id": "case-over-wire", "title": "窗口测试样件", "region": "sample-county", "document_digest": DOC,
        })
        self.assertEqual(registered["phase"], "draft")
        listed = self.client.call("GET", "/v1/work/enterprise?phase=draft&limit=1", session=owner)
        self.assertEqual(listed["items"][0]["id"], registered["id"])
        ticket = self.client.call("POST", "/v1/handoffs", session=owner, data={
            "request_id": "request-wire", "case_id": registered["id"], "revision": registered["revision"],
            "desk": "file-window",
        })
        confirmed = self.client.call("POST", "/v1/desks/file-window/receive", session=clerk, data={
            "confirmation_id": "confirm-wire", "handoff_token": ticket["handoff_token"],
        })
        by_number = self.client.call("GET", f"/v1/receipts/{confirmed['sequence']}", session=owner)
        self.assertEqual(confirmed, by_number)
        self.assertEqual(confirmed["resulting_phase"], "accepted")
        self.assertEqual(confirmed["resulting_revision"], 2)
        response = self.client.call("GET", "/v1/audit", session=owner)
        self.assertEqual(response["items"][-1]["event"], "handoff_received")
        self.assertTrue(self.service.inspect()["audit"]["valid"])

    def test_http_rejects_ambiguous_and_oversized_payloads(self):
        json_header = {"Content-Type": "application/json"}
        responses = [
            (self.wire("POST", "/v1/session", body='{"person":"abc","person":"def"}', headers=json_header),
             400, "invalid_json"),
            (self.wire("POST", "/v1/session", body='{"number":NaN}', headers=json_header),
             400, "invalid_json"),
            (self.wire("POST", "/v1/session", body=b'\xff', headers=json_header), 400, "invalid_json"),
            (self.wire("POST", "/v1/session", body='{}', headers={"Content-Type": "text/plain"}),
             415, "unsupported_media_type"),
            (self.wire("POST", "/v1/session", body=b"x" * (BODY_LIMIT + 1), headers=json_header),
             413, "body_too_large"),
            (self.wire("POST", "/v1/session?person=abc", body='{}', headers=json_header),
             400, "unexpected_query"),
        ]
        for response, expected_status, expected_error in responses:
            with self.subTest(error=expected_error):
                status, headers, value = response
                self.assertEqual(status, expected_status)
                self.assertEqual(value["error"]["code"], expected_error)
                self.assertEqual(headers["Cache-Control"], "no-store")

    def test_http_methods_and_keyset_parameter_validation(self):
        token = self.owner()
        status, headers, response = self.wire("PUT", "/v1/session", token=token)
        self.assertEqual(status, 405)
        self.assertEqual(headers["Allow"], "GET, POST")
        self.assertEqual(response["error"]["code"], "method_not_allowed")
        status, headers, response = self.wire("GET", "/v1/session")
        self.assertEqual(status, 401)
        self.assertTrue(headers["WWW-Authenticate"].startswith("Bearer"))
        self.assertEqual(response["error"]["code"], "authentication_required")
        status, _, response = self.wire("GET", "/v1/receipts?after=1&after=2", token=token)
        self.assertEqual((status, response["error"]["code"]), (400, "invalid_query"))
        status, _, response = self.wire("GET", "/v1/receipts?limit=101", token=token)
        self.assertEqual((status, response["error"]["code"]), (400, "invalid_number"))
        status, _, response = self.wire("GET", "/v1/receipts", token=token, body=b"unwanted")
        self.assertEqual((status, response["error"]["code"]), (400, "unexpected_body"))

    def test_session_file_and_handoff_cli_roundtrip_keeps_tokens_out_of_display(self):
        owner = self.connect_as("factory-owner")
        clerk = self.connect_as("center-clerk")
        self.case(owner.token)
        owner_path = self.root / "owner.session"
        clerk_path = self.root / "clerk.session"
        payload = self.root / "request.local.json"
        handoff_path = self.root / "file.handoff"
        desk_client.save_session(owner_path, owner)
        desk_client.save_session(clerk_path, clerk)
        self.assertEqual(desk_client.read_session(owner_path, self.server.server_port), owner)
        self.error("session_file_exists", desk_client.save_session, owner_path, clerk)
        self.error("session_port_mismatch", desk_client.read_session, owner_path, 0)
        payload.write_text(json.dumps({
            "request_id": "request-client", "case_id": "case-alpha", "revision": 1, "desk": "file-window",
        }))
        parse = desk_client.parser().parse_args

        def command(session_path, *operation):
            return parse(["--port", str(self.server.server_port), "--session", str(session_path), *operation])

        issued = desk_client.run(command(owner_path, "issue", str(payload), str(handoff_path)))
        self.assertNotIn("handoff_token", issued)
        self.assertEqual(handoff_path.stat().st_mode & 0o777, 0o600)
        received = desk_client.run(command(clerk_path, "receive", "file-window", "confirm-client",
                                          str(handoff_path)))
        self.assertEqual(received["case_id"], "case-alpha")
        self.assertEqual(received["desk"], "file-window")
        self.assertNotIn("handoff_token", received)
        os.chmod(handoff_path, 0o644)
        self.error("unsafe_handoff_file", desk_client.token_file, handoff_path)
        self.assertEqual(desk_client.run(command(clerk_path, "receipts"))["items"], [received])
        desk_client.run(command(clerk_path, "signout"))
        self.assertFalse(clerk_path.exists())
        self.error("authentication_required", self.service.you, clerk.token, {})

    def test_joint_roster_mandate_and_handoff_flow_over_http(self):
        host = self.connect_as("factory-owner")
        partner = self.connect_as("partner-owner")
        agent = self.connect_as("agency-agent")
        clerk = self.connect_as("center-clerk")
        self.case(host.token, "case-joint-wire")
        proposal = self.client.call("POST", "/v1/cases/case-joint-wire/rosters", session=host, data={
            "members": [
                {"organisation": "sample-factory", "share": 60},
                {"organisation": "partner-factory", "share": 40},
            ],
            "approval_share": 51,
        })
        self.assertEqual(proposal["state"], "pending")
        for member in (host, partner):
            active = self.client.call(
                "POST", f"/v1/cases/case-joint-wire/rosters/{proposal['version']}/confirm",
                session=member, data={},
            )
        self.assertEqual(active["state"], "active")
        offered = self.client.call("POST", "/v1/cases/case-joint-wire/mandates", session=host, data={
            "id": "wire-mandate", "agent": "agency-agent", "scopes": ["precheck"],
            "expires_at": self.clock() + 900,
        })
        self.client.call("POST", "/v1/mandates/wire-mandate/accept", session=agent, data={})
        for member in (host, partner):
            self.client.call("POST", "/v1/mandates/wire-mandate/consent", session=member, data={})
        mandate_view = self.client.call("GET", "/v1/cases/case-joint-wire/mandates", session=host)[0]
        self.assertTrue(mandate_view["usable"])
        ticket = self.client.call("POST", "/v1/handoffs", session=agent, data={
            "request_id": "request-wire-joint", "case_id": "case-joint-wire", "revision": 1,
            "desk": "file-window", "mandate": "wire-mandate",
        })
        self.assertEqual(ticket["roster"], active["id"])
        receipt = self.client.call("POST", "/v1/desks/file-window/receive", session=clerk, data={
            "confirmation_id": "confirm-wire-joint", "handoff_token": ticket["handoff_token"],
        })
        self.assertIn("partner-factory", receipt["audiences"])
        case_view = self.client.call("GET", "/v1/cases/case-joint-wire", session=partner)
        self.assertEqual(case_view["joint"]["delegation_status"], "active_mandate")
        self.assertTrue(self.service.inspect()["audit"]["valid"])