"""核对案件交接的状态传播、并发和回执不变性。"""

from concurrent.futures import ThreadPoolExecutor
import sqlite3
from threading import Barrier

from patent_gate.contracts import Problem
from support import DOC, NEXT_DOC, Scenario


class HandoffContract(Scenario):
    def test_delegated_trip_creates_frozen_receipt_and_scoped_audit(self):
        owner, agent, clerk = self.owner(), self.agent(), self.clerk()
        self.case(owner)
        grant = self.grant(owner, agent)
        ticket = self.issue(agent, grant=grant["id"])
        before = self.service.look_up_case(owner, "case-alpha", {})
        self.assertEqual(before["phase"], "draft")
        receipt = self.confirm(clerk, ticket)
        self.assertEqual(receipt["actor"], "agency-agent")
        self.assertEqual(receipt["delegation"], grant["id"])
        self.assertEqual(receipt["document_digest"], DOC)
        self.assertEqual((receipt["accepted_revision"], receipt["resulting_revision"]), (1, 2))
        self.assertEqual(self.service.look_up_case(owner, "case-alpha", {})["phase"], "accepted")
        self.assertEqual(self.service.handoff_status(agent, ticket["id"], {})["state"], "consumed")
        self.assertIn("handoff_received", self.audit_event_names(owner))
        self.assertTrue(self.service.inspect()["audit"]["valid"])
        self.error("not_found", self.service.look_up_case, clerk, "case-alpha", {})

    def test_material_revision_invalidates_prior_ticket_then_fresh_issue_succeeds(self):
        owner, clerk = self.owner(), self.clerk()
        self.case(owner)
        ticket = self.issue(owner)
        revision = self.service.revise_case(owner, "case-alpha", {"revision": 1, "document_digest": NEXT_DOC})
        self.assertEqual(revision["revision"], 2)
        status = self.service.handoff_status(owner, ticket["id"], {})
        self.assertEqual((status["state"], status["reason"]), ("invalid", "stale_revision"))
        self.error("stale_revision", self.confirm, clerk, ticket)
        self.assertEqual(self.service.receipt_index(owner, {})["items"], [])
        refreshed = self.issue(owner, request="request-refreshed", revision=2)
        receipt = self.confirm(clerk, refreshed, confirmation="confirm-refreshed")
        self.assertEqual(receipt["document_digest"], NEXT_DOC)
        self.assertEqual(receipt["resulting_revision"], 3)
        self.assertTrue(self.service.inspect()["audit"]["valid"])

    def test_revocation_blocks_old_handoff_and_keeps_historical_clerk_and_agent_receipt(self):
        owner, agent, clerk = self.owner(), self.agent(), self.clerk()
        self.case(owner)
        grant = self.grant(owner, agent, scopes=("precheck", "mediation"))
        first = self.issue(agent, grant=grant["id"])
        receipt = self.confirm(clerk, first)
        second = self.issue(agent, request="request-second", revision=2,
                            desk="mediation-window", grant=grant["id"])
        revoked = self.service.revoke_delegation(owner, grant["id"], {"reason": "合成授权终止"})
        self.assertEqual(revoked["state"], "revoked")
        self.error("delegation_unavailable", self.confirm, clerk, second, desk="mediation-window")
        self.assertEqual(self.confirm(clerk, first), receipt)
        self.assertEqual(self.service.receipt(agent, receipt["sequence"], {}), receipt)
        self.error("not_found", self.service.look_up_case, agent, "case-alpha", {})
        self.assertEqual(self.service.agency_cases(agent, {})["items"], [])
        self.assertEqual(self.service.look_up_case(owner, "case-alpha", {})["phase"], "accepted")

    def test_issue_retry_only_replays_the_same_session_and_request(self):
        owner = self.owner()
        self.case(owner)
        first = self.issue(owner)
        self.assertEqual(self.issue(owner), first)
        self.error("request_conflict", self.issue, owner, desk="alternate-window")
        fresh_session = self.owner()
        self.error("session_changed", self.issue, fresh_session)
        self.clock.advance(181)
        self.assertEqual(self.issue(owner)["handoff_token"], first["handoff_token"])
        status = self.service.handoff_status(owner, first["id"], {})
        self.assertNotIn("handoff_token", status)
        self.error("forbidden", self.issue, owner, request="request-needs-proof")

    def test_window_and_clerk_bindings_survive_wrong_window_confirmation(self):
        owner, clerk = self.owner(), self.clerk()
        wrong_organisation = self.signin("court-clerk")
        self.case(owner)
        ticket = self.issue(owner)
        self.error("forbidden", self.confirm, wrong_organisation, ticket)
        self.error("not_found", self.confirm, clerk, ticket, desk="alternate-window")
        self.error("desk_region_mismatch", self.issue, owner, request="request-remote", desk="remote-window")
        self.error("case_phase_mismatch", self.issue, owner, request="request-late", desk="court-window")
        receipt = self.confirm(clerk, ticket)
        same_org_but_other_clerk = self.signin("another-clerk")
        self.error("confirmation_conflict", self.confirm, same_org_but_other_clerk, ticket)
        self.error("not_found", self.service.receipt, same_org_but_other_clerk, receipt["sequence"], {})
        self.assertEqual(self.service.receipt(self.signin("center-audit"), receipt["sequence"], {}), receipt)

    def test_two_tickets_single_revision_concurrently_create_only_one_receipt(self):
        owner, clerk = self.owner(), self.clerk()
        self.case(owner)
        tickets = (self.issue(owner), self.issue(owner, request="request-other"))
        ready = Barrier(2)

        def attempt(index):
            ready.wait(timeout=4)
            try:
                return self.confirm(clerk, tickets[index], confirmation=f"confirm-race-{index}")
            except Problem as exc:
                return exc.code

        with ThreadPoolExecutor(max_workers=2) as workers:
            outcomes = list(workers.map(attempt, (0, 1)))
        self.assertEqual(outcomes.count("stale_revision"), 1)
        stored = self.service.receipt_index(owner, {})["items"]
        self.assertEqual(len(stored), 1)
        self.assertIn(stored[0], outcomes)
        self.assertEqual(self.audit_event_names(owner).count("handoff_received"), 1)

    def test_concurrent_confirmation_with_same_number_returns_same_receipt(self):
        owner, clerk = self.owner(), self.clerk()
        self.case(owner)
        ticket = self.issue(owner)
        ready = Barrier(2)

        def confirm_twice(_):
            ready.wait(timeout=4)
            return self.confirm(clerk, ticket)

        with ThreadPoolExecutor(max_workers=2) as workers:
            one, two = workers.map(confirm_twice, (0, 1))
        self.assertEqual(one, two)
        self.assertEqual(len(self.service.receipt_index(owner, {})["items"]), 1)
        self.error("handoff_unavailable", self.confirm, clerk, ticket, confirmation="confirm-new")
        second = self.case(owner, "case-bravo")
        another = self.issue(owner, request="request-bravo", case=second["id"])
        self.error("confirmation_conflict", self.confirm, clerk, another)

    def test_pause_then_reopen_cancels_issued_ticket_permanently(self):
        owner, clerk = self.owner(), self.clerk()
        self.case(owner)
        one = self.issue(owner)
        two = self.issue(owner, request="request-alternate", desk="alternate-window")
        paused = self.service.activation("desk", "file-window", False)
        self.assertEqual(paused["canceled_handoffs"], 1)
        self.assertFalse(self.service.activation("desk", "file-window", False)["changed"])
        self.service.activation("desk", "file-window", True)
        self.assertEqual(self.service.handoff_status(owner, one["id"], {})["reason"], "desk_closed")
        self.error("handoff_unavailable", self.confirm, clerk, one)
        self.assertEqual(self.service.handoff_status(owner, two["id"], {})["state"], "issued")
        self.assertEqual(self.confirm(clerk, two, desk="alternate-window")["resulting_phase"], "accepted")

    def test_enterprise_suspension_cancels_agent_authority_bound_handoff(self):
        owner, agent, clerk = self.owner(), self.agent(), self.clerk()
        self.case(owner)
        grant = self.grant(owner, agent)
        ticket = self.issue(agent, grant=grant["id"])
        suspended = self.service.activation("organisation", "sample-factory", False)
        self.assertEqual(suspended["canceled_handoffs"], 1)
        self.error("authentication_required", self.service.you, owner, {})
        self.error("not_found", self.service.look_up_case, agent, "case-alpha", {})
        self.service.activation("organisation", "sample-factory", True)
        self.error("handoff_unavailable", self.confirm, clerk, ticket)
        self.assertEqual(self.service.handoff_status(agent, ticket["id"], {})["state"], "canceled")
        self.assertEqual(self.service.look_up_case(agent, "case-alpha", {})["phase"], "draft")

    def test_receipts_cannot_be_edited_or_deleted(self):
        owner, clerk = self.owner(), self.clerk()
        self.case(owner)
        receipt = self.confirm(clerk, self.issue(owner))
        with self.assertRaises(sqlite3.IntegrityError):
            with self.db.transaction(write=True) as cx:
                cx.execute("UPDATE receipts SET accepted_revision = 13")
        with self.assertRaises(sqlite3.IntegrityError):
            with self.db.transaction(write=True) as cx:
                cx.execute("DELETE FROM receipts")
        self.assertEqual(self.service.receipt(owner, receipt["sequence"], {}), receipt)

    def test_failed_audit_append_rolls_back_receipt_consumption_and_case_progress(self):
        owner, clerk = self.owner(), self.clerk()
        self.case(owner)
        ticket = self.issue(owner)
        with self.db.transaction(write=True) as cx:
            cx.execute(
                """CREATE TRIGGER temporarily_abort BEFORE INSERT ON audit
                   WHEN NEW.event = 'handoff_received'
                   BEGIN SELECT RAISE(ABORT, 'test-only write failure'); END"""
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.confirm(clerk, ticket)
        self.assertEqual(self.service.look_up_case(owner, "case-alpha", {})["revision"], 1)
        self.assertEqual(self.service.handoff_status(owner, ticket["id"], {})["state"], "issued")
        self.assertEqual(self.service.receipt_index(owner, {})["items"], [])
        with self.db.transaction(write=True) as cx:
            cx.execute("DROP TRIGGER temporarily_abort")
        self.assertEqual(self.confirm(clerk, ticket)["resulting_revision"], 2)
