"""覆盖认证的期限、授权隔离及工作清单。"""

import sqlite3

from patent_gate import identity
from support import DOC, NEXT_DOC, Scenario


class IdentityContract(Scenario):
    def test_invalid_signins_persist_and_cooldown_applies_to_correct_password(self):
        bad = {"person": "factory-owner", "password": "incorrect-synthetic"}
        for attempt in range(identity.ATTEMPT_LIMIT):
            self.error("authentication_required", self.service.signin, bad)
        good = bad | {"password": self.passwords["factory-owner"]}
        error = self.error("rate_limited", self.service.signin, good)
        self.assertEqual(error.status, 429)
        self.assertEqual(self.service.inspect()["cooldowns"], 1)
        self.clock.advance(identity.COOLDOWN - 1)
        self.error("rate_limited", self.service.signin, good)
        self.clock.advance(1)
        signed = self.service.signin(good)
        self.assertEqual(signed["person"], "factory-owner")
        self.assertEqual(self.service.inspect()["cooldowns"], 0)

    def test_unknown_credentials_are_denied_and_aged_counters_are_removed(self):
        denied = self.error("authentication_required", self.service.signin, {
            "person": "absent-person", "password": "incorrect-synthetic",
        })
        self.assertEqual(denied.status, 401)
        self.assertEqual(self.service.cleanup()["removed_attempt_counters"], 0)
        self.clock.advance(identity.ATTEMPT_WINDOW)
        self.assertEqual(self.service.cleanup()["removed_attempt_counters"], 1)
        self.assertEqual(self.service.cleanup()["removed_attempt_counters"], 0)

    def test_proof_and_session_expire_at_exclusive_boundaries(self):
        owner = self.signin("factory-owner", proof=False)
        clerk = self.clerk()
        self.case(owner)
        self.error("forbidden", self.issue, owner)
        verified = self.service.recheck(owner, {"password": self.passwords["factory-owner"]})
        self.assertEqual(verified["valid_until"], self.clock() + identity.PROOF_TTL)
        self.clock.advance(identity.PROOF_TTL)
        self.error("forbidden", self.issue, owner)
        self.service.recheck(owner, {"password": self.passwords["factory-owner"]})
        self.clock.advance(identity.SESSION_TTL - identity.PROOF_TTL - 20)
        self.service.recheck(owner, {"password": self.passwords["factory-owner"]})
        ticket = self.issue(owner)
        self.assertEqual(ticket["expires_at"], self.clock() + 20)
        self.clock.advance(20)
        self.error("authentication_required", self.service.you, owner, {})
        self.error("authentication_required", self.confirm, clerk, ticket)
        self.error("handoff_expired", self.confirm, self.clerk(), ticket)

    def test_password_change_revokes_all_sessions_and_preserves_receipts(self):
        owner, clerk = self.owner(), self.clerk()
        second = self.owner()
        self.case(owner)
        existing = self.confirm(clerk, self.issue(owner))
        pending = self.issue(second, request="request-next", desk="mediation-window", revision=2)
        old = self.passwords["factory-owner"]
        response = self.service.change_password(owner, {
            "current_password": old, "new_password": "a-fresh-test-passphrase",
        })
        self.assertTrue(response["reauthenticate"])
        self.error("authentication_required", self.service.you, owner, {})
        self.error("authentication_required", self.service.you, second, {})
        self.error("issuer_identity_changed", self.confirm, clerk, pending, desk="mediation-window")
        self.error("authentication_required", self.service.signin, {
            "person": "factory-owner", "password": old,
        })
        renewed = self.service.signin({
            "person": "factory-owner", "password": "a-fresh-test-passphrase",
        })
        self.assertEqual(self.service.receipt(renewed["session_token"], existing["sequence"], {}), existing)

    def test_session_retirement_requires_self_and_recent_proof(self):
        first = self.signin("factory-owner", proof=False)
        other = self.owner()
        outsider = self.signin("another-owner")
        self.case(first)
        first_id = self.service.you(first, {})["session"]
        sessions = self.service.sessions(other, {})["items"]
        self.assertEqual({row["id"] for row in sessions}, {first_id, self.service.you(other, {})["session"]})
        self.assertEqual(sum(row["current"] for row in sessions), 1)
        self.error("forbidden", self.service.retire_session, first, {"id": first_id})
        self.error("not_found", self.service.retire_session, outsider, {"id": first_id})
        retired = self.service.retire_session(other, {"id": first_id})
        self.assertEqual(retired, self.service.retire_session(other, {"id": first_id}))
        self.error("authentication_required", self.service.you, first, {})
        self.assertEqual(len(self.service.sessions(other, {})["items"]), 1)
        history = self.service.person_history("factory-owner", 0, 1)
        self.assertEqual(history["items"][0]["state"], "revoked")
        self.assertIsInstance(history["next_after"], int)
        self.assertEqual(self.service.person_history("factory-owner", history["next_after"], 1)["items"][0]["state"],
                         "active")

    def test_same_secret_cleartext_is_never_stored_in_auth_or_ticket_rows(self):
        owner = self.owner()
        self.case(owner)
        ticket = self.issue(owner)
        with self.db.transaction() as cx:
            person = cx.execute("SELECT verifier, salt FROM people WHERE id = 'factory-owner'").fetchone()
            session = cx.execute("SELECT secret_digest FROM sessions").fetchone()[0]
            stored_ticket = cx.execute("SELECT secret_digest FROM handoffs").fetchone()[0]
        self.assertEqual(len(person["salt"]), 16)
        self.assertEqual(len(person["verifier"]), 32)
        self.assertNotEqual(person["verifier"], self.passwords["factory-owner"].encode())
        self.assertEqual(session, identity.secret_digest(owner))
        self.assertEqual(stored_ticket, identity.secret_digest(ticket["handoff_token"]))
        self.assertNotEqual(stored_ticket, ticket["handoff_token"])


class DelegationContract(Scenario):
    def test_offer_requires_named_recipient_acceptance_and_action_scope(self):
        owner, agent, stranger, clerk = self.owner(), self.agent(), self.signin("another-agent"), self.clerk()
        self.case(owner)
        grant = self.grant(owner)
        self.assertEqual(grant["state"], "offered")
        self.assertEqual(self.service.delegation_inbox(agent, {})["items"], [grant])
        self.assertEqual(self.service.delegation_inbox(stranger, {})["items"], [])
        self.error("forbidden", self.issue, agent, grant=grant["id"])
        self.error("forbidden", self.service.accept_delegation, stranger, grant["id"], {})
        active = self.service.accept_delegation(agent, grant["id"], {})
        self.assertEqual(active["state"], "active")
        self.assertEqual(self.service.accept_delegation(agent, grant["id"], {}), active)
        self.assertEqual(self.service.delegation_inbox(agent, {})["items"], [])
        self.assertEqual(self.service.look_up_case(agent, "case-alpha", {})["document_digest"], DOC)
        self.confirm(clerk, self.issue(agent, grant=active["id"]))
        self.error("forbidden", self.issue, agent, grant=active["id"], request="request-mediation",
                   revision=2, desk="mediation-window")
        listing = self.service.agency_cases(agent, {"phase": "accepted"})["items"]
        self.assertEqual(listing[0]["available_desks"], [])

    def test_grant_expiration_caps_the_handoff_and_allows_a_new_offer(self):
        owner, agent, clerk = self.owner(), self.agent(), self.clerk()
        self.case(owner)
        grant = self.grant(owner, agent, seconds=20)
        ticket = self.issue(agent, grant=grant["id"])
        self.assertEqual(ticket["expires_at"], grant["expires_at"])
        self.error("delegation_overlap", self.grant, owner, grant="grant-replacement")
        self.clock.advance(20)
        self.error("handoff_expired", self.confirm, clerk, ticket)
        self.error("not_found", self.service.look_up_case, agent, "case-alpha", {})
        self.assertEqual(self.service.delegations_for_case(owner, "case-alpha", {})[0]["state"], "expired")
        renewal = self.grant(owner, agent, grant="grant-replacement")
        refreshed = self.issue(agent, request="request-replacement", grant=renewal["id"])
        self.assertEqual(self.confirm(clerk, refreshed)["delegation"], renewal["id"])
        self.assertIn("delegation_revoked", self.audit_event_names(owner))

    def test_work_queue_cursor_and_case_ownership(self):
        owner = self.owner()
        other = self.signin("another-owner")
        agent = self.agent()
        self.case(owner)
        self.case(owner, "case-bravo")
        self.case(other, "case-foreign")
        self.error("not_found", self.service.look_up_case, owner, "case-foreign", {})
        self.error("forbidden", self.service.revise_case, owner, "case-foreign",
                   {"revision": 1, "document_digest": NEXT_DOC})
        self.grant(owner, agent)
        first = self.service.enterprise_cases(owner, {"limit": 1})
        self.assertEqual(first["next_after"], "case-alpha")
        self.assertEqual([desk["id"] for desk in first["items"][0]["available_desks"]],
                         ["alternate-window", "file-window"])
        second = self.service.enterprise_cases(owner, {"after": first["next_after"], "limit": 1})
        self.assertEqual(second["items"][0]["id"], "case-bravo")
        self.assertIsNone(second["next_after"])
        agency = self.service.agency_cases(agent, {"phase": "draft"})
        self.assertEqual([case["id"] for case in agency["items"]], ["case-alpha"])
        self.assertEqual(self.service.enterprise_cases(owner, {"phase": "mediated"})["items"], [])

    def test_material_noop_keeps_version_and_manual_closure_cancels_business_flow(self):
        owner, clerk = self.owner(), self.clerk()
        case = self.case(owner)
        ticket = self.issue(owner)
        self.assertEqual(self.service.revise_case(owner, case["id"], {"revision": 1, "document_digest": DOC}),
                         case)
        closed = self.service.close_case(owner, case["id"], {"revision": 1})
        self.assertEqual(closed["closed_at"], self.clock())
        self.assertEqual(closed["revision"], 2)
        self.error("case_closed", self.confirm, clerk, ticket)
        self.error("case_closed", self.service.revise_case, owner, case["id"],
                   {"revision": 2, "document_digest": NEXT_DOC})
        self.assertEqual(self.service.enterprise_cases(owner, {})["items"][0]["available_desks"], [])

    def test_audit_log_is_append_only_and_audience_does_not_follow_other_cases(self):
        owner, other = self.owner(), self.signin("another-owner")
        self.case(owner)
        self.case(other, "case-foreign")
        view = self.service.audit_index(owner, {"limit": 100})["items"]
        self.assertIn("case-alpha", {row["case_id"] for row in view})
        self.assertNotIn("case-foreign", {row["case_id"] for row in view})
        self.error("forbidden", self.service.audit_index, self.clerk(), {})
        with self.assertRaises(sqlite3.IntegrityError):
            with self.db.transaction(write=True) as cx:
                cx.execute("UPDATE audit SET subject = 'specimen'")
        with self.assertRaises(sqlite3.IntegrityError):
            with self.db.transaction(write=True) as cx:
                cx.execute("DELETE FROM audit")
        self.assertTrue(self.service.inspect()["audit"]["valid"])
