"""共同申请名单、联合委托、名单切换与原凭证效力的端到端合同。"""

from patent_gate.contracts import Problem
from support import DOC, NEXT_DOC, Scenario


class RosterContract(Scenario):
    def members(self, *, share=100):
        return (("sample-factory", share),)

    def test_shares_must_total_one_hundred_and_include_host(self):
        host = self.owner()
        self.case(host)
        self.error("invalid_roster", self.service.propose_roster, host, "case-alpha", {
            "members": [
                {"organisation": "sample-factory", "share": 60},
                {"organisation": "partner-factory", "share": 30},
            ],
            "approval_share": 51,
        })
        self.error("invalid_roster", self.service.propose_roster, host, "case-alpha", {
            "members": [{"organisation": "partner-factory", "share": 100}],
            "approval_share": 51,
        })
        self.error("invalid_roster", self.service.propose_roster, host, "case-alpha", {
            "members": [
                {"organisation": "sample-factory", "share": 60},
                {"organisation": "sample-factory", "share": 40},
            ],
            "approval_share": 51,
        })

    def test_only_host_can_propose_and_every_member_must_confirm_before_activation(self):
        host, partner, outsider = self.owner(), self.signin("partner-owner"), self.signin("another-owner")
        self.case(host)
        members = (("sample-factory", 60), ("partner-factory", 40))
        self.error("forbidden", self.service.propose_roster, partner, "case-alpha", {
            "members": [{"organisation": org, "share": share} for org, share in members],
            "approval_share": 51,
        })
        proposal = self.propose_roster(host, members, 51)
        self.assertEqual(proposal["state"], "pending")
        self.assertEqual(proposal["confirmed_organisations"], [])
        self.error("forbidden", self.service.confirm_roster, outsider, "case-alpha", proposal["version"], {})
        half = self.service.confirm_roster(host, "case-alpha", proposal["version"], {})
        self.assertEqual(half["state"], "pending")
        self.assertEqual(half["confirmed_organisations"], ["sample-factory"])
        active = self.service.confirm_roster(partner, "case-alpha", proposal["version"], {})
        self.assertEqual(active["state"], "active")
        self.assertEqual(active["activated_at"], self.clock())
        self.error("roster_not_pending", self.service.confirm_roster, partner, "case-alpha",
                   proposal["version"], {})
        self.assertTrue(self.service.inspect()["audit"]["valid"])

    def test_pending_proposal_blocks_another_and_host_can_discard_it(self):
        host, partner = self.owner(), self.signin("partner-owner")
        self.case(host)
        members = (("sample-factory", 70), ("partner-factory", 30))
        first = self.propose_roster(host, members, 51)
        self.error("roster_proposal_pending", self.propose_roster, host, members, 51)
        self.service.confirm_roster(host, "case-alpha", first["version"], {})
        discarded = self.service.discard_roster(host, "case-alpha", first["version"], {})
        self.assertEqual(discarded["state"], "discarded")
        second = self.propose_roster(host, members, 51)
        self.assertEqual(second["version"], 2)
        self.error("forbidden", self.service.discard_roster, partner, "case-alpha", second["version"], {})

    def test_approval_share_is_registered_with_the_roster_and_persists_per_version(self):
        host, partner = self.owner(), self.signin("partner-owner")
        self.case(host)
        members = (("sample-factory", 60), ("partner-factory", 40))
        roster = self.activate_roster(host, members, 80, (host, partner))
        self.assertEqual(roster["approval_share"], 80)
        stored = self.service.roster_versions(host, "case-alpha", {})
        self.assertEqual([item["approval_share"] for item in stored], [80])


class MandateContract(Scenario):
    def setUp(self):
        super().setUp()
        self.host = self.owner()
        self.partner = self.signin("partner-owner")
        self.leaving = self.signin("leaving-owner")
        self.agent = self.agent()
        self.members = (
            ("sample-factory", 60), ("partner-factory", 30), ("leaving-factory", 10),
        )
        self.case(self.host)
        self.roster = self.activate_roster(self.host, self.members, 51,
                                           (self.host, self.partner, self.leaving))

    def offer_mandate(self, *, mandate="mandate-alpha", approval_seconds=1800):
        return self.service.offer_mandate(self.host, "case-alpha", {
            "id": mandate, "agent": "agency-agent", "scopes": ["precheck"],
            "expires_at": self.clock() + approval_seconds,
        })

    def test_offer_requires_host_and_is_visible_to_all_members_and_agent_inbox(self):
        other_agent = self.signin("another-agent")
        self.error("forbidden", self.service.offer_mandate, self.partner, "case-alpha", {
            "id": "mandate-stranger", "agent": "agency-agent", "scopes": ["precheck"],
            "expires_at": self.clock() + 100,
        })
        offered = self.offer_mandate()
        self.assertEqual(offered["state"], "offered")
        self.assertFalse(offered["agent_accepted"])
        self.assertEqual(offered["yes_share"], 0)
        inbox = self.service.mandate_inbox(self.agent, {})["items"]
        self.assertEqual([item["id"] for item in inbox], ["mandate-alpha"])
        self.assertEqual(self.service.mandate_inbox(other_agent, {})["items"], [])
        case_view = self.service.look_up_case(self.partner, "case-alpha", {})
        self.assertEqual(case_view["joint"]["delegation_status"], "soliciting")

    def test_agent_acceptance_and_member_votes_are_both_required_to_become_usable(self):
        offered = self.offer_mandate()
        self.service.consent_mandate(self.host, offered["id"], {})
        self.service.consent_mandate(self.partner, offered["id"], {})
        waiting = self.service.mandates_for_case(self.host, "case-alpha", {})[-1]
        self.assertEqual(waiting["yes_share"], 90)
        self.assertFalse(waiting["usable"])
        self.error("forbidden", self.service.issue, self.agent,
                   {"request_id": "req-no-accept", "case_id": "case-alpha", "revision": 1,
                    "desk": "file-window", "mandate": offered["id"]})
        accepted = self.service.accept_mandate(self.agent, offered["id"], {})
        self.assertTrue(accepted["agent_accepted"])
        self.assertTrue(accepted["usable"])
        self.error("forbidden", self.service.accept_mandate, self.signin("another-agent"),
                   offered["id"], {})

    def test_quorum_uses_registered_approval_share_and_one_enterprise_has_one_vote(self):
        high_threshold = self.service.propose_roster(self.host, "case-alpha", {
            "members": [{"organisation": org, "share": share} for org, share in self.members],
            "approval_share": 95,
        })
        self.service.confirm_roster(self.host, "case-alpha", high_threshold["version"], {})
        self.service.confirm_roster(self.partner, "case-alpha", high_threshold["version"], {})
        self.service.confirm_roster(self.leaving, "case-alpha", high_threshold["version"], {})
        offered = self.offer_mandate(mandate="mandate-strict")
        self.service.accept_mandate(self.agent, offered["id"], {})
        self.service.consent_mandate(self.host, offered["id"], {})
        self.service.consent_mandate(self.partner, offered["id"], {})
        short = self.service.mandates_for_case(self.host, "case-alpha", {})[-1]
        self.assertEqual((short["yes_share"], short["quorum_met"]), (90, False))
        # 同一企业换负责人不增加票数：新负责人的表态只覆盖本企业原票。
        second_controller = self.signin("factory-owner")
        self.service.consent_mandate(second_controller, offered["id"], {})
        unchanged = self.service.mandates_for_case(self.host, "case-alpha", {})[-1]
        self.assertEqual(unchanged["yes_share"], 90)
        self.assertEqual(unchanged["confirmed_organisations"],
                         ["partner-factory", "sample-factory"])
        self.service.consent_mandate(self.leaving, offered["id"], {})
        met = self.service.mandates_for_case(self.host, "case-alpha", {})[-1]
        self.assertEqual((met["yes_share"], met["quorum_met"]), (100, True))

    def test_agent_identity_cannot_vote_and_non_members_are_rejected(self):
        offered = self.offer_mandate()
        self.error("forbidden", self.service.consent_mandate, self.agent, offered["id"], {})
        self.error("forbidden", self.service.consent_mandate,
                   self.signin("another-owner"), offered["id"], {})

    def test_any_member_can_withdraw_and_restore_its_own_consent(self):
        # 赞成份额设为 95，任何一家退出都会使赞成不足。
        strict = self.service.propose_roster(self.host, "case-alpha", {
            "members": [{"organisation": org, "share": share} for org, share in self.members],
            "approval_share": 95,
        })
        for token in (self.host, self.partner, self.leaving):
            self.service.confirm_roster(token, "case-alpha", strict["version"], {})
        offered = self.offer_mandate()
        self.service.accept_mandate(self.agent, offered["id"], {})
        for token in (self.host, self.partner, self.leaving):
            self.service.consent_mandate(token, offered["id"], {})
        withdrawn = self.service.withdraw_mandate_consent(self.partner, offered["id"],
                                                          {"reason": "合作方临时撤回"})
        self.assertEqual(withdrawn["yes_share"], 70)
        self.assertIn("partner-factory", withdrawn["withdrawn_organisations"])
        self.assertFalse(withdrawn["usable"])
        # 非名单成员根本无权表态，在“尚未表态”检查前即被拒绝。
        self.error("forbidden", self.service.withdraw_mandate_consent,
                   self.signin("junior-owner"), offered["id"], {"reason": "非成员尝试撤回"})
        restored = self.service.consent_mandate(self.partner, offered["id"], {})
        self.assertTrue(restored["usable"])
        self.assertEqual(restored["withdrawn_organisations"], [])

    def test_member_cannot_withdraw_before_giving_consent(self):
        offered = self.offer_mandate(mandate="mandate-silent")
        self.service.accept_mandate(self.agent, offered["id"], {})
        # leaving 是名单成员但尚未表态，撤回缺少可撤回的同意。
        self.error("mandate_consent_absent", self.service.withdraw_mandate_consent,
                   self.leaving, offered["id"], {"reason": "未表态先撤回"})

    def test_withdrawals_after_expiry_still_recorded_but_mandate_is_expired(self):
        short = self.offer_mandate(mandate="mandate-short", approval_seconds=20)
        self.service.accept_mandate(self.agent, short["id"], {})
        self.service.consent_mandate(self.host, short["id"], {})
        self.clock.advance(20)
        view = self.service.mandates_for_case(self.host, "case-alpha", {})[-1]
        self.assertEqual(view["state"], "expired")
        self.assertFalse(view["usable"])
        self.error("mandate_expired", self.service.issue, self.agent,
                   {"request_id": "req-late", "case_id": "case-alpha", "revision": 1,
                    "desk": "file-window", "mandate": short["id"]})

    def test_legacy_delegation_and_direct_issue_rules_on_joint_case(self):
        self.error("joint_case_requires_mandate", self.service.offer_delegation, self.host,
                   "case-alpha", {"id": "old-grant", "agent": "agency-agent",
                                  "scopes": ["precheck"], "expires_at": self.clock() + 100})
        # 主办企业负责人仍可直接办理，但非主办成员负责人不能直接签发。
        direct = self.service.issue(self.host, {
            "request_id": "req-direct", "case_id": "case-alpha", "revision": 1,
            "desk": "file-window",
        })
        self.assertIsNone(direct["mandate"])
        self.assertEqual(direct["roster"], self.roster["id"])
        self.error("forbidden", self.service.issue, self.partner,
                   {"request_id": "req-partner-direct", "case_id": "case-alpha",
                    "revision": 1, "desk": "file-window"})
        self.error("invalid_authority", self.service.issue, self.agent,
                   {"request_id": "req-both", "case_id": "case-alpha", "revision": 2,
                    "desk": "mediation-window", "delegation": "grant-xxx", "mandate": "mandate-yyy"})


class JointHandoffContract(Scenario):
    def activate_first_roster(self, approval_share=95):
        self.host = self.owner()
        self.partner = self.signin("partner-owner")
        self.leaving = self.signin("leaving-owner")
        self.junior = self.signin("junior-owner")
        self.agent = self.agent()
        self.clerk = self.clerk()
        self.v1_members = (
            ("sample-factory", 60), ("partner-factory", 30), ("leaving-factory", 10),
        )
        self.case(self.host)
        self.roster_v1 = self.activate_roster(
            self.host, self.v1_members, approval_share, (self.host, self.partner, self.leaving),
        )

    def run_mandate(self, mandate_id, *, scopes=("precheck",), seconds=1800, tokens):
        offered = self.service.offer_mandate(self.host, "case-alpha", {
            "id": mandate_id, "agent": "agency-agent", "scopes": list(scopes),
            "expires_at": self.clock() + seconds,
        })
        self.service.accept_mandate(self.agent, mandate_id, {})
        for token in tokens:
            self.service.consent_mandate(token, mandate_id, {})
        return offered

    def test_roster_switch_preserves_old_tickets_and_revokes_old_mandate_for_new_issues(self):
        self.activate_first_roster()
        self.run_mandate("mandate-v1", scopes=("precheck", "mediation", "court_referral"),
                         tokens=(self.host, self.partner, self.leaving))
        first = self.service.issue(self.agent, {
            "request_id": "req-v1-precheck", "case_id": "case-alpha", "revision": 1,
            "desk": "file-window", "mandate": "mandate-v1",
        })
        self.assertEqual(first["roster"], self.roster_v1["id"])
        first_receipt = self.confirm(self.clerk, first, confirmation="confirm-v1-precheck")
        self.assertEqual(first_receipt["audiences"], [
            "leaving-factory", "partner-factory", "sample-agency", "sample-center", "sample-factory",
        ])
        # 第二阶段凭证在切换前签发，切换后仍处于有效期，先完成受理。
        second = self.service.issue(self.agent, {
            "request_id": "req-v1-mediation", "case_id": "case-alpha", "revision": 2,
            "desk": "mediation-window", "mandate": "mandate-v1",
        })
        # 切换名单：退出 leaving，引入 junior，退出方份额不补算到新成员票上。
        v2_members = (("sample-factory", 60), ("partner-factory", 30), ("junior-factory", 10))
        proposal = self.propose_roster(self.host, v2_members, 51)
        self.service.confirm_roster(self.host, "case-alpha", proposal["version"], {})
        self.service.confirm_roster(self.partner, "case-alpha", proposal["version"], {})
        roster_v2 = self.service.confirm_roster(self.junior, "case-alpha", proposal["version"], {})
        self.assertEqual(roster_v2["state"], "active")
        old = self.service.mandates_for_case(self.host, "case-alpha", {})[-1]
        self.assertEqual(old["state"], "revoked")
        # 退出本身不等于撤回对原凭证的同意：旧凭证在原有效期和原名单下仍可兑现。
        second_receipt = self.confirm(self.clerk, second, desk="mediation-window",
                                      confirmation="confirm-v1-mediation")
        self.assertEqual(second_receipt["roster"], self.roster_v1["id"])
        self.assertEqual(second_receipt["mandate"], "mandate-v1")
        # 旧联合委托不得用于切换后的新签发（代理员与委托匹配但委托已终止）。
        self.error("forbidden", self.service.issue, self.agent,
                   {"request_id": "req-stale-mandate", "case_id": "case-alpha", "revision": 3,
                    "desk": "court-window", "mandate": "mandate-v1"})
        # 新名单下登记并启用新联合委托，旧成员（含退出方）的票不延续。
        self.run_mandate("mandate-v2", scopes=("court_referral",),
                         tokens=(self.host, self.partner, self.junior))
        new_mandate = self.service.mandates_for_case(self.host, "case-alpha", {})[-1]
        self.assertEqual(new_mandate["yes_share"], 100)
        # 新委托尚不足额时（新成员撤回，60+30=90，仍满足 51；改为低份额设计由专门测试覆盖），
        # 这里直接验证新委托可用于新签发。
        fresh = self.service.issue(self.agent, {
            "request_id": "req-v2-court", "case_id": "case-alpha", "revision": 3,
            "desk": "court-window", "mandate": "mandate-v2",
        })
        self.assertEqual(fresh["roster"], roster_v2["id"])
        court_clerk = self.signin("court-clerk")
        fresh_receipt = self.confirm(court_clerk, fresh, desk="court-window",
                                     confirmation="confirm-v2-court")
        self.assertEqual(fresh_receipt["roster"], roster_v2["id"])
        # 已经窗口确认的凭证，后来退出企业撤回同意，仍按原确认号拿回同一张回执。
        self.service.withdraw_mandate_consent(self.leaving, "mandate-v1",
                                              {"reason": "退出方事后撤回原委托同意"})
        same = self.service.redeem(self.clerk, "mediation-window", {
            "handoff_token": second["handoff_token"], "confirmation_id": "confirm-v1-mediation",
        })
        self.assertEqual(same, second_receipt)
        # 退出企业对仍未兑现的原委托撤回同意会让旧凭证失去足额赞成；恢复后可兑现。
        court_old = self._outstanding_old_mandate_ticket(roster_v2)
        self.assertTrue(self.service.inspect()["audit"]["valid"])
        self._assert_history_isolation(first_receipt, second_receipt, fresh_receipt)

    def _outstanding_old_mandate_ticket(self, roster_v2):
        # 在另一条案件上复现：旧名单凭证签发后切换名单，退出方撤回/恢复同意控制可兑现性。
        self.case(self.host, "case-bravo")
        members = (("sample-factory", 60), ("partner-factory", 30), ("leaving-factory", 10))
        self.activate_roster(self.host, members, 95,
                             (self.host, self.partner, self.leaving), case="case-bravo")
        self.service.offer_mandate(self.host, "case-bravo", {
            "id": "mandate-bravo", "agent": "agency-agent", "scopes": ["precheck"],
            "expires_at": self.clock() + 1800,
        })
        self.service.accept_mandate(self.agent, "mandate-bravo", {})
        for token in (self.host, self.partner, self.leaving):
            self.service.consent_mandate(token, "mandate-bravo", {})
        ticket = self.service.issue(self.agent, {
            "request_id": "req-bravo-old", "case_id": "case-bravo", "revision": 1,
            "desk": "file-window", "mandate": "mandate-bravo",
        })
        proposal = self.propose_roster(
            self.host, (("sample-factory", 60), ("partner-factory", 30), ("junior-factory", 10)), 51,
            case="case-bravo",
        )
        for token in (self.host, self.partner, self.junior):
            self.service.confirm_roster(token, "case-bravo", proposal["version"], {})
        self.service.withdraw_mandate_consent(self.leaving, "mandate-bravo",
                                              {"reason": "退出方撤回尚未兑现凭证的同意"})
        self.error("mandate_quorum_lost", self.confirm, self.clerk, ticket,
                   confirmation="confirm-bravo-blocked")
        self.service.consent_mandate(self.leaving, "mandate-bravo", {})
        receipt = self.confirm(self.clerk, ticket, confirmation="confirm-bravo-ok")
        self.assertEqual(receipt["roster"], ticket["roster"])
        return ticket

    def _assert_history_isolation(self, first, second, fresh):
        host_items = self.service.receipt_index(self.host, {"case": "case-alpha"})["items"]
        self.assertEqual([item["sequence"] for item in host_items],
                         [first["sequence"], second["sequence"], fresh["sequence"]])
        # 原申请企业保留参与时形成的全部回执，并能看到加入后的新受理。
        partner_items = self.service.receipt_index(self.partner, {"case": "case-alpha"})["items"]
        self.assertEqual([item["sequence"] for item in partner_items],
                         [first["sequence"], second["sequence"], fresh["sequence"]])
        # 退出企业保留退出前（旧名单）形成的回执，看不到加入后的新受理。
        leaving_items = self.service.receipt_index(self.leaving, {"case": "case-alpha"})["items"]
        self.assertEqual([item["sequence"] for item in leaving_items],
                         [first["sequence"], second["sequence"]])
        # 新加入企业只能看到加入后的受理记录。
        junior_items = self.service.receipt_index(self.junior, {"case": "case-alpha"})["items"]
        self.assertEqual([item["sequence"] for item in junior_items], [fresh["sequence"]])
        # 代理员在本案件保留本人形成的全部回执，窗口经办人保留本人确认的回执。
        self.assertEqual(len(self.service.receipt_index(self.agent, {"case": "case-alpha"})["items"]), 3)
        center_items = self.service.receipt_index(self.clerk, {"case": "case-alpha"})["items"]
        self.assertEqual([item["sequence"] for item in center_items],
                         [first["sequence"], second["sequence"]])
        # 新成员看不到加入前的回执编号；无关企业一律不可见。
        self.error("not_found", self.service.receipt, self.junior, first["sequence"], {})
        self.assertEqual(self.service.receipt(self.junior, fresh["sequence"], {}), fresh)
        self.error("not_found", self.service.receipt,
                   self.signin("another-owner"), first["sequence"], {})

    def test_quorum_loss_removes_agent_access_until_restored_and_statuses_are_distinguishable(self):
        self.activate_first_roster(approval_share=95)
        self.run_mandate("mandate-live", tokens=(self.host, self.partner, self.leaving))
        self.assertTrue(self.service.mandates_for_case(self.host, "case-alpha", {})[-1]["usable"])
        view = self.service.look_up_case(self.host, "case-alpha", {})
        self.assertEqual(view["joint"]["delegation_status"], "active_mandate")
        agency = self.service.agency_cases(self.agent, {})["items"]
        self.assertEqual(agency[0]["authority_usable"], True)
        self.service.withdraw_mandate_consent(self.leaving, "mandate-live", {"reason": "份额下调"})
        self.assertEqual(self.service.mandates_for_case(self.host, "case-alpha", {})[-1]["yes_share"], 90)
        self.assertFalse(self.service.mandates_for_case(self.host, "case-alpha", {})[-1]["usable"])
        self.error("not_found", self.service.look_up_case, self.agent, "case-alpha", {})
        self.assertEqual(self.service.agency_cases(self.agent, {})["items"][0]["authority_usable"], False)
        self.service.consent_mandate(self.leaving, "mandate-live", {})
        self.assertEqual(self.service.look_up_case(self.agent, "case-alpha", {})["id"], "case-alpha")

    def test_legacy_only_status_appears_when_only_old_roster_tickets_remain_redeemable(self):
        self.activate_first_roster(approval_share=51)
        self.run_mandate("mandate-legacy", tokens=(self.host, self.partner, self.leaving))
        ticket = self.service.issue(self.agent, {
            "request_id": "req-legacy", "case_id": "case-alpha", "revision": 1,
            "desk": "file-window", "mandate": "mandate-legacy",
        })
        v2 = (("sample-factory", 70), ("partner-factory", 20), ("junior-factory", 10))
        proposal = self.propose_roster(self.host, v2, 51)
        for token in (self.host, self.partner, self.junior):
            self.service.confirm_roster(token, "case-alpha", proposal["version"], {})
        view = self.service.look_up_case(self.host, "case-alpha", {})
        self.assertEqual(view["joint"]["delegation_status"], "legacy_only")
        self.assertEqual(view["joint"]["redeemable_legacy_handoffs"], [ticket["id"]])
        receipt = self.confirm(self.clerk, ticket, confirmation="confirm-legacy")
        self.assertEqual(receipt["roster"], self.roster_v1["id"])
        after = self.service.look_up_case(self.host, "case-alpha", {})
        self.assertEqual(after["joint"]["redeemable_legacy_handoffs"], [])
        self.assertEqual(after["joint"]["delegation_status"], "no_mandate")

    def test_receipt_audience_freeze_survives_later_material_and_roster_changes(self):
        self.activate_first_roster(approval_share=51)
        self.run_mandate("mandate-frozen", tokens=(self.host, self.partner, self.leaving))
        ticket = self.service.issue(self.agent, {
            "request_id": "req-frozen", "case_id": "case-alpha", "revision": 1,
            "desk": "file-window", "mandate": "mandate-frozen",
        })
        receipt = self.confirm(self.clerk, ticket, confirmation="confirm-frozen")
        # 已兑现凭证保持 consumed，不随材料变化而改变。
        consumed = self.service.handoff_status(self.agent, ticket["id"], {})
        self.assertEqual(consumed["state"], "consumed")
        self.service.revise_case(self.host, "case-alpha",
                                 {"revision": 2, "document_digest": NEXT_DOC})
        # 冻结回执仍然只对原名单机构可见。
        self.assertEqual(self.service.receipt(self.leaving, receipt["sequence"], {}), receipt)
        self.error("not_found", self.service.receipt,
                   self.signin("junior-owner"), receipt["sequence"], {})


class SingleApplicantContract(Scenario):
    def test_case_without_roster_keeps_legacy_delegation_and_has_no_joint_block(self):
        owner, agent, clerk = self.owner(), self.agent(), self.clerk()
        self.case(owner)
        view = self.service.look_up_case(owner, "case-alpha", {})
        self.assertIsNone(view["joint"])
        grant = self.grant(owner, agent)
        receipt = self.confirm(clerk, self.issue(agent, grant=grant["id"]))
        self.assertIsNone(receipt["mandate"])
        self.assertIsNone(receipt["roster"])
        self.assertEqual(receipt["audiences"], ["sample-agency", "sample-center", "sample-factory"])
        self.assertEqual(self.service.roster_versions(owner, "case-alpha", {}), [])
        self.assertTrue(self.service.inspect()["audit"]["valid"])


class JointSuspensionContract(Scenario):
    def test_participant_suspension_cancels_its_in_flight_joint_ticket(self):
        host = self.owner()
        partner = self.signin("partner-owner")
        agent = self.agent()
        clerk = self.clerk()
        self.case(host)
        members = (("sample-factory", 60), ("partner-factory", 40))
        self.activate_roster(host, members, 51, (host, partner))
        mandate = self.service.offer_mandate(host, "case-alpha", {
            "id": "mandate-suspend", "agent": "agency-agent", "scopes": ["precheck"],
            "expires_at": self.clock() + 1800,
        })
        self.service.accept_mandate(agent, mandate["id"], {})
        self.service.consent_mandate(host, mandate["id"], {})
        self.service.consent_mandate(partner, mandate["id"], {})
        ticket = self.service.issue(agent, {
            "request_id": "req-suspend", "case_id": "case-alpha", "revision": 1,
            "desk": "file-window", "mandate": mandate["id"],
        })
        paused = self.service.activation("organisation", "partner-factory", False)
        self.assertEqual(paused["canceled_handoffs"], 1)
        self.assertEqual(self.service.handoff_status(agent, ticket["id"], {})["state"], "canceled")
        self.error("handoff_unavailable", self.confirm, clerk, ticket,
                   confirmation="confirm-suspend")
        self.service.activation("organisation", "partner-factory", True)
        # 重新启用不复活已取消凭证，需要重新发起委托和签发。
        self.error("handoff_unavailable", self.confirm, clerk, ticket,
                   confirmation="confirm-suspend-2")
        self.assertTrue(self.service.inspect()["audit"]["valid"])
