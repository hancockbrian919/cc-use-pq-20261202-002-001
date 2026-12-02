"""用合成机构和可推进时钟测试服务契约。"""

import hashlib
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest

from patent_gate import demo
from patent_gate.contracts import Problem
from patent_gate.service import Service
from patent_gate.storage import Database

DOC = hashlib.sha256(b"original synthetic drawing").hexdigest()
NEXT_DOC = hashlib.sha256(b"revised synthetic drawing").hexdigest()
DAY = 86_400


class Clock:
    def __init__(self):
        self.value = 1_800_000_000

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += seconds


class Scenario(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workspace = TemporaryDirectory()
        cls.addClassCleanup(cls.workspace.cleanup)
        cls.seed_path = Path(cls.workspace.name) / "seed.sqlite3"
        cls.clock = Clock()
        seed = Database(cls.seed_path)
        seed.initialize()
        roster, cls.passwords = demo.local_fixture()
        roster["organisations"].append({"id": "different-factory", "label": "另一工厂", "kind": "enterprise"})
        roster["organisations"].extend([
            {"id": "partner-factory", "label": "合作工厂", "kind": "enterprise"},
            {"id": "junior-factory", "label": "新加入工厂", "kind": "enterprise"},
            {"id": "leaving-factory", "label": "退出工厂", "kind": "enterprise"},
        ])
        for principal, company, role in (
            ("another-owner", "different-factory", "controller"),
            ("another-agent", "sample-agency", "agent"),
            ("another-clerk", "sample-center", "clerk"),
            ("center-audit", "sample-center", "auditor"),
            ("partner-owner", "partner-factory", "controller"),
            ("partner-audit", "partner-factory", "auditor"),
            ("junior-owner", "junior-factory", "controller"),
            ("leaving-owner", "leaving-factory", "controller"),
        ):
            cls.passwords[principal] = secrets.token_urlsafe(20)
            roster["people"].append({
                "id": principal, "organisation": company, "role": role, "label": "合成测试角色",
                "password": cls.passwords[principal],
            })
        roster["desks"].extend([
            {"id": "alternate-window", "organisation": "sample-center", "region": "sample-county",
             "label": "附设预审窗口", "action": "precheck"},
            {"id": "remote-window", "organisation": "sample-center", "region": "remote-county",
             "label": "外地区预审窗口", "action": "precheck"},
        ])
        Service(seed, secrets.token_bytes(32), clock=cls.clock).roster(roster)
        cx = seed.connect()
        try:
            cx.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            cx.close()
        cls.seed_bytes = cls.seed_path.read_bytes()

    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.db = Database(self.root / "test.sqlite3")
        self.db.path.write_bytes(self.seed_bytes)
        self.key = secrets.token_bytes(32)
        self.clock = Clock()
        self.service = Service(self.db, self.key, clock=self.clock)

    def signin(self, name, *, proof=True):
        result = self.service.signin({"person": name, "password": self.passwords[name]})
        token = result["session_token"]
        if proof:
            self.service.recheck(token, {"password": self.passwords[name]})
        return token

    def owner(self):
        return self.signin("factory-owner")

    def agent(self):
        return self.signin("agency-agent")

    def clerk(self):
        return self.signin("center-clerk")

    def case(self, owner, case_id="case-alpha"):
        return self.service.open_case(owner, {
            "id": case_id, "title": "合成样品外观", "region": "sample-county",
            "document_digest": DOC,
        })

    def grant(self, owner, agent=None, *, case="case-alpha", grant="grant-primary", scopes=("precheck",), seconds=1800):
        result = self.service.offer_delegation(owner, case, {
            "id": grant, "agent": "agency-agent", "scopes": list(scopes),
            "expires_at": self.clock() + seconds,
        })
        return self.service.accept_delegation(agent, grant, {}) if agent else result

    def issue(self, owner, *, request="request-primary", case="case-alpha",
              desk="file-window", revision=1, grant=None):
        document = {"request_id": request, "case_id": case, "desk": desk, "revision": revision}
        if grant is not None:
            document["delegation"] = grant
        return self.service.issue(owner, document)

    def confirm(self, clerk, ticket, *, desk="file-window", confirmation="confirm-primary"):
        return self.service.redeem(clerk, desk, {
            "handoff_token": ticket["handoff_token"], "confirmation_id": confirmation,
        })

    def propose_roster(self, host, members, approval_share, *, case="case-alpha"):
        return self.service.propose_roster(host, case, {
            "members": [{"organisation": org, "share": share} for org, share in members],
            "approval_share": approval_share,
        })

    def activate_roster(self, host, members, approval_share, confirmer_tokens, *, case="case-alpha"):
        proposal = self.propose_roster(host, members, approval_share, case=case)
        for token in confirmer_tokens:
            result = self.service.confirm_roster(token, case, proposal["version"], {})
        self.assertEqual(result["state"], "active")
        return result

    def mandate(self, host, members_tokens, agent, *, case="case-alpha", mandate="mandate-primary",
                scopes=("precheck",), seconds=1800, consent=True):
        offered = self.service.offer_mandate(host, case, {
            "id": mandate, "agent": "agency-agent", "scopes": list(scopes),
            "expires_at": self.clock() + seconds,
        })
        accepted = self.service.accept_mandate(agent, mandate, {})
        if consent:
            for token in members_tokens:
                self.service.consent_mandate(token, mandate, {})
        return self.service.mandates_for_case(host, case, {})[-1]

    def error(self, code, call, *args, **kwargs):
        with self.assertRaises(Problem) as error:
            call(*args, **kwargs)
        self.assertEqual(error.exception.code, code)
        return error.exception

    def audit_event_names(self, token):
        return [row["event"] for row in self.service.audit_index(token, {"limit": 100})["items"]]
