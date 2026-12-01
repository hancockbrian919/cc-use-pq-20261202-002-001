"""验证机构切换、导出包和恢复后的身份重新启用。"""

from copy import deepcopy
import os

from patent_gate import evidence, keyfile, recovery
from patent_gate.service import Service
from patent_gate.storage import Database
from support import Scenario


class RecoveryContract(Scenario):
    def test_failed_import_rolls_back_all_organisations_and_audit(self):
        entry = {
            "version": 1,
            "organisations": [{"id": "young-agency", "label": "合成机构", "kind": "agency"}],
            "people": [{"id": "wrong-role", "label": "角色错误", "organisation": "young-agency",
                        "role": "clerk", "password": "synthetic-not-a-secret"}],
            "desks": [],
        }
        before = self.service.inspect()["audit"]
        error = self.error("forbidden", self.service.roster, entry)
        self.assertIn("people 第 1 项", error.message)
        self.assertEqual(self.service.inspect()["audit"], before)
        with self.db.transaction() as cx:
            self.assertIsNone(cx.execute("SELECT id FROM organisations WHERE id = 'young-agency'").fetchone())
        entry["people"][0]["role"] = "agent"
        self.assertEqual(self.service.roster(entry)["people"][0]["role"], "agent")
        self.assertTrue(self.service.inspect()["audit"]["valid"])

    def test_signed_bundle_keeps_a_frozen_time_range_and_scope(self):
        owner, outsider, clerk = self.owner(), self.signin("another-owner"), self.clerk()
        self.case(owner)
        receipt = self.confirm(clerk, self.issue(owner))
        sample = {"start": self.clock(), "end": self.clock() + 100, "case": "case-alpha"}
        signed = self.service.export_receipts(owner, sample)
        self.assertEqual(signed["bundle"]["receipts"], [receipt])
        self.assertEqual(signed["bundle"]["organisation"], "sample-factory")
        self.assertEqual(evidence.verify(self.key, signed), {
            "valid": True, "organisation": "sample-factory", "receipt_count": 1,
        })
        altered = deepcopy(signed)
        altered["bundle"]["receipts"][0]["resulting_phase"] = "referred"
        self.assertEqual(evidence.verify(self.key, altered)["reason"], "signature_mismatch")
        self.assertEqual(self.service.export_receipts(outsider, sample)["bundle"]["receipts"], [])
        outside = {"start": self.clock() - 100, "end": self.clock()}
        self.assertEqual(self.service.export_receipts(owner, outside)["bundle"]["receipts"], [])
        self.error("forbidden", self.service.export_receipts, clerk, sample)
        self.error("invalid_time_range", self.service.export_receipts, owner, sample | {"end": self.clock()})
        self.assertIn("receipts_exported", self.audit_event_names(owner))

    def test_backup_inspection_restores_history_and_rejects_past_authority(self):
        owner, agent, clerk = self.owner(), self.agent(), self.clerk()
        self.case(owner)
        grant = self.grant(owner, agent, scopes=("precheck", "mediation"))
        receipt = self.confirm(clerk, self.issue(agent, grant=grant["id"]))
        pending = self.issue(agent, request="request-after", desk="mediation-window", revision=2, grant=grant["id"])
        backup_path = self.root / "archive.sqlite3"
        snapshot = recovery.backup(self.db, backup_path)
        self.assertEqual(snapshot["counts"]["receipts"], 1)
        self.assertEqual(recovery.inspect(backup_path)["sha256"], snapshot["sha256"])
        self.error("snapshot_exists", recovery.backup, self.db, backup_path)
        destination = self.root / "recovered.sqlite3"
        self.clock.advance(20)
        report = recovery.restore(backup_path, destination, now=self.clock())
        self.assertTrue(report["fresh_authority_required"])
        self.assertEqual(report["counts"], snapshot["counts"])
        self.assertGreater(report["audit"]["count"], snapshot["audit"]["count"])
        recovered = Service(Database(destination), self.key, clock=self.clock)
        self.error("authentication_required", recovered.you, owner, {})
        recovered.activation("person", "factory-owner", True)
        self.error("authentication_required", recovered.signin, {
            "person": "factory-owner", "password": self.passwords["factory-owner"],
        })
        recovered.reset("factory-owner", "new-restored-passphrase")
        fresh = recovered.signin({"person": "factory-owner", "password": "new-restored-passphrase"})
        self.assertEqual(recovered.receipt(fresh["session_token"], receipt["sequence"], {}), receipt)
        self.assertEqual(recovered.handoff_status(fresh["session_token"], pending["id"], {})["reason"], "recovery")
        self.assertEqual(recovered.delegations_for_case(fresh["session_token"], "case-alpha", {})[0]["state"],
                         "revoked")
        self.assertEqual(recovery.inspect(backup_path)["sha256"], snapshot["sha256"])

    def test_backup_rejects_other_user_mode_and_link_destination(self):
        backup_path = self.root / "archive.sqlite3"
        recovery.backup(self.db, backup_path)
        os.chmod(backup_path, 0o644)
        self.error("unsafe_snapshot", recovery.inspect, backup_path)
        os.chmod(backup_path, 0o600)
        link = self.root / "link.sqlite3"
        link.symlink_to(backup_path)
        self.error("unsafe_snapshot", recovery.inspect, link)
        self.error("snapshot_exists", recovery.restore, backup_path, link)

    def test_key_is_exclusive_and_never_overwrites_an_existing_file(self):
        path = self.root / "server.signer"
        keyfile.create(path)
        original = keyfile.load(path)
        self.assertEqual(len(original), 32)
        with self.assertRaises(FileExistsError):
            keyfile.create(path)
        self.assertEqual(keyfile.load(path), original)
        os.chmod(path, 0o644)
        self.error("unsafe_key_file", keyfile.load, path)
