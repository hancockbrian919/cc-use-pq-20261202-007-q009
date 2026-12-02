from copy import deepcopy
import sqlite3
import stat

from reviewlink import verification
from reviewlink.domain import checkpoints, manifest_proof, trace
from reviewlink.protocol import files
from reviewlink.protocol.values import CHUNK_SIZE, sha

from fixture import Bench


class AuditTests(Bench):
    def setUp(self):
        super().setUp()
        self.archive_release(extra=True)
        self.allow(("movie", "report"))

    def test_scope_and_receipt_verify_after_later_closure(self):
        scope = self.rev("export-manifest-scope", {"grant": "grant-round"})
        self.assertEqual([item["code"] for item in scope["scope"]["assets"]], ["movie", "report"])
        self.assertNotIn("storyboard", str(scope))
        self.check_error("not_visible", self.call, "reviewer-b", "export-manifest-scope", {"grant": "grant-round"})
        self.begin()
        self.now += 1
        proof = self.receive()
        output = files.save(self.folder / "material.local", self.media)
        checked = verification.verify_received(self.app, output, proof, scope)
        self.assertEqual(checked["digest"], sha(self.media))
        self.now += 1
        self.pub("close-release", {"release": self.release, "reason": "阶段完成"})
        self.check_error("grant_inactive", self.rev, "export-manifest-scope", {"grant": "grant-round"})
        self.assertTrue(verification.verify_received(self.app, output, proof, scope)["valid"])
        forged = deepcopy(proof)
        forged["envelope"]["recipient"] = "reviewer-b"
        self.assertEqual(verification.verify_received(self.app, output, forged, scope)["reason"], "seal")
        different = files.save(self.folder / "bad.local", self.report)
        self.assertEqual(verification.verify_received(self.app, different, proof, scope)["reason"], "asset_digest")

    def test_matching_content_cannot_hide_an_unrelated_scope(self):
        self.allow(("movie",), "grant-second")
        self.begin()
        proof = self.receive()
        other_scope = self.rev("export-manifest-scope", {"grant": "grant-second"})
        with self.db.transaction() as db:
            self.assertTrue(manifest_proof.verify(db, self.server_key, other_scope)["valid"])
        output = files.save(self.folder / "material.local", self.media)
        self.assertEqual(verification.verify_received(self.app, output, proof, other_scope)["reason"], "coverage")

    def test_exports_remain_bounded_by_the_original_watermark(self):
        self.begin()
        first = self.receive()
        query = {"start": self.now, "end": self.now + 50, "release": self.release}
        older = self.call("campus-audit", "export-receipts", query, "freeze-bundle")
        self.assertEqual(older["bundle"]["watermark"], first["seq"])
        self.assertEqual(older["bundle"]["receipts"], [first])
        self.begin("report", "delivery-two")
        self.now += 1
        another = self.receive(self.report, "delivery-two")
        self.assertEqual(self.call("campus-audit", "export-receipts", query, "freeze-bundle"), older)
        fresh = self.call("campus-audit", "export-receipts", query)
        self.assertEqual(fresh["bundle"]["receipts"], [first, another])
        self.assertEqual(self.app.verify(older, exported=True)["count"], 1)
        self.assertEqual(self.app.verify(fresh, exported=True)["count"], 2)
        self.check_error("not_visible", self.call, "other-audit", "export-receipts", query)
        self.check_error("forbidden", self.rev, "export-receipts", query)
        mutation = deepcopy(older)
        mutation["bundle"]["watermark"] = another["seq"]
        self.assertEqual(self.app.verify(mutation, exported=True)["reason"], "seal")

    def test_scoped_trace_does_not_include_other_versions_under_same_institution(self):
        self.begin()
        self.ack(self.piece(0))
        self.pub("create-release", {"project": "new-picture", "release": "another-cut", "title": "另一影片"})
        first = self.call("campus-audit", "export-trace", {"release": self.release})
        self.assertNotIn("another-cut", str(first))
        old_mark = first["trace"]["through"]
        self.pub("revoke-grant", {"grant": "grant-round", "reason": "专家离场"})
        second = self.call("campus-audit", "export-trace", {"release": self.release, "after": old_mark})
        self.assertEqual([e["kind"] for e in second["trace"]["events"]], ["grant_removed", "delivery_closed"])
        self.assertEqual(second["trace"]["events"][-1]["details"]["confirmed"], CHUNK_SIZE)
        with self.db.transaction() as db:
            self.assertTrue(trace.verify(db, self.app.log, first)["valid"])
            self.assertTrue(trace.verify(db, self.app.log, second)["valid"])
        self.check_error("not_visible", self.call, "other-audit", "export-trace", {"release": self.release})
        recipient = self.rev("activity", {})
        self.assertTrue(recipient["events"])
        self.assertTrue(all(event["owner"] == "reviewer-a" for event in recipient["events"]))

    def test_private_checkpoint_is_historical_and_tampering_is_reported(self):
        self.begin()
        location = self.folder / "frozen.sqlite"
        seal = checkpoints.create(self.app, location)
        self.assertEqual(stat.S_IMODE(location.stat().st_mode), 0o600)
        self.assertEqual(checkpoints.verify(self.app, location, seal)["counts"]["receipts"], 0)
        self.receive()
        self.assertEqual(self.app.inspect()["counts"]["receipts"], 1)
        self.assertEqual(checkpoints.verify(self.app, location, seal)["counts"]["receipts"], 0)
        self.check_error("file_exists", checkpoints.create, self.app, location)
        with sqlite3.connect(location) as db:
            db.execute("UPDATE deliveries SET cursor=32768 WHERE code='delivery-one'")
        self.assertEqual(checkpoints.verify(self.app, location, seal)["reason"], "snapshot_changed")
        self.assertNotEqual(checkpoints.certify(self.app, location), seal)

    def test_reconciliation_reports_grant_scope_change_despite_valid_sqlite(self):
        with self.db.transaction(write=True) as db:
            db.execute("DELETE FROM grant_assets WHERE asset='report'")
        review = self.app.inspect()
        self.assertTrue(review["sqlite"])
        self.assertTrue(review["activity"]["valid"])
        self.assertFalse(review["ok"])
        self.assertIn({"section": "activity", "record": "grant-round", "code": "grant_scope"}, review["issues"])
        new = self.folder / "invalid.sqlite"
        self.check_error("checkpoint_integrity", checkpoints.create, self.app, new)
        self.assertFalse(new.exists())

    def test_summary_distinguishes_sent_acknowledged_and_received(self):
        self.begin()
        self.piece(0)
        query = {"release": self.release}
        current = self.pub("delivery-summary", query)["assignments"][0]
        self.assertEqual([x["state"] for x in current["assets"]], ["receiving", "not_requested"])
        self.assertEqual(current["assets"][0]["confirmed"], 0)
        self.now += 5
        delayed = self.pub("stalled-deliveries", query | {"quiet_seconds": 5})
        self.assertEqual(delayed["items"][0]["state"], "quiet")
        first = self.receive()
        later = self.pub("delivery-summary", query)["assignments"][0]
        self.assertEqual(later["assets"][0]["received"], first["seq"])
        self.assertFalse(later["complete"])
        self.assertEqual(self.pub("stalled-deliveries", query | {"quiet_seconds": 1})["items"], [])
        self.check_error("forbidden", self.rev, "delivery-summary", query)
