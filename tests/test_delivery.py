from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from reviewlink.protocol import credentials
from reviewlink.protocol.values import CHUNK_SIZE, Problem, sha

from fixture import Bench


class DeliveryTests(Bench):
    def setUp(self):
        super().setUp()
        self.archive_release()
        self.allow(("movie", "report"))

    def test_data_sent_and_durable_acknowledgement_are_distinct(self):
        self.begin()
        query = {"delivery": "delivery-one"}
        piece = self.piece(0)
        self.assertEqual(self.piece(0), piece)
        status = self.rev("delivery-status", query)
        self.assertEqual((status["confirmed"], status["pending_offset"]), (0, 0))
        self.check_error("resume_offset", self.piece, CHUNK_SIZE)
        self.check_error("ack_mismatch", self.rev, "ack-block", query | {"offset": 0, "digest": sha(b"bad")})
        self.check_error("unconfirmed", self.rev, "sign-receipt", query | {"digest": sha(self.media)})
        self.assertEqual(self.ack(piece), {"confirmed": CHUNK_SIZE, "repeat": False})
        self.assertTrue(self.ack(piece)["repeat"])
        self.assertEqual(self.piece(CHUNK_SIZE)["offset"], CHUNK_SIZE)
        self.assertEqual(self.count("receipts"), 0)
        self.assertTrue(self.app.inspect()["ok"])

    def test_receipt_retries_do_not_create_second_fact_after_revocation(self):
        self.begin()
        proof = self.receive()
        revoke = self.pub("revoke-grant", {"grant": "grant-round", "reason": "提前结束"})
        self.assertEqual(revoke["closed"], [])
        retry = self.rev("sign-receipt", {"delivery": "delivery-one", "digest": sha(self.media)})
        self.assertEqual(proof, retry)
        self.assertEqual(self.count("receipts"), 1)
        self.assertEqual(self.app.verify(proof)["grant_status"], "revoked")
        self.check_error("grant_inactive", self.piece, len(self.media))
        scope = self.call("other-audit", "receipt-index", {})
        self.assertEqual(scope["items"], [])
        self.assertEqual(self.rev("receipt-index", {})["items"][0]["delivery"], "delivery-one")
        self.assertTrue(self.app.inspect()["ok"])

    def test_grant_revocation_and_ack_have_transactionally_consistent_order(self):
        self.begin()
        packet = self.piece(0)
        wait = Barrier(2)

        def withdrawal():
            wait.wait(timeout=4)
            return self.pub("revoke-grant", {"grant": "grant-round", "reason": "外审结束"})

        def confirmation():
            wait.wait(timeout=4)
            try:
                return self.ack(packet)
            except Problem as error:
                return {"error": error.code}

        with ThreadPoolExecutor(max_workers=2) as pool:
            revoked, accepted = pool.submit(withdrawal), pool.submit(confirmation)
            self.assertEqual(revoked.result(timeout=6)["closed"], ["delivery-one"])
            accepted = accepted.result(timeout=6)
        actual = self.rev("delivery-status", {"delivery": "delivery-one"})
        if "error" in accepted:
            self.assertEqual(accepted["error"], "grant_inactive")
            self.assertEqual(actual["confirmed"], 0)
        else:
            self.assertEqual(actual["confirmed"], CHUNK_SIZE)
        self.assertEqual(actual["status"], "closed")
        self.assertEqual(self.count("receipts"), 0)
        self.assertTrue(self.app.inspect()["ok"])

    def test_credential_rotation_closes_old_open_attempts_and_keeps_receipts(self):
        self.begin()
        original = self.receive()
        self.begin("report", "delivery-two")
        self.piece(0, "delivery-two")
        old = self.message("reviewer-a", "delivery-status", {"delivery": "delivery-two"})
        new = credentials.make_secret()
        result = self.app.change({"code": "reviewer-a", "mode": "rotate", "material": credentials.encode_secret(new)})
        self.assertEqual(result["closed"], ["delivery-two"])
        self.assertEqual(result["revoked"], ["grant-round"])
        self.check_error("authenticate", self.app.handle, old)
        self.keys["reviewer-a"] = new
        self.check_error("grant_inactive", self.piece, 0, "delivery-two")
        self.assertTrue(self.app.verify(original)["valid"])
        self.assertEqual(self.rev("view-receipt", {"delivery": "delivery-one"}), original)
        self.allow(("report",), "grant-new")
        self.begin("report", "delivery-new", "grant-new")
        replacement = self.receive(self.report, "delivery-new")
        self.assertEqual(replacement["envelope"]["credential_version"], 2)
        self.assertTrue(self.app.inspect()["ok"])

    def test_abandon_and_retry_preserve_separate_attempts(self):
        self.begin()
        self.check_error("delivery_open", self.begin, "movie", "another-attempt")
        self.ack(self.piece(0))
        state = self.rev("abandon-delivery", {"delivery": "delivery-one"})
        self.assertTrue(state["changed"])
        after = self.begin(code="another-attempt")
        self.assertEqual(after["confirmed"], 0)
        closed = self.rev("list-deliveries", {"status": "closed"})
        self.assertEqual(closed["items"][0]["delivery"], "delivery-one")
        self.assertEqual(closed["items"][0]["confirmed"], CHUNK_SIZE)
        self.assertEqual(closed["items"][0]["reason"], "recipient_cancelled")

    def test_close_release_revokes_all_open_grants(self):
        self.begin()
        self.allow(("report",), "grant-other", "reviewer-b")
        result = self.pub("close-release", {"release": self.release, "reason": "新版等待冻结"}, "close-original")
        self.assertEqual(result["revoked"], ["grant-other", "grant-round"])
        self.assertEqual(result["closed"], ["delivery-one"])
        duplicate = self.pub("close-release", {"release": self.release, "reason": "新版等待冻结"}, "close-original")
        self.assertEqual(duplicate, result)
        self.check_error("request_reused", self.pub, "close-release", {"release": self.release, "reason": "不同"}, "close-original")
        self.assertEqual(self.rev("list-grants", {})["items"], [])
        self.check_error("release_unavailable", self.allow)
        self.assertTrue(self.app.inspect()["ok"])
