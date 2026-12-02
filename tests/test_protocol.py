from pathlib import Path
from tempfile import TemporaryDirectory

from reviewlink import enrollment, transfer_client
from reviewlink.demo import demonstration_certificate, listener
from reviewlink.protocol import credentials, files, settings, wire
from reviewlink.protocol.values import CHUNK_SIZE, Problem, sha, unb64

from fixture import Bench


class TransportTests(Bench):
    @classmethod
    def setUpClass(cls):
        scratch = TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        cls.certificate, cls.tls_key = demonstration_certificate(scratch.name)
        cls.wrong, _ = demonstration_certificate(scratch.name, host="different.local", prefix="other")

    def connect(self, port, who="reviewer-a", trust=None):
        context = wire.caller_context(str(trust or self.certificate))
        return wire.Client(port, context, who, self.keys[who], self.clock)

    def listening(self):
        return listener(self.app, self.certificate, self.tls_key)

    def test_request_retry_uses_new_envelope_and_preserves_prior_result(self):
        body = {"release": self.release, "project": "short-movie", "title": "合成短片"}
        first = self.message("school-media", "create-release", body, "stable-create")
        with self.listening() as port:
            gateway = self.connect(port, "school-media")
            initial = gateway.exchange(first)
            self.check_error("replayed", gateway.exchange, first)
            repeat = gateway.call("create-release", body, "stable-create")
            self.assertEqual(initial, repeat)
            self.check_error("request_reused", gateway.call, "create-release", body | {"title": "另一名称"}, "stable-create")
            outcomes = gateway.call("list-releases", {})
            self.assertEqual([item["code"] for item in outcomes["items"]], [self.release])
        self.assertEqual(self.count("releases"), 1)
        self.assertEqual(self.count("decisions"), 1)

    def test_authentication_failure_does_not_consume_business_state(self):
        with self.listening() as port:
            peer = self.connect(port, "school-media")
            normal = self.message("school-media", "list-releases", {})
            bad = normal | {"time": self.now - 1}
            self.check_error("authenticate", peer.exchange, bad)
            self.assertEqual(self.count("messages"), 0)
            self.assertEqual(peer.exchange(normal)["items"], [])
            untrusted = self.connect(port, "school-media", trust=self.wrong)
            self.check_error("tls_identity", untrusted.call, "list-releases", {})
            self.assertEqual(self.count("messages"), 1)
            self.now += credentials.CLOCK_SKEW + 1
            self.check_error("authenticate", peer.exchange, normal)
            self.assertEqual(self.app.sweep()["messages_removed"], 0)
            self.now += credentials.CLOCK_SKEW
            self.assertEqual(self.app.sweep()["messages_removed"], 1)

    def test_failed_business_operation_still_consumes_transport_reference(self):
        bad = self.message("reviewer-a", "view-grant", {"grant": "not-open"})
        with self.listening() as port:
            viewer = self.connect(port)
            self.check_error("not_visible", viewer.exchange, bad)
            self.check_error("replayed", viewer.exchange, bad)
            self.check_error("not_visible", viewer.call, "view-grant", {"grant": "not-open"})
        self.assertEqual(self.count("messages"), 2)
        self.assertEqual(self.count("decisions"), 0)

    def test_local_download_resumes_after_confirmed_prefix_and_lost_reply(self):
        self.archive_release()
        self.allow()
        self.begin()
        part = self.folder / "result.local.delivery-one.part"
        output = self.folder / "result.local"
        receipt = self.folder / "receive.receipt.json"
        first, passed = self.piece(0), []
        passed.append(unb64(first["data"]))
        self.ack(first)
        pending = self.piece(CHUNK_SIZE)
        passed.append(unb64(pending["data"]))
        files.save(part, b"".join(passed))
        with self.listening() as port:
            peer = self.connect(port)
            final = transfer_client.receive_asset(peer, "grant-round", "movie", "delivery-one", output, receipt)
            self.assertEqual(final["bytes"], len(self.media))
            self.assertEqual(transfer_client.receive_asset(peer, "grant-round", "movie", "delivery-one", output, receipt), final)
        self.assertEqual(output.read_bytes(), self.media)
        self.assertFalse(part.exists())
        self.assertTrue(self.app.verify(files.load(receipt))["valid"])
        self.assertEqual(self.count("receipts"), 1)

    def test_damaged_local_prefix_is_reported_and_preserved(self):
        self.archive_release()
        self.allow()
        self.begin()
        original = self.piece(0)
        self.ack(original)
        part = self.folder / "result.local.delivery-one.part"
        output = self.folder / "result.local"
        receipt = self.folder / "receive.receipt.json"
        wrong = b"?" * CHUNK_SIZE
        files.save(part, wrong)
        with self.listening() as port:
            peer = self.connect(port)
            self.check_error("local_partial", transfer_client.receive_asset, peer, "grant-round", "movie",
                             "delivery-one", output, receipt)
        self.assertEqual(part.read_bytes(), wrong)
        self.assertFalse(output.exists())
        self.assertEqual(self.count("receipts"), 0)
        self.assertEqual(self.rev("delivery-status", {"delivery": "delivery-one"})["confirmed"], CHUNK_SIZE)

    def test_provision_stores_only_private_peer_configuration_and_is_retryable(self):
        with self.listening() as port:
            config = self.folder / "onboard.local.json"
            server = settings.Host(port, self.db.path, self.folder / "audit.review-secret",
                                   self.certificate, self.tls_key)
            enrolled = enrollment.issue(self.app, server, config, "new-reviewer", "outside", "reviewer")
            self.assertEqual(enrollment.issue(self.app, server, config, "new-reviewer", "outside", "reviewer"), enrolled)
            chosen = settings.client(config)
            chosen.clock = self.clock
            self.assertEqual(chosen.call("list-grants", {})["items"], [])
            self.assertEqual(config.stat().st_mode & 0o777, 0o600)
            self.check_error("registrant_mismatch", enrollment.issue, self.app, server, config, "new-reviewer",
                             "different", "reviewer")
            with self.db.transaction() as db:
                item = enrollment.inventory(db, {"organisation": "outside"})["peers"][0]
                self.assertEqual(item["code"], "new-reviewer")
                self.assertNotIn("material", item)

    def test_different_certificate_name_cannot_be_used_even_when_trusted(self):
        with listener(self.app, self.wrong, self.wrong.with_suffix(".key")) as port:
            peer = self.connect(port, trust=self.wrong)
            self.check_error("tls_identity", peer.call, "list-grants", {})
        self.assertEqual(self.count("messages"), 0)

    def test_same_delivery_is_not_claimed_from_another_reviewer_on_tls(self):
        self.archive_release(extra=True)
        self.allow()
        self.begin()
        with self.listening() as port:
            other = self.connect(port, "reviewer-b")
            self.check_error("not_visible", other.call, "delivery-status", {"delivery": "delivery-one"})
            self.check_error("not_visible", other.call, "next-block", {"delivery": "delivery-one", "offset": 0})
            self.check_error("not_visible", other.call, "confirm-prefix", {"delivery": "delivery-one", "offset": 0})
            owner = self.connect(port)
            self.assertEqual(owner.call("delivery-status", {"delivery": "delivery-one"})["status"], "open")
            self.assertFalse(owner.call("next-block", {"delivery": "delivery-one", "offset": 0})["complete"])
        self.assertTrue(self.app.inspect()["ok"])

    def test_partial_file_exclusivity_and_private_mode(self):
        self.archive_release()
        self.allow()
        output = self.folder / "result.local"
        part = self.folder / "result.local.delivery-one.part"
        receipt = self.folder / "proof.local"
        files.save(part, b"")
        with self.listening() as port:
            peer = self.connect(port)
            with files.partial(part):
                self.check_error("receiving", transfer_client.receive_asset, peer, "grant-round", "movie",
                                 "delivery-one", output, receipt)
            part.chmod(0o644)
            self.check_error("file_mode", transfer_client.receive_asset, peer, "grant-round", "movie",
                             "delivery-one", output, receipt)
        self.assertEqual(part.stat().st_size, 0)
        self.assertFalse(receipt.exists())
        self.assertEqual(self.rev("delivery-status", {"delivery": "delivery-one"})["confirmed"], 0)

    def test_upload_resumes_an_interrupted_declaration_over_tls(self):
        self.draft()
        expected = {"release": self.release, "asset": "movie", "kind": "work",
                    "length": len(self.media), "digest": sha(self.media), "title": "合成作品"}
        self.pub("declare-asset", expected, "keep-upload")
        self.upload("movie", 0, self.media[:CHUNK_SIZE])
        source = self.folder / "upload.local"
        files.save(source, self.media)
        with self.listening() as port:
            peer = self.connect(port, "school-media")
            result = transfer_client.send_asset(peer, self.release, "movie", "work", "合成作品", source, "keep-upload")
            self.assertEqual(result["uploaded"], len(self.media))
            self.assertEqual(result["digest"], expected["digest"])
            local = files.save(self.folder / "changed.local", b"a" * len(self.media))
            self.check_error("request_reused", transfer_client.send_asset, peer, self.release, "movie", "work",
                             "合成作品", local, "keep-upload")
        status = self.pub("release-readiness", {"release": self.release})
        self.assertEqual(status["assets"][0]["state"], "complete")
        self.assertEqual(self.count("blocks"), 3)

    def test_prefix_witness_pages_by_verified_byte_position(self):
        self.archive_release()
        self.allow()
        self.begin()
        for offset in (0, CHUNK_SIZE):
            self.ack(self.piece(offset))
        with self.listening() as port:
            peer = self.connect(port)
            query = {"delivery": "delivery-one", "offset": 0, "limit": 1}
            head = peer.call("confirm-prefix", query)
            tail = peer.call("confirm-prefix", query | {"offset": head["next"]})
            self.assertEqual((head["cursor"], tail["cursor"]), (2 * CHUNK_SIZE, 2 * CHUNK_SIZE))
            self.assertEqual(head["items"][0]["digest"], sha(self.media[:CHUNK_SIZE]))
            self.assertEqual(tail["items"][0]["digest"], sha(self.media[CHUNK_SIZE:2 * CHUNK_SIZE]))
            self.assertIsNone(tail["next"])
            self.check_error("resume_offset", peer.call, "confirm-prefix", query | {"offset": 1})
