from reviewlink.protocol.values import CHUNK_SIZE, b64, sha

from fixture import Bench


class ReleaseTests(Bench):
    def test_only_original_publisher_can_modify_a_draft(self):
        self.draft()
        item = {"release": self.release, "asset": "movie", "kind": "work",
                "length": len(self.media), "digest": sha(self.media), "title": "内部作品"}
        self.check_error("forbidden", self.call, "school-editor", "declare-asset", item)
        self.check_error("forbidden", self.rev, "declare-asset", item)
        self.assertEqual(self.count("assets"), 0)
        self.declare("movie", "work", self.media)
        other = self.call("school-editor", "view-release", {"release": self.release})
        self.assertEqual(other["status"], "draft")
        self.check_error("not_visible", self.call, "other-audit", "view-release", {"release": self.release})
        self.assertEqual(self.rev("list-grants", {})["items"], [])
        self.assertTrue(self.app.inspect()["ok"])

    def test_upload_requires_contiguous_chunks_and_stable_retransmission(self):
        self.draft()
        self.declare("movie", "work", self.media)
        middle = self.media[CHUNK_SIZE:2 * CHUNK_SIZE]
        self.check_error("block_order", self.upload, "movie", CHUNK_SIZE, middle)
        self.check_error("block_shape", self.upload, "movie", 0, middle[:3])
        wrong = {"release": self.release, "asset": "movie", "offset": 0, "data": b64(middle), "digest": sha(b"other")}
        self.check_error("block_digest", self.pub, "upload-block", wrong)
        first = self.media[:CHUNK_SIZE]
        self.assertFalse(self.upload("movie", 0, first)["repeat"])
        self.assertTrue(self.upload("movie", 0, first)["repeat"])
        self.check_error("block_conflict", self.upload, "movie", 0, middle)
        self.assertEqual(self.count("blocks"), 1)
        status = self.pub("upload-status", {"release": self.release, "asset": "movie"})
        self.assertEqual(status["next"], CHUNK_SIZE)
        self.assertEqual(status["length"], len(self.media))

    def test_publish_requires_complete_suite_and_matching_content(self):
        self.draft()
        self.declare("movie", "work", self.media)
        for offset in range(0, len(self.media), CHUNK_SIZE):
            self.upload("movie", offset, self.media[offset:offset + CHUNK_SIZE])
        ready = self.pub("release-readiness", {"release": self.release})
        self.assertEqual(ready["missing_types"], ["practice_report"])
        self.assertFalse(ready["ready"])
        self.check_error("incomplete_manifest", self.seal)
        self.declare("report", "practice_report", self.report, sha(b"different body"))
        self.check_error("upload_incomplete", self.seal)
        self.upload("report", 0, self.report)
        self.check_error("asset_integrity", self.seal)
        ready = self.pub("release-readiness", {"release": self.release})
        self.assertEqual([x["state"] for x in ready["assets"]], ["complete", "asset_digest"])
        removed = self.pub("discard-asset", {"release": self.release, "asset": "report"})
        self.assertEqual(removed["discarded_bytes"], len(self.report))
        self.declare("report", "practice_report", self.report)
        self.upload("report", 0, self.report)
        self.assertTrue(self.pub("release-readiness", {"release": self.release})["ready"])
        receipt = self.seal()
        self.assertEqual(len(receipt["manifest"]["assets"]), 2)
        self.check_error("release_frozen", self.pub, "discard-asset", {"release": self.release, "asset": "report"})
        self.assertEqual(self.pub("view-release", {"release": self.release})["frozen"], receipt["digest"])
        self.assertTrue(self.app.inspect()["ok"])

    def test_grant_time_and_scope_are_checked_on_every_packet(self):
        self.archive_release(extra=True)
        start, ends = self.now + 3, self.now + 6
        grant = self.allow(start=start, end=ends)
        self.assertEqual(grant["assets"], ["movie"])
        self.check_error("grant_inactive", self.begin)
        self.now = start
        view = self.rev("view-grant", {"grant": "grant-round"})
        self.assertEqual([item["code"] for item in view["assets"]], ["movie"])
        self.check_error("not_visible", self.begin, "storyboard")
        self.check_error("not_visible", self.call, "reviewer-b", "view-grant", {"grant": "grant-round"})
        started = self.begin()
        self.assertEqual(started["until"], ends)
        packet = self.piece(0)
        self.now = ends
        self.check_error("grant_inactive", self.ack, packet)
        self.assertEqual(self.rev("list-grants", {})["items"], [])
        self.assertEqual(self.app.sweep()["closed"], ["delivery-one"])
        final = self.rev("delivery-status", {"delivery": "delivery-one"})
        self.assertEqual(final["status"], "closed")
        self.assertEqual(final["confirmed"], 0)
        self.assertEqual(final["reason"], "elapsed")
        self.assertTrue(self.app.inspect()["ok"])

    def test_frozen_manifest_releases_are_institution_scoped_and_paginated(self):
        original = self.archive_release()
        second = "new-cut"
        self.pub("create-release", {"release": second, "project": "short-movie", "title": "新版材料"})
        results = self.pub("list-releases", {"limit": 1})
        self.assertEqual(results["items"][0]["manifest_hash"], original["digest"])
        self.assertEqual(results["next"], self.release)
        results = self.pub("list-releases", {"after": results["next"], "status": "draft"})
        self.assertEqual([item["code"] for item in results["items"]], [second])
        self.assertEqual(self.call("other-audit", "list-releases", {})["items"], [])
        self.check_error("not_visible", self.rev, "list-releases", {})
        self.assertTrue(self.app.inspect()["ok"])
