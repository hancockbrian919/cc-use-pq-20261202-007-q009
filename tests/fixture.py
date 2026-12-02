from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from reviewlink.application import Application
from reviewlink.domain.database import Database
from reviewlink.protocol import credentials
from reviewlink.protocol.values import CHUNK_SIZE, Problem, b64, sha


class Bench(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.now = 1_810_000_000
        self.clock = lambda: self.now
        self.db = Database(self.folder / "records.sqlite")
        self.db.initialise()
        self.server_key = credentials.make_secret()
        self.app = Application(self.db, self.server_key, self.clock)
        self.keys = {}
        for info in (("school-media", "campus-film", "publisher"), ("school-editor", "campus-film", "publisher"),
                     ("reviewer-a", "guest-film", "reviewer"), ("reviewer-b", "guest-film", "reviewer"),
                     ("campus-audit", "campus-film", "auditor"), ("other-audit", "other-campus", "auditor")):
            self.enroll(*info)
        self.media = b"x" * CHUNK_SIZE + b"y" * CHUNK_SIZE + b"last"
        self.report = "合成报告".encode()
        self.release = "early-cut"

    def enroll(self, who, organisation, role):
        key = credentials.make_secret()
        self.keys[who] = key
        self.app.register({"code": who, "organisation": organisation, "role": role,
                           "material": credentials.encode_secret(key)})

    def message(self, who, action, body, request="local-request"):
        return credentials.make_message(self.keys[who], who, self.now, action, body, request)

    def call(self, who, action, body, request=None):
        return self.app.handle(self.message(who, action, body, request or "req-" + credentials.make_secret().hex()[:16]))

    def pub(self, action, body, request=None):
        return self.call("school-media", action, body, request)

    def rev(self, action, body, request=None):
        return self.call("reviewer-a", action, body, request)

    def check_error(self, code, function, *args):
        with self.assertRaises(Problem) as result:
            function(*args)
        self.assertEqual(result.exception.code, code)

    def declare(self, name, kind, raw, expected=None):
        return self.pub("declare-asset", {"release": self.release, "asset": name, "kind": kind,
                                          "length": len(raw), "digest": expected or sha(raw), "title": "合成材料"})

    def upload(self, name, offset, raw):
        return self.pub("upload-block", {"release": self.release, "asset": name, "offset": offset,
                                          "data": b64(raw), "digest": sha(raw)})

    def draft(self):
        return self.pub("create-release", {"release": self.release, "project": "short-movie", "title": "合成短片"})

    def seal(self):
        return self.pub("seal-release", {"release": self.release})

    def archive_release(self, extra=False):
        self.draft()
        assets = [("movie", "work", self.media), ("report", "practice_report", self.report)]
        if extra:
            assets.append(("storyboard", "storyboard", b"synthetic storyboard"))
        for name, kind, raw in assets:
            self.declare(name, kind, raw)
            for offset in range(0, len(raw), CHUNK_SIZE):
                self.upload(name, offset, raw[offset:offset + CHUNK_SIZE])
        return self.seal()

    def allow(self, assets=("movie",), code="grant-round", who="reviewer-a", start=None, end=None):
        return self.pub("issue-grant", {"grant": code, "reviewer": who, "release": self.release, "assets": list(assets),
                                        "starts": self.now if start is None else start,
                                        "ends": self.now + 3600 if end is None else end})

    def begin(self, asset="movie", code="delivery-one", grant="grant-round"):
        return self.rev("start-delivery", {"grant": grant, "asset": asset, "delivery": code})

    def piece(self, offset, code="delivery-one"):
        return self.rev("next-block", {"delivery": code, "offset": offset})

    def ack(self, piece, code="delivery-one"):
        return self.rev("ack-block", {"delivery": code, "offset": piece["offset"], "digest": piece["digest"]})

    def receive(self, data=None, code="delivery-one"):
        data = self.media if data is None else data
        for offset in range(0, len(data), CHUNK_SIZE):
            piece = self.piece(offset, code)
            self.ack(piece, code)
        return self.rev("sign-receipt", {"delivery": code, "digest": sha(data)})

    def count(self, table):
        with self.db.transaction() as db:
            return db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
