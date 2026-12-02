"""持久化上送、授权和实收事实，保持 SQLite 提交的原子性。"""

from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3

from ..protocol.values import fail

VERSION = 1

SCHEMA = """
CREATE TABLE peers (
 code TEXT PRIMARY KEY, organisation TEXT NOT NULL, role TEXT NOT NULL,
 active INTEGER NOT NULL DEFAULT 1, version INTEGER NOT NULL DEFAULT 1, material BLOB NOT NULL
);
CREATE TABLE releases (
 code TEXT PRIMARY KEY, project TEXT NOT NULL, publisher TEXT NOT NULL REFERENCES peers(code),
 organisation TEXT NOT NULL, title TEXT NOT NULL, status TEXT NOT NULL,
 created INTEGER NOT NULL, sealed INTEGER, closed INTEGER, manifest_hash TEXT, closing_reason TEXT
);
CREATE INDEX releases_project ON releases(project,status,code);
CREATE TABLE assets (
 release TEXT NOT NULL REFERENCES releases(code), code TEXT NOT NULL, kind TEXT NOT NULL,
 title TEXT NOT NULL, length INTEGER NOT NULL, digest TEXT NOT NULL,
 received INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(release,code)
);
CREATE TABLE blocks (
 release TEXT NOT NULL, asset TEXT NOT NULL, offset INTEGER NOT NULL, digest TEXT NOT NULL, data BLOB NOT NULL,
 PRIMARY KEY(release,asset,offset), FOREIGN KEY(release,asset) REFERENCES assets(release,code)
);
CREATE TABLE grants (
 code TEXT PRIMARY KEY, release TEXT NOT NULL REFERENCES releases(code),
 reviewer TEXT NOT NULL REFERENCES peers(code), reviewer_version INTEGER NOT NULL,
 issuer TEXT NOT NULL REFERENCES peers(code), starts INTEGER NOT NULL, ends INTEGER NOT NULL,
 created INTEGER NOT NULL, removed INTEGER, cause TEXT
);
CREATE TABLE grant_assets (
 grant_code TEXT NOT NULL REFERENCES grants(code), asset TEXT NOT NULL,
 PRIMARY KEY(grant_code,asset)
);
CREATE INDEX grants_reviewer ON grants(reviewer,release,code);
CREATE TABLE deliveries (
 code TEXT PRIMARY KEY, grant_code TEXT NOT NULL REFERENCES grants(code), release TEXT NOT NULL,
 asset TEXT NOT NULL, reviewer TEXT NOT NULL REFERENCES peers(code), version INTEGER NOT NULL,
 created INTEGER NOT NULL, until INTEGER NOT NULL, touched INTEGER NOT NULL, status TEXT NOT NULL,
 cursor INTEGER NOT NULL DEFAULT 0, pending_offset INTEGER, pending_hash TEXT,
 closed INTEGER, reason TEXT,
 FOREIGN KEY(release,asset) REFERENCES assets(release,code)
);
CREATE UNIQUE INDEX delivery_open ON deliveries(grant_code,asset) WHERE status='open';
CREATE INDEX deliveries_reviewer ON deliveries(reviewer,code);
CREATE TABLE receipts (
 seq INTEGER PRIMARY KEY, delivery TEXT NOT NULL UNIQUE REFERENCES deliveries(code),
 organisation TEXT NOT NULL, recipient TEXT NOT NULL REFERENCES peers(code),
 release TEXT NOT NULL REFERENCES releases(code), asset TEXT NOT NULL,
 signed_at INTEGER NOT NULL, envelope BLOB NOT NULL, seal TEXT NOT NULL
);
CREATE INDEX receipts_scope ON receipts(organisation,seq);
CREATE TABLE messages (
 peer TEXT NOT NULL REFERENCES peers(code), version INTEGER NOT NULL,
 reference TEXT NOT NULL, received INTEGER NOT NULL, PRIMARY KEY(peer,version,reference)
);
CREATE INDEX messages_age ON messages(received);
CREATE TABLE activity (
 number INTEGER PRIMARY KEY, at INTEGER NOT NULL, kind TEXT NOT NULL,
 organisation TEXT NOT NULL, owner TEXT, subject TEXT NOT NULL,
 details BLOB NOT NULL, previous TEXT NOT NULL, seal TEXT NOT NULL
);
CREATE INDEX activity_scope ON activity(organisation,number);
CREATE INDEX activity_owner ON activity(owner,number);
CREATE TABLE decisions (
 peer TEXT NOT NULL REFERENCES peers(code), version INTEGER NOT NULL, operation TEXT NOT NULL,
 request TEXT NOT NULL, body_hash TEXT NOT NULL, output BLOB NOT NULL,
 PRIMARY KEY(peer,version,operation,request)
);
CREATE TRIGGER append_activity_update BEFORE UPDATE ON activity
BEGIN SELECT RAISE(ABORT, 'immutable activity'); END;
CREATE TRIGGER append_activity_delete BEFORE DELETE ON activity
BEGIN SELECT RAISE(ABORT, 'immutable activity'); END;
CREATE TRIGGER append_receipt_update BEFORE UPDATE ON receipts
BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END;
CREATE TRIGGER append_receipt_delete BEFORE DELETE ON receipts
BEGIN SELECT RAISE(ABORT, 'immutable receipt'); END;
"""


class Database:
    def __init__(self, path, timeout=4):
        self.path = Path(path).absolute()
        self.timeout = timeout

    def connect(self):
        db = sqlite3.connect(f"{self.path.as_uri()}?mode=rw", uri=True,
                             timeout=self.timeout, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        return db

    def initialise(self):
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            if self.path.is_symlink() or not self.path.is_file():
                fail("database_path", "只接受普通数据库文件")
        else:
            os.close(fd)
        with self.transaction(write=True, uninitialised=True) as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version == VERSION:
                return
            if version != 0:
                fail("schema", "数据库版本不受支持")
            statement = ""
            for line in SCHEMA.splitlines(keepends=True):
                statement += line
                if sqlite3.complete_statement(statement):
                    db.execute(statement)
                    statement = ""
            if statement.strip():
                raise RuntimeError("初始化数据库时遇到不完整的语句")
            db.execute(f"PRAGMA user_version={VERSION}")
        db = self.connect()
        try:
            db.execute("PRAGMA journal_mode=WAL")
        finally:
            db.close()

    @contextmanager
    def transaction(self, *, write=False, uninitialised=False):
        db = self.connect()
        try:
            if not uninitialised and db.execute("PRAGMA user_version").fetchone()[0] != VERSION:
                fail("schema", "数据库未初始化或版本不受支持")
            if not write:
                db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db
            db.commit()
        except sqlite3.OperationalError as error:
            if getattr(error, "sqlite_errorcode", 0) & 255 in {sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED}:
                fail("busy", "数据库暂忙，可按原业务编号重试")
            raise
        finally:
            db.close()


@contextmanager
def operation(db):
    db.execute("SAVEPOINT operation")
    try:
        yield
    except BaseException:
        db.execute("ROLLBACK TO operation")
        raise
    finally:
        db.execute("RELEASE operation")
