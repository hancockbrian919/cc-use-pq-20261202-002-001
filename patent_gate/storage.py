"""初始化事务数据库，约束记录之间的业务关联。"""

from contextlib import contextmanager
from pathlib import Path
import sqlite3

from .contracts import Problem

VERSION = 1
SCHEMA = """
CREATE TABLE organisations (
    id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('enterprise', 'agency', 'service')),
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    created_at INTEGER NOT NULL
);
CREATE TABLE people (
    id TEXT PRIMARY KEY,
    organisation TEXT NOT NULL REFERENCES organisations(id),
    label TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('controller','agent','clerk','auditor')),
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    epoch INTEGER NOT NULL DEFAULT 1,
    salt BLOB NOT NULL,
    verifier BLOB NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX people_by_organisation ON people(organisation, id);
CREATE TABLE signin_attempts (
    principal TEXT PRIMARY KEY,
    started_at INTEGER NOT NULL,
    failures INTEGER NOT NULL CHECK (failures > 0),
    cooldown_until INTEGER NOT NULL
);
CREATE INDEX signin_by_time ON signin_attempts(started_at, cooldown_until);
CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    person TEXT NOT NULL REFERENCES people(id),
    person_epoch INTEGER NOT NULL,
    secret_digest TEXT NOT NULL UNIQUE,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
    revoked_at INTEGER,
    last_proof_at INTEGER
);
CREATE INDEX sessions_by_person ON sessions(person, revoked_at);
CREATE INDEX sessions_by_expiry ON sessions(expires_at);
CREATE TABLE desks (
    id TEXT PRIMARY KEY,
    organisation TEXT NOT NULL REFERENCES organisations(id),
    label TEXT NOT NULL,
    region TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('precheck', 'mediation', 'court_referral')),
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    opened_at INTEGER NOT NULL
);
CREATE INDEX desks_by_organisation ON desks(organisation, action, active);
CREATE TABLE cases (
    id TEXT PRIMARY KEY,
    enterprise TEXT NOT NULL REFERENCES organisations(id),
    title TEXT NOT NULL,
    region TEXT NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN ('draft', 'accepted', 'mediated', 'referred')),
    document_digest TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    opened_at INTEGER NOT NULL,
    changed_at INTEGER NOT NULL,
    closed_at INTEGER
);
CREATE INDEX cases_by_enterprise ON cases(enterprise, id);
CREATE TABLE case_rosters (
    id INTEGER PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id),
    version INTEGER NOT NULL CHECK (version >= 1),
    state TEXT NOT NULL CHECK (state IN ('pending','active','superseded','discarded')),
    approval_share INTEGER NOT NULL CHECK (approval_share BETWEEN 1 AND 100),
    created_at INTEGER NOT NULL,
    activated_at INTEGER,
    UNIQUE(case_id, version)
);
CREATE INDEX case_rosters_by_case ON case_rosters(case_id, version);
CREATE TABLE case_roster_members (
    roster INTEGER NOT NULL REFERENCES case_rosters(id),
    organisation TEXT NOT NULL REFERENCES organisations(id),
    share INTEGER NOT NULL CHECK (share BETWEEN 1 AND 100),
    PRIMARY KEY(roster, organisation)
) WITHOUT ROWID;
CREATE INDEX roster_members_by_organisation ON case_roster_members(organisation);
CREATE TABLE case_roster_approvals (
    roster INTEGER NOT NULL REFERENCES case_rosters(id),
    organisation TEXT NOT NULL REFERENCES organisations(id),
    confirmed_by TEXT NOT NULL REFERENCES people(id),
    confirmed_at INTEGER NOT NULL,
    PRIMARY KEY(roster, organisation)
) WITHOUT ROWID;
CREATE TABLE delegations (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id),
    sponsor TEXT NOT NULL REFERENCES people(id),
    agent TEXT NOT NULL REFERENCES people(id),
    scopes TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('offered','active','revoked')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    accepted_at INTEGER,
    revoked_at INTEGER,
    revoke_reason TEXT
);
CREATE INDEX delegation_by_case ON delegations(case_id, state, expires_at);
CREATE INDEX delegation_by_agent ON delegations(agent, state, expires_at);
CREATE UNIQUE INDEX delegation_unclosed ON delegations(case_id, agent)
WHERE state IN ('offered','active');
CREATE TABLE mandates (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL REFERENCES cases(id),
    roster INTEGER NOT NULL REFERENCES case_rosters(id),
    sponsor TEXT NOT NULL REFERENCES people(id),
    agent TEXT NOT NULL REFERENCES people(id),
    scopes TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('offered','active','revoked')),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > created_at),
    accepted_at INTEGER,
    revoked_at INTEGER,
    revoke_reason TEXT
);
CREATE INDEX mandate_by_case ON mandates(case_id, state, expires_at);
CREATE INDEX mandate_by_agent ON mandates(agent, state, expires_at);
CREATE INDEX mandate_by_roster ON mandates(roster);
CREATE UNIQUE INDEX mandate_unclosed ON mandates(case_id, agent)
WHERE state IN ('offered','active');
CREATE TABLE mandate_consents (
    mandate TEXT NOT NULL REFERENCES mandates(id),
    organisation TEXT NOT NULL REFERENCES organisations(id),
    confirmed_by TEXT NOT NULL REFERENCES people(id),
    state TEXT NOT NULL CHECK (state IN ('confirmed','withdrawn')),
    updated_at INTEGER NOT NULL,
    PRIMARY KEY(mandate, organisation)
) WITHOUT ROWID;
CREATE INDEX mandate_consents_by_organisation ON mandate_consents(organisation, state);
CREATE TABLE handoffs (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL,
    command_digest TEXT NOT NULL,
    actor TEXT NOT NULL REFERENCES people(id),
    session_id TEXT NOT NULL REFERENCES sessions(id),
    person_epoch INTEGER NOT NULL,
    case_id TEXT NOT NULL REFERENCES cases(id),
    case_revision INTEGER NOT NULL,
    desk TEXT NOT NULL REFERENCES desks(id),
    desk_organisation TEXT NOT NULL REFERENCES organisations(id),
    action TEXT NOT NULL,
    delegation TEXT REFERENCES delegations(id),
    mandate TEXT REFERENCES mandates(id),
    roster INTEGER REFERENCES case_rosters(id),
    document_digest TEXT NOT NULL,
    secret_digest TEXT NOT NULL UNIQUE,
    state TEXT NOT NULL CHECK (state IN ('issued','consumed','canceled')),
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
    changed_at INTEGER NOT NULL,
    cancel_reason TEXT,
    UNIQUE(actor, request_id)
);
CREATE INDEX handoff_by_case ON handoffs(case_id, state, expires_at);
CREATE INDEX handoff_by_session ON handoffs(session_id, state, expires_at);
CREATE INDEX handoff_by_delegation ON handoffs(delegation, state, expires_at);
CREATE INDEX handoff_by_desk ON handoffs(desk, state, expires_at);
CREATE TABLE receipts (
    sequence INTEGER PRIMARY KEY,
    handoff TEXT NOT NULL UNIQUE REFERENCES handoffs(id),
    confirmation_id TEXT NOT NULL,
    confirmation_digest TEXT NOT NULL,
    actor TEXT NOT NULL REFERENCES people(id),
    actor_organisation TEXT NOT NULL REFERENCES organisations(id),
    clerk TEXT NOT NULL REFERENCES people(id),
    desk TEXT NOT NULL REFERENCES desks(id),
    desk_organisation TEXT NOT NULL REFERENCES organisations(id),
    enterprise TEXT NOT NULL REFERENCES organisations(id),
    case_id TEXT NOT NULL REFERENCES cases(id),
    accepted_revision INTEGER NOT NULL,
    resulting_revision INTEGER NOT NULL,
    prior_phase TEXT NOT NULL,
    resulting_phase TEXT NOT NULL,
    action TEXT NOT NULL,
    document_digest TEXT NOT NULL,
    delegation TEXT REFERENCES delegations(id),
    mandate TEXT REFERENCES mandates(id),
    roster INTEGER REFERENCES case_rosters(id),
    audiences TEXT NOT NULL DEFAULT '[]',
    received_at INTEGER NOT NULL,
    UNIQUE(desk, confirmation_id),
    UNIQUE(case_id, resulting_revision)
);
CREATE TABLE receipt_audiences (
    receipt_sequence INTEGER NOT NULL REFERENCES receipts(sequence),
    organisation TEXT NOT NULL REFERENCES organisations(id),
    PRIMARY KEY(receipt_sequence, organisation)
) WITHOUT ROWID;
CREATE INDEX receipt_audiences_by_organisation ON receipt_audiences(organisation, receipt_sequence);
CREATE INDEX receipts_by_enterprise ON receipts(enterprise, sequence);
CREATE INDEX receipts_by_actor ON receipts(actor, sequence);
CREATE INDEX receipts_by_desk_org ON receipts(desk_organisation, sequence);
CREATE INDEX receipts_by_case ON receipts(case_id, sequence);
CREATE TABLE audit (
    sequence INTEGER PRIMARY KEY,
    occurred_at INTEGER NOT NULL,
    actor TEXT NOT NULL,
    case_id TEXT REFERENCES cases(id),
    event TEXT NOT NULL,
    subject TEXT NOT NULL,
    audience TEXT NOT NULL,
    payload TEXT NOT NULL,
    previous_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL UNIQUE
);
CREATE INDEX audit_by_case ON audit(case_id, sequence);
CREATE TABLE audit_audience (
    audit_sequence INTEGER NOT NULL REFERENCES audit(sequence),
    organisation TEXT NOT NULL REFERENCES organisations(id),
    PRIMARY KEY(organisation, audit_sequence)
) WITHOUT ROWID;
CREATE TRIGGER receipts_no_update BEFORE UPDATE ON receipts
BEGIN SELECT RAISE(ABORT, 'receipt is immutable'); END;
CREATE TRIGGER receipts_no_delete BEFORE DELETE ON receipts
BEGIN SELECT RAISE(ABORT, 'receipt is immutable'); END;
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
"""


class Database:
    """每个业务操作使用一个连接和明确的读写事务。"""

    def __init__(self, path, *, timeout=3):
        self.path = Path(path).resolve()
        self.timeout = timeout

    def connect(self, *, create=False):
        mode = "rwc" if create else "rw"
        connection = sqlite3.connect(
            f"{self.path.as_uri()}?mode={mode}", uri=True,
            timeout=self.timeout, isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA trusted_schema = OFF")
        return connection

    def initialize(self):
        connection = self.connect(create=True)
        try:
            connection.execute("PRAGMA journal_mode = WAL")
            # executescript 在版本检查前单独完成，避免隐式提交已取得的锁。
            connection.execute("BEGIN IMMEDIATE")
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, VERSION):
                raise RuntimeError(f"不支持数据库版本 {version}")
            if version == 0:
                statement = ""
                for line in SCHEMA.splitlines():
                    statement += line + "\n"
                    if sqlite3.complete_statement(statement):
                        connection.execute(statement)
                        statement = ""
                connection.execute(f"PRAGMA user_version = {VERSION}")
            connection.commit()
        finally:
            connection.close()

    @contextmanager
    def transaction(self, *, write=False):
        connection = self.connect()
        try:
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version != VERSION:
                raise RuntimeError(f"数据库未初始化或版本不兼容：{version}")
            if not write:
                connection.execute("PRAGMA query_only = ON")
            connection.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield connection
            connection.commit()
        except sqlite3.OperationalError as exc:
            if getattr(exc, "sqlite_errorcode", 0) & 255 in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise Problem("database_busy", "数据库忙，请保留请求标识后重试", 503) from exc
            raise
        finally:
            connection.close()
