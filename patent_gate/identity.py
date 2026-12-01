"""人员登记、口令认证、会话与重新核验。"""

from dataclasses import asdict
import hashlib
import hmac
import secrets

from . import audit
from .contracts import (
    Actor, PERSON_ROLES, choice, conflict, denied, exact_object,
    identifier, label, missing, opaque, password, unauthorized,
)

SESSION_TTL = 3600
PROOF_TTL = 180
ATTEMPT_WINDOW = 600
COOLDOWN = 300
ATTEMPT_LIMIT = 5
ORG_KINDS = frozenset({"enterprise", "agency", "service"})
ROLES_BY_KIND = {
    "enterprise": {"controller", "auditor"},
    "agency": {"controller", "agent", "auditor"},
    "service": {"controller", "clerk", "auditor"},
}
DUMMY_SALT = b"\0" * 16
DUMMY_VERIFIER = b"\0" * 32


def secret_digest(secret):
    return hashlib.sha256(secret.encode("ascii")).hexdigest()


def derive(secret, salt):
    return hashlib.scrypt(secret.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)


def verifier(value):
    salt = secrets.token_bytes(16)
    return salt, derive(password(value), salt)


def organisation(cx, org_id):
    row = cx.execute("SELECT * FROM organisations WHERE id = ?", (org_id,)).fetchone()
    if row is None:
        missing("机构")
    return row


def person(cx, principal):
    return cx.execute(
        """SELECT p.*, o.active AS organisation_active, o.kind
           FROM people p JOIN organisations o ON o.id = p.organisation WHERE p.id = ?""",
        (principal,),
    ).fetchone()


def get_person(cx, principal):
    row = person(cx, principal)
    if row is None:
        missing("人员")
    return row


def add_organisation(cx, now, data):
    exact_object(data, required=("id", "label", "kind"))
    org_id = identifier(data["id"], "机构")
    name = label(data["label"], "机构名称")
    kind = choice(data["kind"], ORG_KINDS, "机构类型")
    if cx.execute("SELECT 1 FROM organisations WHERE id = ?", (org_id,)).fetchone():
        conflict("organisation_exists", "机构已登记")
    cx.execute("INSERT INTO organisations (id, label, kind, created_at) VALUES (?, ?, ?, ?)",
               (org_id, name, kind, now))
    audit.append(cx, now, "registry", "organisation_registered", org_id, audience=(org_id,))
    return {"id": org_id, "label": name, "kind": kind}


def add_person(cx, now, data):
    exact_object(data, required=("id", "organisation", "role", "label", "password"))
    principal = identifier(data["id"], "人员")
    org = organisation(cx, identifier(data["organisation"], "机构"))
    role = choice(data["role"], PERSON_ROLES, "岗位")
    name = label(data["label"], "人员名称")
    if not org["active"] or role not in ROLES_BY_KIND[org["kind"]]:
        denied("当前机构状态或类型无法登记该岗位")
    if person(cx, principal):
        conflict("person_exists", "人员已登记")
    salt, hashed = verifier(data["password"])
    cx.execute(
        """INSERT INTO people (id, organisation, label, role, salt, verifier, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (principal, org["id"], name, role, salt, hashed, now),
    )
    audit.append(cx, now, "registry", "person_registered", principal,
                 audience=(org["id"],), payload={"role": role})
    return {"id": principal, "organisation": org["id"], "role": role, "label": name}


def invalidate(cx, now, principal):
    cx.execute("UPDATE people SET epoch = epoch + 1, updated_at = ? WHERE id = ?", (now, principal))
    cx.execute("UPDATE sessions SET revoked_at = ? WHERE person = ? AND revoked_at IS NULL",
               (now, principal))


def set_person_active(cx, now, principal, active):
    row = get_person(cx, identifier(principal, "人员"))
    if type(active) is not bool:
        conflict("invalid_status", "人员状态不合法")
    if active and not row["organisation_active"]:
        denied("所属机构已停用")
    if bool(row["active"]) == active:
        return {"id": principal, "active": active, "changed": False}
    cx.execute("UPDATE people SET active = ? WHERE id = ?", (active, principal))
    invalidate(cx, now, principal)
    audit.append(cx, now, "registry", "person_enabled" if active else "person_disabled",
                 principal, audience=(row["organisation"],))
    return {"id": principal, "active": active, "changed": True}


def set_organisation_active(cx, now, org_id, active):
    row = organisation(cx, identifier(org_id, "机构"))
    if type(active) is not bool:
        conflict("invalid_status", "机构状态不合法")
    if bool(row["active"]) == active:
        return {"id": org_id, "active": active, "changed": False}
    cx.execute("UPDATE organisations SET active = ? WHERE id = ?", (active, org_id))
    for child in cx.execute("SELECT id FROM people WHERE organisation = ? ORDER BY id", (org_id,)):
        invalidate(cx, now, child["id"])
    audit.append(cx, now, "registry", "organisation_enabled" if active else "organisation_disabled",
                 org_id, audience=(org_id,))
    return {"id": org_id, "active": active, "changed": True}


def reset_password(cx, now, principal, value):
    row = get_person(cx, identifier(principal, "人员"))
    salt, hashed = verifier(value)
    cx.execute("UPDATE people SET salt = ?, verifier = ? WHERE id = ?", (salt, hashed, principal))
    cx.execute("DELETE FROM signin_attempts WHERE principal = ?", (principal,))
    invalidate(cx, now, principal)
    audit.append(cx, now, "registry", "password_reset", principal, audience=(row["organisation"],))
    return {"id": principal, "reset_at": now}


def proof_matches(row, value):
    salt = row["salt"] if row else DUMMY_SALT
    expected = row["verifier"] if row else DUMMY_VERIFIER
    matched = hmac.compare_digest(derive(value, salt), expected)
    return bool(row and matched and row["active"] and row["organisation_active"])


def attempts(cx, principal, now):
    row = cx.execute("SELECT * FROM signin_attempts WHERE principal = ?", (principal,)).fetchone()
    if row and row["cooldown_until"] > now:
        return row, True
    if row and (row["cooldown_until"] or row["started_at"] + ATTEMPT_WINDOW <= now):
        return None, False
    return row, False


def failure(cx, principal, now, previous):
    count = previous["failures"] + 1 if previous else 1
    start = previous["started_at"] if previous else now
    until = now + COOLDOWN if count >= ATTEMPT_LIMIT else 0
    cx.execute(
        """INSERT INTO signin_attempts VALUES (?, ?, ?, ?)
           ON CONFLICT(principal) DO UPDATE SET started_at = excluded.started_at,
           failures = excluded.failures, cooldown_until = excluded.cooldown_until""",
        (principal, start, count, until),
    )


def authenticate_password(cx, now, principal, value):
    """返回失败状态以便调用者先提交计数，再向客户端返回拒绝。"""
    previous, blocked = attempts(cx, principal, now)
    if blocked:
        return None, "rate_limited"
    row = person(cx, principal)
    if not proof_matches(row, value):
        failure(cx, principal, now, previous)
        return None, "invalid_credentials"
    cx.execute("DELETE FROM signin_attempts WHERE principal = ?", (principal,))
    return row, None


def clean_attempts(cx, now):
    result = cx.execute(
        "DELETE FROM signin_attempts WHERE started_at <= ? AND cooldown_until <= ?",
        (now - ATTEMPT_WINDOW, now),
    )
    return result.rowcount


def signin(cx, now, principal, value):
    principal = identifier(principal, "人员")
    row, error = authenticate_password(cx, now, principal, password(value))
    if error:
        return None, error
    secret = secrets.token_urlsafe(32)
    session_id = f"ses_{secrets.token_hex(16)}"
    expires_at = now + SESSION_TTL
    cx.execute(
        """INSERT INTO sessions (id, person, person_epoch, secret_digest, issued_at, expires_at)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (session_id, principal, row["epoch"], secret_digest(secret), now, expires_at),
    )
    audit.append(cx, now, principal, "signed_in", session_id, audience=(row["organisation"],))
    actor = Actor(principal, row["organisation"], row["role"], session_id)
    return asdict(actor) | {"session_token": secret, "expires_at": expires_at}, None


def session_state(cx, session_id):
    return cx.execute(
        """SELECT s.*, p.organisation, p.role, p.active, p.epoch,
                  o.active AS organisation_active
           FROM sessions s JOIN people p ON p.id = s.person
           JOIN organisations o ON o.id = p.organisation WHERE s.id = ?""",
        (session_id,),
    ).fetchone()


def session_valid(row, now):
    return bool(row and row["active"] and row["organisation_active"]
                and row["person_epoch"] == row["epoch"] and row["revoked_at"] is None
                and row["issued_at"] <= now < row["expires_at"])


def resolve(cx, now, token):
    if not opaque(token):
        unauthorized()
    entry = cx.execute("SELECT id FROM sessions WHERE secret_digest = ?", (secret_digest(token),)).fetchone()
    row = session_state(cx, entry["id"]) if entry else None
    if not session_valid(row, now):
        unauthorized()
    return Actor(row["person"], row["organisation"], row["role"], row["id"])


def require_recent_proof(cx, actor, now):
    row = session_state(cx, actor.session)
    proof = row["last_proof_at"]
    if proof is None or not 0 <= now - proof < PROOF_TTL:
        denied("此操作需要先重新核验口令")
    return row


def recheck(cx, now, actor, value):
    row, error = authenticate_password(cx, now, actor.person, password(value))
    if error:
        return None, error
    cx.execute("UPDATE sessions SET last_proof_at = ? WHERE id = ?", (now, actor.session))
    audit.append(cx, now, actor.person, "identity_rechecked", actor.session,
                 audience=(row["organisation"],))
    return {"verified_at": now, "valid_until": now + PROOF_TTL}, None


def signout(cx, now, actor):
    cx.execute("UPDATE sessions SET revoked_at = ? WHERE id = ?", (now, actor.session))
    audit.append(cx, now, actor.person, "signed_out", actor.session, audience=(actor.organisation,))
    return {"signed_out_at": now}


def session_item(cx, now, actor, data):
    exact_object(data, required=("id",))
    own = identifier(data["id"], "会话")
    row = session_state(cx, own)
    if row is None or row["person"] != actor.person:
        missing("会话")
    return row


def browser_sessions(cx, now, actor, query):
    exact_object(query)
    rows = cx.execute(
        """SELECT id, issued_at, expires_at, last_proof_at FROM sessions
           WHERE person = ? AND person_epoch = ? AND issued_at <= ? AND expires_at > ?
           AND revoked_at IS NULL ORDER BY issued_at DESC, id LIMIT 101""",
        (actor.person, get_person(cx, actor.person)["epoch"], now, now),
    ).fetchall()
    result = [dict(row) | {"current": row["id"] == actor.session} for row in rows[:100]]
    return {"items": result, "truncated": len(rows) > 100}


def retire_session(cx, now, actor, data):
    require_recent_proof(cx, actor, now)
    row = session_item(cx, now, actor, data)
    if row["id"] == actor.session:
        return signout(cx, now, actor)
    if row["revoked_at"] is not None:
        return {"revoked_at": row["revoked_at"]}
    cx.execute("UPDATE sessions SET revoked_at = ? WHERE id = ?", (now, row["id"]))
    audit.append(cx, now, actor.person, "session_retired", row["id"], audience=(actor.organisation,))
    return {"revoked_at": now}


def change_password(cx, now, actor, data):
    exact_object(data, required=("current_password", "new_password"))
    old = password(data["current_password"])
    new = password(data["new_password"])
    if hmac.compare_digest(old.encode("utf-8"), new.encode("utf-8")):
        conflict("password_unchanged", "新口令应与现有口令不同")
    row, error = authenticate_password(cx, now, actor.person, old)
    if error:
        return None, error
    salt, hashed = verifier(new)
    cx.execute(
        "UPDATE people SET salt = ?, verifier = ? WHERE id = ?",
        (salt, hashed, actor.person),
    )
    invalidate(cx, now, actor.person)
    audit.append(cx, now, actor.person, "password_changed", actor.person,
                 audience=(row["organisation"],))
    return {"changed_at": now, "reauthenticate": True}, None
