"""身份交接凭证的签发、实时有效性和原子兑现。"""

import base64
import hashlib
import hmac
import secrets

from . import audit, cases, delegations, identity, receipts
from .contracts import (
    Actor, Problem, conflict, denied, exact_object, fingerprint, identifier, integer, missing, opaque,
)

ISSUE_TTL = 600


def token_for(key, ticket_id):
    signature = hmac.digest(key, f"patent-gate/handoff/v1/{ticket_id}".encode("ascii"), "sha256")
    return base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")


def by_id(cx, ticket_id):
    row = cx.execute("SELECT * FROM handoffs WHERE id = ?", (ticket_id,)).fetchone()
    if row is None:
        missing("交接凭证")
    return row


def clerk_for(actor, desk):
    if actor.role != "clerk" or actor.organisation != desk["organisation"]:
        denied("当前人员无权在该窗口确认交接")


def live_context(cx, now, ticket):
    if ticket["state"] != "issued":
        conflict("handoff_unavailable", "交接凭证已终止")
    if not ticket["issued_at"] <= now < ticket["expires_at"]:
        conflict("handoff_expired", "交接凭证已过期")
    source = identity.session_state(cx, ticket["session_id"])
    if not identity.session_valid(source, now) or source["epoch"] != ticket["person_epoch"]:
        conflict("issuer_identity_changed", "签发时的代理身份已失效")
    case = cases.get_case(cx, ticket["case_id"])
    desk = cases.get_desk(cx, ticket["desk"])
    enterprise = identity.organisation(cx, case["enterprise"])
    if not enterprise["active"]:
        conflict("enterprise_unavailable", "申请企业已暂停服务")
    if desk["organisation"] != ticket["desk_organisation"] or desk["action"] != ticket["action"]:
        conflict("desk_changed", "窗口归属或办理方式已变化")
    cases.editable(case, ticket["case_revision"])
    if ticket["document_digest"] != case["document_digest"]:
        conflict("material_mismatch", "材料摘要已变化")
    next_phase = cases.target_phase(case, desk)
    origin = Actor(source["person"], source["organisation"], source["role"], source["id"])
    try:
        delegations.authorise(cx, now, origin, case, ticket["action"], ticket["delegation"])
    except Problem as exc:
        if exc.status in {403, 404}:
            conflict("delegation_unavailable", "签发凭证所需的代理授权已失效")
        raise
    return source, case, next_phase


def presentation(cx, now, ticket):
    state = ticket["state"]
    reason = ticket["cancel_reason"]
    if state == "issued":
        try:
            live_context(cx, now, ticket)
        except Problem as exc:
            if exc.status != 409:
                raise
            state = "expired" if exc.code == "handoff_expired" else "invalid"
            reason = exc.code
    return {
        "id": ticket["id"], "case_id": ticket["case_id"], "revision": ticket["case_revision"],
        "desk": ticket["desk"], "action": ticket["action"], "delegation": ticket["delegation"],
        "state": state, "issued_at": ticket["issued_at"], "expires_at": ticket["expires_at"],
        "reason": reason,
    }


def replay(cx, now, actor, ticket, command_digest, key):
    if ticket["command_digest"] != command_digest:
        conflict("request_conflict", "请求编号已用于其他交接")
    if ticket["session_id"] != actor.session:
        conflict("session_changed", "原会话与本次会话不同，请使用新的请求编号")
    current = presentation(cx, now, ticket)
    if current["state"] == "issued":
        token = token_for(key, ticket["id"])
        if not hmac.compare_digest(identity.secret_digest(token), ticket["secret_digest"]):
            conflict("handoff_key_changed", "签发配置不匹配，请联系登记人员")
        current["handoff_token"] = token
    return current


def issue(cx, now, actor, data, key):
    exact_object(data, required=("request_id", "case_id", "revision", "desk"), optional=("delegation",))
    request_id = identifier(data["request_id"], "请求编号")
    case_id = identifier(data["case_id"], "案件")
    revision = integer(data["revision"], "材料版本", low=1, high=2**63 - 1)
    desk_id = identifier(data["desk"], "窗口")
    delegation_id = identifier(data["delegation"], "授权") if "delegation" in data else None
    command = fingerprint({"case_id": case_id, "revision": revision, "desk": desk_id, "delegation": delegation_id})
    prior = cx.execute("SELECT * FROM handoffs WHERE actor = ? AND request_id = ?",
                       (actor.person, request_id)).fetchone()
    if prior:
        return replay(cx, now, actor, prior, command, key)
    session = identity.require_recent_proof(cx, actor, now)
    case = cases.get_case(cx, case_id)
    desk = cases.get_desk(cx, desk_id)
    grant = delegations.authorise(cx, now, actor, case, desk["action"], delegation_id)
    cases.editable(case, revision)
    cases.target_phase(case, desk)
    bounds = [now + ISSUE_TTL, session["expires_at"]]
    if grant:
        bounds.append(grant["expires_at"])
    expires_at = min(bounds)
    ticket_id = f"hnd_{secrets.token_hex(16)}"
    token = token_for(key, ticket_id)
    cx.execute(
        """INSERT INTO handoffs (
               id, request_id, command_digest, actor, session_id, person_epoch, case_id, case_revision,
               desk, desk_organisation, action, delegation, document_digest, secret_digest,
               state, issued_at, expires_at, changed_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'issued', ?, ?, ?)""",
        (ticket_id, request_id, command, actor.person, actor.session, session["epoch"], case_id,
         revision, desk_id, desk["organisation"], desk["action"], delegation_id, case["document_digest"],
         identity.secret_digest(token), now, expires_at, now),
    )
    audit.append(cx, now, actor.person, "handoff_issued", ticket_id, case=case_id,
                 audience=(case["enterprise"], actor.organisation),
                 payload={"desk": desk_id, "revision": revision, "expires_at": expires_at})
    return presentation(cx, now, by_id(cx, ticket_id)) | {"handoff_token": token}


def cancel(cx, now, ticket, actor, reason, audience):
    cx.execute(
        "UPDATE handoffs SET state = 'canceled', changed_at = ?, cancel_reason = ? WHERE id = ?",
        (now, reason, ticket["id"]),
    )
    audit.append(cx, now, actor, "handoff_canceled", ticket["id"], case=ticket["case_id"],
                 audience=audience, payload={"reason": reason})


def cancel_owned(cx, now, actor, ticket_id):
    ticket = by_id(cx, identifier(ticket_id, "凭证"))
    case = cases.get_case(cx, ticket["case_id"])
    if actor.person != ticket["actor"] and not (
        actor.role == "controller" and actor.organisation == case["enterprise"]
    ):
        missing("交接凭证")
    identity.require_recent_proof(cx, actor, now)
    if ticket["state"] == "consumed":
        conflict("already_consumed", "凭证已兑现")
    if ticket["state"] == "issued":
        issuer = identity.get_person(cx, ticket["actor"])
        cancel(cx, now, ticket, actor.person, "manual", (issuer["organisation"], case["enterprise"]))
    return presentation(cx, now, by_id(cx, ticket_id))


def cancel_for_closure(cx, now, *, org=None, desk=None):
    if (org is None) == (desk is None):
        raise ValueError("必须指定一个暂停范围")
    if org is not None:
        condition = "(d.desk_organisation = ? OR p.organisation = ? OR c.enterprise = ?)"
        arguments = (org, org, org)
        reason = "organisation_closed"
    else:
        condition = "d.desk = ?"
        arguments = (desk,)
        reason = "desk_closed"
    rows = cx.execute(
        f"""SELECT d.*, c.enterprise, p.organisation AS issuer_org FROM handoffs d
            JOIN cases c ON c.id = d.case_id JOIN people p ON p.id = d.actor
            WHERE d.state = 'issued' AND d.expires_at > ? AND {condition}
            ORDER BY d.id""",
        (now, *arguments),
    ).fetchall()
    for ticket in rows:
        cancel(cx, now, ticket, "registry", reason, (ticket["enterprise"], ticket["issuer_org"]))
    return len(rows)


def view(cx, now, actor, ticket_id):
    ticket = by_id(cx, identifier(ticket_id, "凭证"))
    case = cases.get_case(cx, ticket["case_id"])
    if ticket["actor"] != actor.person and not (
        actor.role in {"controller", "auditor"} and actor.organisation == case["enterprise"]
    ):
        missing("交接凭证")
    return presentation(cx, now, ticket)


def redeem(cx, now, actor, desk_id, data):
    exact_object(data, required=("handoff_token", "confirmation_id"))
    desk_id = identifier(desk_id, "窗口")
    desk = cases.get_desk(cx, desk_id)
    clerk_for(actor, desk)
    confirmation = identifier(data["confirmation_id"], "确认编号")
    token = data["handoff_token"]
    if not opaque(token):
        missing("可受理的交接凭证")
    hashed = identity.secret_digest(token)
    command_digest = hashlib.sha256(f"confirm/v1/{hashed}".encode("ascii")).hexdigest()
    prior = receipts.previous_confirmation(cx, desk_id, confirmation, command_digest, actor)
    if prior:
        return receipts.display(prior)
    identity.require_recent_proof(cx, actor, now)
    ticket = cx.execute("SELECT * FROM handoffs WHERE secret_digest = ? AND desk = ?",
                        (hashed, desk_id)).fetchone()
    if ticket is None:
        missing("可受理的交接凭证")
    source, case, next_phase = live_context(cx, now, ticket)
    revision = cases.advance(cx, now, case, next_phase)
    changed = cx.execute(
        "UPDATE handoffs SET state = 'consumed', changed_at = ? WHERE id = ? AND state = 'issued'",
        (now, ticket["id"]),
    )
    if changed.rowcount != 1:
        conflict("handoff_unavailable", "交接凭证已终止")
    receipt = receipts.record(cx, now, actor, source, ticket, case, revision, next_phase, confirmation, command_digest)
    audit.append(
        cx, now, actor.person, "handoff_received", ticket["id"], case=case["id"],
        audience=(case["enterprise"], source["organisation"], actor.organisation),
        payload={"sequence": receipt["sequence"], "desk": desk_id,
                 "prior_phase": case["phase"], "resulting_phase": next_phase, "revision": revision},
    )
    return receipt
