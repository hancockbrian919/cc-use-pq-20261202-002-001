"""身份交接凭证的签发、实时有效性和原子兑现。"""

import base64
import hashlib
import hmac
import secrets

from . import audit, cases, delegations, identity, mandates, receipts, rosters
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


def ticket_audience(cx, ticket, case):
    """凭证可见范围按签发时名单冻结；单家案件沿用申请企业。"""
    if ticket["roster"] is not None:
        audience = set(rosters.member_shares(cx, ticket["roster"]))
    else:
        audience = {case["enterprise"]}
    audience.add(identity.get_person(cx, ticket["actor"])["organisation"])
    return tuple(sorted(audience))


def can_access_ticket(cx, actor, ticket, case):
    if ticket["actor"] == actor.person:
        return True
    if actor.role in {"controller", "auditor"}:
        if actor.organisation == case["enterprise"]:
            return True
        if ticket["roster"] is not None and rosters.is_member(cx, ticket["roster"], actor.organisation):
            return True
    return False


def authorise_issue(cx, now, actor, case, action, delegation_id, mandate_id):
    roster = rosters.active_roster(cx, case["id"])
    if roster is None:
        if mandate_id is not None:
            conflict("unexpected_mandate", "单家申请案件不接受联合委托参数")
        return None, delegations.authorise(cx, now, actor, case, action, delegation_id)
    if delegation_id is not None:
        conflict("delegation_superseded", "共同申请案件须使用联合委托，旧委托不得用于新签发")
    if actor.role == "controller":
        if mandate_id is not None:
            conflict("unexpected_mandate", "负责人直接办理不应携带联合委托")
        if actor.organisation != case["enterprise"]:
            denied("共同申请案件只有主办企业负责人可以直接办理，其他参与方请通过联合委托表决")
        return roster, None
    grant = mandates.usable_for(cx, now, actor, case, action,
                                identifier(mandate_id, "联合委托") if mandate_id else None)
    return roster, grant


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
    if ticket["roster"] is None:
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
    if ticket["mandate"] is not None:
        try:
            mandates.check_ticket(cx, now, origin, ticket)
        except Problem as exc:
            if exc.status in {403, 404}:
                conflict("mandate_unavailable", "签发凭证所需的联合委托已失效")
            raise
    else:
        try:
            delegations.authorise(cx, now, origin, case, ticket["action"], ticket["delegation"],
                                  for_new_issue=False)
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
        "mandate": ticket["mandate"], "roster": ticket["roster"],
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
    exact_object(data, required=("request_id", "case_id", "revision", "desk"),
                 optional=("delegation", "mandate"))
    request_id = identifier(data["request_id"], "请求编号")
    case_id = identifier(data["case_id"], "案件")
    revision = integer(data["revision"], "材料版本", low=1, high=2**63 - 1)
    desk_id = identifier(data["desk"], "窗口")
    delegation_id = identifier(data["delegation"], "授权") if "delegation" in data else None
    mandate_id = identifier(data["mandate"], "联合委托") if "mandate" in data else None
    if delegation_id is not None and mandate_id is not None:
        conflict("invalid_authority", "同一凭证只能携带一种代办授权")
    command = fingerprint({
        "case_id": case_id, "revision": revision, "desk": desk_id,
        "delegation": delegation_id, "mandate": mandate_id,
    })
    prior = cx.execute("SELECT * FROM handoffs WHERE actor = ? AND request_id = ?",
                       (actor.person, request_id)).fetchone()
    if prior:
        return replay(cx, now, actor, prior, command, key)
    session = identity.require_recent_proof(cx, actor, now)
    case = cases.get_case(cx, case_id)
    desk = cases.get_desk(cx, desk_id)
    roster, grant = authorise_issue(cx, now, actor, case, desk["action"], delegation_id, mandate_id)
    cases.editable(case, revision)
    cases.target_phase(case, desk)
    bounds = [now + ISSUE_TTL, session["expires_at"]]
    if grant:
        bounds.append(grant["expires_at"])
    expires_at = min(bounds)
    ticket_id = f"hnd_{secrets.token_hex(16)}"
    token = token_for(key, ticket_id)
    roster_id = roster["id"] if roster is not None else None
    cx.execute(
        """INSERT INTO handoffs (
               id, request_id, command_digest, actor, session_id, person_epoch, case_id, case_revision,
               desk, desk_organisation, action, delegation, mandate, roster, document_digest,
               secret_digest, state, issued_at, expires_at, changed_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'issued', ?, ?, ?)""",
        (ticket_id, request_id, command, actor.person, actor.session, session["epoch"], case_id,
         revision, desk_id, desk["organisation"], desk["action"], delegation_id, mandate_id, roster_id,
         case["document_digest"], identity.secret_digest(token), now, expires_at, now),
    )
    audit.append(cx, now, actor.person, "handoff_issued", ticket_id, case=case_id,
                 audience=ticket_audience(cx, by_id(cx, ticket_id), case),
                 payload={"desk": desk_id, "revision": revision, "expires_at": expires_at,
                          "mandate": mandate_id, "roster": roster_id})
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
    if not can_access_ticket(cx, actor, ticket, case):
        missing("交接凭证")
    identity.require_recent_proof(cx, actor, now)
    if ticket["state"] == "consumed":
        conflict("already_consumed", "凭证已兑现")
    if ticket["state"] == "issued":
        cancel(cx, now, ticket, actor.person, "manual", ticket_audience(cx, ticket, case))
    return presentation(cx, now, by_id(cx, ticket_id))


def cancel_for_closure(cx, now, *, org=None, desk=None):
    if (org is None) == (desk is None):
        raise ValueError("必须指定一个暂停范围")
    if org is not None:
        # 暂停范围含窗口机构、签发人机构、主办企业，以及联合名单内的任一参与企业。
        condition = (
            "(d.desk_organisation = ? OR p.organisation = ? OR c.enterprise = ? "
            "OR EXISTS (SELECT 1 FROM case_roster_members m WHERE m.roster = d.roster "
            "AND m.organisation = ?))"
        )
        arguments = (org, org, org, org)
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
        case = cases.get_case(cx, ticket["case_id"])
        cancel(cx, now, ticket, "registry", reason, ticket_audience(cx, ticket, case))
    return len(rows)


def view(cx, now, actor, ticket_id):
    ticket = by_id(cx, identifier(ticket_id, "凭证"))
    case = cases.get_case(cx, ticket["case_id"])
    if not can_access_ticket(cx, actor, ticket, case):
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
    receipt = receipts.record(cx, now, actor, source, ticket, case, revision, next_phase,
                              confirmation, command_digest)
    audit.append(
        cx, now, actor.person, "handoff_received", ticket["id"], case=case["id"],
        audience=ticket_audience(cx, ticket, case),
        payload={"sequence": receipt["sequence"], "desk": desk_id,
                 "prior_phase": case["phase"], "resulting_phase": next_phase, "revision": revision},
    )
    return receipt
