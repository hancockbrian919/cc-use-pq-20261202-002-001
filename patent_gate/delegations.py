"""企业授予案件代理权，代理员确认后生效。"""

import json

from . import audit, cases, identity, rosters
from .contracts import conflict, denied, end_after, exact_object, identifier, label, missing, scopes, stable_json

MAXIMUM_TTL = 30 * 86_400


def joint_case(cx, case_id):
    return rosters.active_roster(cx, case_id) is not None


def load(cx, delegation_id):
    row = cx.execute(
        """SELECT d.*, c.enterprise, p.organisation AS agency, p.active AS agent_active,
                  p.role AS agent_role, o.active AS agency_active, e.active AS enterprise_active
           FROM delegations d JOIN cases c ON c.id = d.case_id
           JOIN people p ON p.id = d.agent JOIN organisations o ON o.id = p.organisation
           JOIN organisations e ON e.id = c.enterprise WHERE d.id = ?""",
        (delegation_id,),
    ).fetchone()
    if row is None:
        missing("授权")
    return row


def present(row, now):
    state = row["state"]
    if state != "revoked" and now >= row["expires_at"]:
        state = "expired"
    return {
        "id": row["id"], "case_id": row["case_id"], "sponsor": row["sponsor"],
        "agent": row["agent"], "scopes": json.loads(row["scopes"]), "state": state,
        "created_at": row["created_at"], "expires_at": row["expires_at"],
        "accepted_at": row["accepted_at"], "revoked_at": row["revoked_at"],
    }


def offer(cx, now, actor, case_id, data):
    exact_object(data, required=("id", "agent", "scopes", "expires_at"))
    case = cases.get_case(cx, identifier(case_id, "案件"))
    cases.owner(cx, actor, case)
    identity.require_recent_proof(cx, actor, now)
    cases.editable(case, case["revision"])
    if joint_case(cx, case_id):
        conflict("joint_case_requires_mandate", "共同申请案件须使用联合委托，不再受理单家授权")
    delegation_id = identifier(data["id"], "授权")
    recipient = identity.get_person(cx, identifier(data["agent"], "代理员"))
    permitted = scopes(data["scopes"])
    expires_at = end_after(data["expires_at"], now, MAXIMUM_TTL)
    if recipient["role"] != "agent" or not recipient["active"] or not recipient["organisation_active"]:
        denied("指定人员当前无法担任代理员")
    if cx.execute("SELECT 1 FROM delegations WHERE id = ?", (delegation_id,)).fetchone():
        conflict("delegation_exists", "授权编号已登记")
    pending = cx.execute(
        """SELECT * FROM delegations WHERE case_id = ? AND agent = ? AND state IN ('active','offered')""",
        (case_id, recipient["id"]),
    ).fetchone()
    if pending:
        if pending["expires_at"] > now:
            conflict("delegation_overlap", "该代理员已有未终止的案件授权")
        change_to_revoked(cx, now, actor.person, load(cx, pending["id"]), "授权已到期")
    cx.execute(
        """INSERT INTO delegations (id, case_id, sponsor, agent, scopes, state, created_at, expires_at)
           VALUES (?, ?, ?, ?, ?, 'offered', ?, ?)""",
        (delegation_id, case_id, actor.person, recipient["id"], stable_json(permitted), now, expires_at),
    )
    audit.append(
        cx, now, actor.person, "delegation_offered", delegation_id,
        audience=(actor.organisation, recipient["organisation"]), case=case_id,
        payload={"agent": recipient["id"], "scopes": list(permitted), "expires_at": expires_at},
    )
    return present(load(cx, delegation_id), now)


def accept(cx, now, actor, delegation_id):
    row = load(cx, identifier(delegation_id, "授权"))
    if actor.role != "agent" or actor.person != row["agent"]:
        denied("只有指定代理员可以确认授权")
    identity.require_recent_proof(cx, actor, now)
    case = cases.get_case(cx, row["case_id"])
    cases.editable(case, case["revision"])
    if not row["enterprise_active"] or now >= row["expires_at"] or row["state"] == "revoked":
        conflict("delegation_inactive", "授权已经终止")
    if row["state"] == "active":
        return present(row, now)
    cx.execute("UPDATE delegations SET state = 'active', accepted_at = ? WHERE id = ?",
               (now, delegation_id))
    audit.append(cx, now, actor.person, "delegation_accepted", delegation_id, case=row["case_id"],
                 audience=(row["enterprise"], row["agency"]))
    return present(load(cx, delegation_id), now)


def change_to_revoked(cx, now, actor, row, reason):
    cx.execute(
        "UPDATE delegations SET state = 'revoked', revoked_at = ?, revoke_reason = ? WHERE id = ?",
        (now, reason, row["id"]),
    )
    audit.append(cx, now, actor, "delegation_revoked", row["id"], case=row["case_id"],
                 audience=(row["enterprise"], row["agency"]))


def revoke(cx, now, actor, delegation_id, data):
    exact_object(data, required=("reason",))
    row = load(cx, identifier(delegation_id, "授权"))
    cases.owner(cx, actor, cases.get_case(cx, row["case_id"]))
    identity.require_recent_proof(cx, actor, now)
    reason = label(data["reason"], "撤销原因", 240)
    if row["state"] != "revoked":
        change_to_revoked(cx, now, actor.person, row, reason)
    return present(load(cx, delegation_id), now)


def valid(row, now):
    return bool(
        row and row["state"] == "active" and row["accepted_at"] is not None
        and row["accepted_at"] <= now < row["expires_at"]
        and row["enterprise_active"] and row["agency_active"]
        and row["agent_active"] and row["agent_role"] == "agent"
    )


def authorise(cx, now, actor, case, action, delegation_id, *, for_new_issue=True):
    if actor.role == "controller" and actor.organisation == case["enterprise"]:
        if delegation_id is not None:
            conflict("unexpected_delegation", "负责人直接办理不应携带代理授权")
        return None
    if actor.role != "agent" or delegation_id is None:
        denied("需要当前案件的有效代理授权")
    row = load(cx, delegation_id)
    if (row["case_id"] != case["id"] or row["agent"] != actor.person
            or not valid(row, now) or action not in json.loads(row["scopes"])):
        denied("代理授权无效或未覆盖当前办理方式")
    if for_new_issue and joint_case(cx, case["id"]):
        # 名单切换后，旧委托不得用于新签发；已签发凭证仍按原名单规则兑现。
        conflict("delegation_superseded", "共同申请名单生效后，旧委托不得用于新签发")
    return row


def case_visible(cx, now, actor, case):
    if rosters.case_visible_to(cx, case, actor):
        return True
    if actor.role != "agent":
        return False
    row = cx.execute(
        """SELECT id FROM delegations WHERE case_id = ? AND agent = ?
           AND state = 'active' AND expires_at > ?""",
        (case["id"], actor.person, now),
    ).fetchall()
    if any(valid(load(cx, item["id"]), now) for item in row):
        return True
    from . import mandates
    return mandates.case_visible(cx, now, actor, case)


def visible(cx, now, actor, case_id):
    case = cases.get_case(cx, identifier(case_id, "案件"))
    if not case_visible(cx, now, actor, case):
        missing("案件")
    if actor.role == "agent":
        sql = "SELECT id FROM delegations WHERE case_id = ? AND agent = ? ORDER BY created_at, id"
        parameters = (case_id, actor.person)
    else:
        sql = "SELECT id FROM delegations WHERE case_id = ? ORDER BY created_at, id"
        parameters = (case_id,)
    return [present(load(cx, row["id"]), now) for row in cx.execute(sql, parameters)]


def inbox(cx, now, actor, after, limit):
    if actor.role != "agent":
        denied()
    rows = cx.execute(
        """SELECT id FROM delegations
           WHERE agent = ? AND state = 'offered' AND expires_at > ? AND id > ?
           ORDER BY id LIMIT ?""",
        (actor.person, now, after, limit + 1),
    ).fetchall()
    entries = [present(load(cx, row["id"]), now) for row in rows[:limit]]
    return {"items": entries, "next_after": entries[-1]["id"] if len(rows) > limit else None}
