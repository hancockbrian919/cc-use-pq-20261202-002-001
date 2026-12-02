"""共同申请案件的联合委托：按机构份额表决，代理员接受后满足赞成份额才可使用。"""

import json

from . import audit, cases, identity, rosters
from .contracts import (
    conflict, denied, end_after, exact_object, identifier, missing, scopes, stable_json,
)

MAXIMUM_TTL = 30 * 86_400


def load(cx, mandate_id):
    row = cx.execute(
        """SELECT m.*, r.case_id, r.version AS roster_version, r.state AS roster_state,
                  r.approval_share, c.enterprise, p.organisation AS agency,
                  p.active AS agent_active, p.role AS agent_role, o.active AS agency_active
           FROM mandates m JOIN case_rosters r ON r.id = m.roster
           JOIN cases c ON c.id = r.case_id
           JOIN people p ON p.id = m.agent JOIN organisations o ON o.id = p.organisation
           WHERE m.id = ?""",
        (mandate_id,),
    ).fetchone()
    if row is None:
        missing("联合委托")
    return row


def consent_rows(cx, mandate_id):
    return cx.execute(
        """SELECT mc.*, o.active AS organisation_active
           FROM mandate_consents mc JOIN organisations o ON o.id = mc.organisation
           WHERE mc.mandate = ? ORDER BY mc.organisation""",
        (mandate_id,),
    ).fetchall()


def tally(cx, mandate):
    """在委托登记的原名单上核算未撤回赞成份额。退出企业的份额不补算到他人票上。"""
    shares = rosters.member_shares(cx, mandate["roster"])
    confirmed = {}
    withdrawn = set()
    for row in consent_rows(cx, mandate["id"]):
        if row["state"] == "confirmed":
            confirmed[row["organisation"]] = row
        else:
            withdrawn.add(row["organisation"])
    yes_share = sum(shares[org] for org in confirmed if org in shares)
    return {
        "approval_share": mandate["approval_share"],
        "yes_share": yes_share,
        "confirmed": sorted(confirmed),
        "withdrawn": sorted(withdrawn),
        "quorum": yes_share >= mandate["approval_share"],
    }


def present(cx, row, now):
    state = row["state"]
    if state != "revoked" and now >= row["expires_at"]:
        state = "expired"
    result = tally(cx, row)
    return {
        "id": row["id"], "case_id": row["case_id"], "roster": row["roster"],
        "roster_version": row["roster_version"], "roster_state": row["roster_state"],
        "sponsor": row["sponsor"], "agent": row["agent"],
        "scopes": json.loads(row["scopes"]), "state": state,
        "agent_accepted": row["accepted_at"] is not None,
        "created_at": row["created_at"], "expires_at": row["expires_at"],
        "accepted_at": row["accepted_at"], "revoked_at": row["revoked_at"],
        "revoke_reason": row["revoke_reason"],
        "approval_share": result["approval_share"], "yes_share": result["yes_share"],
        "confirmed_organisations": result["confirmed"],
        "withdrawn_organisations": result["withdrawn"],
        "quorum_met": result["quorum"],
        "usable": state == "active" and result["quorum"],
    }


def require_member_controller(cx, actor, roster_id):
    if actor.role != "controller" or not rosters.is_member(cx, roster_id, actor.organisation):
        denied("只有参与企业的负责人可以代表本企业表态")


def offer(cx, now, actor, case_id, data):
    exact_object(data, required=("id", "agent", "scopes", "expires_at"))
    case = cases.get_case(cx, identifier(case_id, "案件"))
    rosters.host_controller(cx, actor, case)
    identity.require_recent_proof(cx, actor, now)
    cases.editable(case, case["revision"])
    roster = rosters.active_roster(cx, case_id)
    if roster is None:
        conflict("joint_roster_missing", "案件尚未启用共同申请名单")
    mandate_id = identifier(data["id"], "联合委托")
    recipient = identity.get_person(cx, identifier(data["agent"], "代理员"))
    permitted = scopes(data["scopes"])
    expires_at = end_after(data["expires_at"], now, MAXIMUM_TTL)
    if recipient["role"] != "agent" or not recipient["active"] or not recipient["organisation_active"]:
        denied("指定人员当前无法担任代理员")
    if cx.execute("SELECT 1 FROM mandates WHERE id = ?", (mandate_id,)).fetchone():
        conflict("mandate_exists", "联合委托编号已登记")
    pending = cx.execute(
        "SELECT * FROM mandates WHERE case_id = ? AND agent = ? AND state IN ('active','offered')",
        (case_id, recipient["id"]),
    ).fetchone()
    if pending:
        conflict("mandate_overlap", "该代理员已有未终止的联合委托")
    cx.execute(
        """INSERT INTO mandates (
               id, case_id, roster, sponsor, agent, scopes, state, created_at, expires_at
           ) VALUES (?, ?, ?, ?, ?, ?, 'offered', ?, ?)""",
        (mandate_id, case_id, roster["id"], actor.person, recipient["id"],
         stable_json(permitted), now, expires_at),
    )
    audience = tuple(sorted(set(rosters.member_shares(cx, roster["id"])) | {recipient["organisation"]}))
    audit.append(
        cx, now, actor.person, "mandate_offered", mandate_id, case=case_id, audience=audience,
        payload={"agent": recipient["id"], "scopes": list(permitted), "expires_at": expires_at,
                 "roster": roster["id"], "approval_share": roster["approval_share"]},
    )
    return present(cx, load(cx, mandate_id), now)


def accept(cx, now, actor, mandate_id):
    row = load(cx, identifier(mandate_id, "联合委托"))
    if actor.role != "agent" or actor.person != row["agent"]:
        denied("只有指定代理员可以接受联合委托")
    identity.require_recent_proof(cx, actor, now)
    case = cases.get_case(cx, row["case_id"])
    cases.editable(case, case["revision"])
    if now >= row["expires_at"] or row["state"] == "revoked":
        conflict("mandate_inactive", "联合委托已经终止")
    if row["state"] == "active":
        return present(row, now)
    cx.execute("UPDATE mandates SET state = 'active', accepted_at = ? WHERE id = ?", (now, mandate_id))
    audience = tuple(sorted(set(rosters.member_shares(cx, row["roster"])) | {row["agency"]}))
    audit.append(cx, now, actor.person, "mandate_accepted", mandate_id, case=row["case_id"], audience=audience)
    return present(cx, load(cx, mandate_id), now)


def set_consent(cx, now, actor, mandate_id, *, withdrawn, reason=None):
    row = load(cx, identifier(mandate_id, "联合委托"))
    require_member_controller(cx, actor, row["roster"])
    identity.require_recent_proof(cx, actor, now)
    # 名单切换后委托虽终止用于新签发，但退出企业仍可撤回/恢复对在途原凭证的同意，
    # 因此不按委托当前状态拒绝表态。
    existing = cx.execute(
        "SELECT state FROM mandate_consents WHERE mandate = ? AND organisation = ?",
        (mandate_id, actor.organisation),
    ).fetchone()
    desired = "withdrawn" if withdrawn else "confirmed"
    if existing is None and withdrawn:
        conflict("mandate_consent_absent", "本企业尚未对该联合委托表态，无可撤回的同意")
    if existing and existing["state"] == desired:
        return present(cx, row, now)
    cx.execute(
        """INSERT INTO mandate_consents (mandate, organisation, confirmed_by, state, updated_at)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(mandate, organisation) DO UPDATE SET confirmed_by = excluded.confirmed_by,
           state = excluded.state, updated_at = excluded.updated_at""",
        (mandate_id, actor.organisation, actor.person, desired, now),
    )
    audience = tuple(sorted(set(rosters.member_shares(cx, row["roster"])) | {row["agency"]}))
    audit.append(
        cx, now, actor.person, "mandate_consent_withdrawn" if withdrawn else "mandate_consent_given",
        mandate_id, case=row["case_id"], audience=audience,
        payload={"organisation": actor.organisation, "reason": reason},
    )
    return present(cx, load(cx, mandate_id), now)


def consent(cx, now, actor, mandate_id):
    return set_consent(cx, now, actor, mandate_id, withdrawn=False)


def withdraw(cx, now, actor, mandate_id, data):
    exact_object(data, required=("reason",))
    from .contracts import label
    reason = label(data["reason"], "撤回原因", 240)
    return set_consent(cx, now, actor, mandate_id, withdrawn=True, reason=reason)


def revoke_for_roster_change(cx, now, roster_id):
    rows = cx.execute(
        "SELECT * FROM mandates WHERE roster = ? AND state IN ('offered','active') ORDER BY id",
        (roster_id,),
    ).fetchall()
    for row in rows:
        cx.execute(
            "UPDATE mandates SET state = 'revoked', revoked_at = ?, revoke_reason = ? WHERE id = ?",
            (now, "参与名单已切换", row["id"]),
        )
        audience = set(rosters.member_shares(cx, roster_id))
        audience.add(_agency(cx, row))
        audit.append(cx, now, "system", "mandate_revoked", row["id"], case=row["case_id"],
                     audience=tuple(sorted(audience)), payload={"reason": "参与名单已切换"})
    return len(rows)


def _agency(cx, row):
    return cx.execute("SELECT organisation FROM people WHERE id = ?", (row["agent"],)).fetchone()[0]


def usable_for(cx, now, actor, case, action, mandate_id):
    """新签发时的联合委托核验：委托本身须处于有效状态，且赞成份额足额。"""
    row = load(cx, mandate_id)
    if row["case_id"] != case["id"] or row["agent"] != actor.person:
        denied("联合委托与当前案件或代理员不匹配")
    if actor.role != "agent" or row["state"] != "active" or row["accepted_at"] is None:
        denied("需要当前案件已接受的联合委托")
    if not row["accepted_at"] <= now < row["expires_at"]:
        conflict("mandate_expired", "联合委托已到期")
    _check_subject(cx, now, row, actor, action)
    return row


def check_ticket(cx, now, origin, ticket):
    """已签发凭证兑现时的核验：只看原名单快照上的未撤回赞成份额，不看委托当前状态。

    名单切换会终止委托用于新签发，但已发凭证在原有效期和原名单内仍可兑现。
    """
    row = load(cx, ticket["mandate"])
    if row["case_id"] != ticket["case_id"] or row["agent"] != origin.person or origin.role != "agent":
        denied("联合委托与凭证签发身份不匹配")
    if not row["agency_active"] or not row["agent_active"] or row["agent_role"] != "agent":
        denied("代理员身份当前无效")
    if ticket["action"] not in json.loads(row["scopes"]):
        denied("联合委托未覆盖当前办理方式")
    if not tally(cx, row)["quorum"]:
        conflict("mandate_quorum_lost", "原签发名单下未撤回赞成份额已不足")
    return row


def _check_subject(cx, now, row, actor, action):
    if not row["agency_active"] or not row["agent_active"] or row["agent_role"] != "agent":
        denied("代理员身份当前无效")
    if action not in json.loads(row["scopes"]):
        denied("联合委托未覆盖当前办理方式")
    if not tally(cx, row)["quorum"]:
        conflict("mandate_quorum_lost", "联合委托的未撤回赞成份额已不足")


def case_mandates(cx, now, actor, case):
    if actor.role == "agent":
        rows = cx.execute(
            "SELECT id FROM mandates WHERE case_id = ? AND agent = ? ORDER BY created_at, id",
            (case["id"], actor.person),
        ).fetchall()
    else:
        rows = cx.execute(
            "SELECT id FROM mandates WHERE case_id = ? ORDER BY created_at, id", (case["id"],),
        ).fetchall()
    return [present(cx, load(cx, row["id"]), now) for row in rows]


def inbox(cx, now, actor, after, limit):
    if actor.role != "agent":
        denied()
    rows = cx.execute(
        """SELECT id FROM mandates
           WHERE agent = ? AND state = 'offered' AND expires_at > ? AND id > ?
           ORDER BY id LIMIT ?""",
        (actor.person, now, after, limit + 1),
    ).fetchall()
    entries = [present(cx, load(cx, row["id"]), now) for row in rows[:limit]]
    return {"items": entries, "next_after": entries[-1]["id"] if len(rows) > limit else None}


def case_visible(cx, now, actor, case):
    if actor.role != "agent":
        return False
    rows = cx.execute(
        """SELECT m.id FROM mandates m JOIN case_rosters r ON r.id = m.roster
           WHERE r.case_id = ? AND m.agent = ? AND m.state = 'active'
           AND m.accepted_at IS NOT NULL AND m.expires_at > ?""",
        (case["id"], actor.person, now),
    ).fetchall()
    for row in rows:
        mandate = load(cx, row["id"])
        if (mandate["agency_active"] and mandate["agent_active"] and mandate["agent_role"] == "agent"
                and tally(cx, mandate)["quorum"]):
            return True
    return False
