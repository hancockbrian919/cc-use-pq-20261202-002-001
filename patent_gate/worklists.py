"""工作清单只呈现当前身份仍能办理的案件或可公开受理的窗口。"""

import json

from . import cases, mandates, rosters
from .contracts import PHASES, Problem, choice, denied, exact_object, identifier, integer

STAGES = frozenset((*PHASES, "referred"))


def parameters(query, *, with_phase):
    optional = ("after", "limit", "phase") if with_phase else ("after", "limit")
    exact_object(query, optional=optional)
    after = identifier(query["after"], "游标") if "after" in query else ""
    limit = integer(query.get("limit", 40), "页大小", low=1, high=100)
    phase = choice(query["phase"], STAGES, "案件阶段") if "phase" in query else None
    return after, limit, phase


def window_lookup(cx, case):
    current = PHASES.get(case["phase"])
    if current is None or case["closed_at"] is not None:
        return []
    return [
        desk for desk in cases.desks_for_region(cx, case["region"])
        if desk["action"] == current[0]
    ]


def joint_status(cx, now, case):
    """区分正在征询、已有可用委托和仅原凭证尚可办理等状态。"""
    case_id = case["id"]
    active = rosters.active_roster(cx, case_id)
    pending = rosters.pending_proposal(cx, case_id)
    if active is None and pending is None:
        return None
    block = {"proposal_pending": pending is not None}
    if active is not None:
        block["roster"] = active["id"]
        block["version"] = active["version"]
        block["members"] = [
            {"organisation": row["organisation"], "share": row["share"]}
            for row in rosters.members(cx, active["id"])
        ]
        mandate_rows = cx.execute(
            "SELECT id FROM mandates WHERE roster = ? ORDER BY created_at, id", (active["id"],),
        ).fetchall()
        mandates_present = [mandates.present(cx, mandates.load(cx, row["id"]), now) for row in mandate_rows]
        block["mandates"] = [
            {"id": item["id"], "state": item["state"], "usable": item["usable"],
             "yes_share": item["yes_share"], "approval_share": item["approval_share"],
             "agent": item["agent"], "scopes": item["scopes"]}
            for item in mandates_present
        ]
        if any(item["usable"] for item in mandates_present):
            block["delegation_status"] = "active_mandate"
        elif mandates_present:
            block["delegation_status"] = "soliciting"
        else:
            block["delegation_status"] = "no_mandate"
    else:
        block["delegation_status"] = "roster_pending"
    # 旧名单上的在途凭证是否仍可兑现（未过期、未终止且赞成份额仍足）。
    from . import handoffs
    legacy = cx.execute(
        """SELECT * FROM handoffs WHERE case_id = ? AND state = 'issued' AND expires_at > ?
           ORDER BY id""",
        (case_id, now),
    ).fetchall()
    redeemable = []
    for ticket in legacy:
        try:
            handoffs.live_context(cx, now, ticket)
        except Problem:
            continue
        redeemable.append(ticket["id"])
    block["redeemable_legacy_handoffs"] = redeemable
    if active is not None and redeemable and not any(
        item["usable"] for item in block.get("mandates", [])
    ):
        block["delegation_status"] = "legacy_only"
    return block


def enterprise_cases(cx, now, actor, query):
    if actor.role not in {"controller", "auditor"}:
        denied()
    after, limit, phase = parameters(query, with_phase=True)
    rows = cx.execute(
        """SELECT DISTINCT c.* FROM cases c
           LEFT JOIN case_rosters r ON r.case_id = c.id
           LEFT JOIN case_roster_members m ON m.roster = r.id
           WHERE (c.enterprise = ? OR m.organisation = ?) AND c.id > ?
           ORDER BY c.id LIMIT ?""",
        (actor.organisation, actor.organisation, after, limit + 1),
    ).fetchall()
    if phase is not None:
        rows = [row for row in rows if row["phase"] == phase][:limit + 1]
    entries = []
    for row in rows[:limit]:
        item = cases.describe(row) | {"available_desks": window_lookup(cx, row)}
        item["joint"] = joint_status(cx, now, row)
        entries.append(item)
    return {"items": entries, "next_after": entries[-1]["id"] if len(rows) > limit else None}


def agency_cases(cx, now, actor, query):
    if actor.role != "agent":
        denied()
    after, limit, phase = parameters(query, with_phase=True)
    legacy = cx.execute(
        """SELECT DISTINCT c.*, d.id AS authority_id, d.scopes, d.expires_at AS authority_expires_at,
                  'delegation' AS authority_kind, NULL AS roster
           FROM delegations d JOIN cases c ON c.id = d.case_id
           JOIN organisations e ON e.id = c.enterprise
           WHERE d.agent = ? AND d.state = 'active' AND d.accepted_at <= ? AND d.expires_at > ?
             AND c.id > ? AND e.active = 1 AND c.closed_at IS NULL""",
        (actor.person, now, now, after),
    ).fetchall()
    joint = cx.execute(
        """SELECT DISTINCT c.*, m.id AS authority_id, m.scopes, m.expires_at AS authority_expires_at,
                  'mandate' AS authority_kind, m.roster AS roster
           FROM mandates m JOIN case_rosters r ON r.id = m.roster
           JOIN cases c ON c.id = r.case_id
           WHERE m.agent = ? AND m.state = 'active' AND m.accepted_at IS NOT NULL
             AND m.expires_at > ? AND c.id > ? AND c.closed_at IS NULL""",
        (actor.person, now, after),
    ).fetchall()
    combined = {row["id"]: row for row in legacy}
    for row in joint:
        combined.setdefault(row["id"], row)
    rows = sorted(combined.values(), key=lambda item: item["id"])
    if phase is not None:
        rows = [row for row in rows if row["phase"] == phase]
    entries = []
    for row in rows[:limit]:
        scopes = json.loads(row["scopes"])
        desks = [desk for desk in window_lookup(cx, row) if desk["action"] in scopes]
        usable = True
        if row["authority_kind"] == "mandate":
            mandate = mandates.load(cx, row["authority_id"])
            usable = mandates.tally(cx, mandate)["quorum"]
        item = cases.describe(row) | {
            "authority_kind": row["authority_kind"],
            "delegation": row["authority_id"] if row["authority_kind"] == "delegation" else None,
            "mandate": row["authority_id"] if row["authority_kind"] == "mandate" else None,
            "roster": row["roster"],
            "authority_expires_at": row["authority_expires_at"],
            "authority_usable": usable,
            "available_desks": desks if usable else [],
        }
        entries.append(item)
    return {"items": entries, "next_after": entries[-1]["id"] if len(rows) > limit else None}


def institutional_desks(cx, actor, query):
    if actor.role not in {"controller", "auditor", "clerk"}:
        denied()
    after, limit, _ = parameters(query, with_phase=False)
    rows = cx.execute(
        """SELECT id, label, action, region, active, opened_at FROM desks
           WHERE organisation = ? AND id > ? ORDER BY id LIMIT ?""",
        (actor.organisation, after, limit + 1),
    ).fetchall()
    entries = [dict(row) | {"active": bool(row["active"])} for row in rows[:limit]]
    return {"items": entries, "next_after": entries[-1]["id"] if len(rows) > limit else None}
