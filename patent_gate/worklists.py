"""工作清单只呈现当前身份仍能办理的案件或可公开受理的窗口。"""

import json

from . import cases
from .contracts import PHASES, choice, denied, exact_object, identifier, integer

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


def enterprise_cases(cx, actor, query):
    if actor.role not in {"controller", "auditor"}:
        denied()
    after, limit, phase = parameters(query, with_phase=True)
    args = [actor.organisation, after]
    criteria = ["c.enterprise = ?", "c.id > ?"]
    if phase is not None:
        criteria.append("c.phase = ?")
        args.append(phase)
    where = " AND ".join(criteria)
    rows = cx.execute(
        f"""SELECT c.* FROM cases c WHERE {where}
            ORDER BY c.id LIMIT ?""",
        (*args, limit + 1),
    ).fetchall()
    entries = [cases.describe(row) | {"available_desks": window_lookup(cx, row)} for row in rows[:limit]]
    return {"items": entries, "next_after": entries[-1]["id"] if len(rows) > limit else None}


def agency_cases(cx, now, actor, query):
    if actor.role != "agent":
        denied()
    after, limit, phase = parameters(query, with_phase=True)
    args = [actor.person, now, now, after]
    criteria = [
        "d.agent = ?", "d.state = 'active'", "d.accepted_at <= ?", "d.expires_at > ?",
        "c.id > ?", "e.active = 1", "c.closed_at IS NULL",
    ]
    if phase is not None:
        criteria.append("c.phase = ?")
        args.append(phase)
    where = " AND ".join(criteria)
    rows = cx.execute(
        f"""SELECT c.*, d.id AS delegation_id, d.scopes, d.expires_at AS authority_expires_at
            FROM delegations d JOIN cases c ON c.id = d.case_id
            JOIN organisations e ON e.id = c.enterprise
            WHERE {where} ORDER BY c.id LIMIT ?""",
        (*args, limit + 1),
    ).fetchall()
    entries = []
    for row in rows[:limit]:
        scopes = json.loads(row["scopes"])
        desks = [desk for desk in window_lookup(cx, row) if desk["action"] in scopes]
        entries.append(cases.describe(row) | {
            "delegation": row["delegation_id"],
            "authority_expires_at": row["authority_expires_at"],
            "available_desks": desks,
        })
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
