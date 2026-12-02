"""受理回执的冻结记录、重复确认和隔离查询。"""

import json

from .contracts import ReceiptFilters, conflict, missing

PUBLIC_FIELDS = (
    "sequence", "handoff", "actor", "actor_organisation", "clerk", "desk",
    "desk_organisation", "enterprise", "case_id", "accepted_revision", "resulting_revision",
    "prior_phase", "resulting_phase", "action", "document_digest", "delegation", "mandate",
    "roster", "received_at",
)


def display(row):
    result = {field: row[field] for field in PUBLIC_FIELDS}
    result["audiences"] = json.loads(row["audiences"])
    return result


def previous_confirmation(cx, desk, confirmation_id, command_digest, actor):
    row = cx.execute(
        "SELECT * FROM receipts WHERE desk = ? AND confirmation_id = ?",
        (desk, confirmation_id),
    ).fetchone()
    if row is None:
        return None
    if row["confirmation_digest"] != command_digest or row["clerk"] != actor.person:
        conflict("confirmation_conflict", "确认编号已用于其他请求")
    return row


def record(cx, now, actor, source, ticket, case, revision, new_phase, confirmation, command_digest):
    if ticket["roster"] is not None:
        from . import rosters
        audiences = set(rosters.member_shares(cx, ticket["roster"]))
    else:
        audiences = {case["enterprise"]}
    # 签发方机构与受理窗口机构的负责人/审计员按机构边界保留回执。
    audiences.update((source["organisation"], actor.organisation))
    audiences = sorted(audiences)
    row = cx.execute(
        """INSERT INTO receipts (
               handoff, confirmation_id, confirmation_digest, actor, actor_organisation, clerk,
               desk, desk_organisation, enterprise, case_id, accepted_revision, resulting_revision,
               prior_phase, resulting_phase, action, document_digest, delegation, mandate, roster,
               audiences, received_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *""",
        (
            ticket["id"], confirmation, command_digest, ticket["actor"], source["organisation"],
            actor.person, ticket["desk"], actor.organisation, case["enterprise"], case["id"],
            ticket["case_revision"], revision, case["phase"], new_phase, ticket["action"],
            ticket["document_digest"], ticket["delegation"], ticket["mandate"], ticket["roster"],
            json.dumps(audiences, sort_keys=True, separators=(",", ":")), now,
        ),
    ).fetchone()
    cx.executemany(
        "INSERT INTO receipt_audiences (receipt_sequence, organisation) VALUES (?, ?)",
        ((row["sequence"], org) for org in audiences),
    )
    return display(row)


def visibility(actor):
    """机构按回执冻结的参与范围查看；代理员和经办人只能查看本人形成的回执。"""
    if actor.role in {"controller", "auditor"}:
        return (
            """EXISTS (SELECT 1 FROM receipt_audiences v
                      WHERE v.receipt_sequence = receipts.sequence AND v.organisation = ?)""",
            (actor.organisation,),
        )
    if actor.role == "agent":
        return "actor = ?", (actor.person,)
    return "clerk = ?", (actor.person,)


def get(cx, actor, sequence):
    condition, parameters = visibility(actor)
    row = cx.execute(
        f"SELECT * FROM receipts WHERE sequence = ? AND {condition}", (sequence, *parameters),
    ).fetchone()
    if row is None:
        missing("回执")
    return display(row)


def search(cx, actor, data):
    filters = ReceiptFilters.from_mapping(data)
    scope, values = visibility(actor)
    conditions = [scope, "sequence > ?"]
    parameters = [*values, filters.after]
    if filters.action is not None:
        conditions.append("action = ?")
        parameters.append(filters.action)
    if filters.case is not None:
        conditions.append("case_id = ?")
        parameters.append(filters.case)
    where = " AND ".join(conditions)
    rows = cx.execute(
        f"SELECT * FROM receipts WHERE {where} ORDER BY sequence LIMIT ?",
        (*parameters, filters.limit + 1),
    ).fetchall()
    items = [display(row) for row in rows[:filters.limit]]
    return {"items": items, "next_after": items[-1]["sequence"] if len(rows) > filters.limit else None}
