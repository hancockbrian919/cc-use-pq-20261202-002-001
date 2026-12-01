"""受理回执的冻结记录、重复确认和隔离查询。"""

from .contracts import ReceiptFilters, conflict, missing

PUBLIC_FIELDS = (
    "sequence", "handoff", "actor", "actor_organisation", "clerk", "desk",
    "desk_organisation", "enterprise", "case_id", "accepted_revision", "resulting_revision",
    "prior_phase", "resulting_phase", "action", "document_digest", "delegation", "received_at",
)


def display(row):
    return {field: row[field] for field in PUBLIC_FIELDS}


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
    row = cx.execute(
        """INSERT INTO receipts (
               handoff, confirmation_id, confirmation_digest, actor, actor_organisation, clerk,
               desk, desk_organisation, enterprise, case_id, accepted_revision, resulting_revision,
               prior_phase, resulting_phase, action, document_digest, delegation, received_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *""",
        (
            ticket["id"], confirmation, command_digest, ticket["actor"], source["organisation"],
            actor.person, ticket["desk"], actor.organisation, case["enterprise"], case["id"],
            ticket["case_revision"], revision, case["phase"], new_phase, ticket["action"],
            ticket["document_digest"], ticket["delegation"], now,
        ),
    ).fetchone()
    return display(row)


def visibility(actor):
    if actor.role in {"controller", "auditor"}:
        return "(enterprise = ? OR desk_organisation = ?)", (actor.organisation, actor.organisation)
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
