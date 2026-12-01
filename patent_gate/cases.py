"""案件的材料版本、窗口归属和流转状态。"""

from . import audit, identity
from .contracts import (
    PHASES, SERVICE_ACTIONS, choice, conflict, denied, digest, exact_object,
    identifier, integer, label, missing,
)


def get_case(cx, case_id):
    row = cx.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if row is None:
        missing("案件")
    return row


def get_desk(cx, desk_id):
    row = cx.execute(
        """SELECT d.*, o.active AS organisation_active
           FROM desks d JOIN organisations o ON o.id = d.organisation WHERE d.id = ?""",
        (desk_id,),
    ).fetchone()
    if row is None:
        missing("窗口")
    return row


def add_desk(cx, now, data):
    exact_object(data, required=("id", "organisation", "label", "region", "action"))
    desk_id = identifier(data["id"], "窗口")
    org = identity.organisation(cx, identifier(data["organisation"], "机构"))
    region = identifier(data["region"], "受理地区")
    action = choice(data["action"], SERVICE_ACTIONS, "办理方式")
    name = label(data["label"], "窗口名称")
    if org["kind"] != "service" or not org["active"]:
        denied("只有有效的服务机构可以开设窗口")
    if cx.execute("SELECT 1 FROM desks WHERE id = ?", (desk_id,)).fetchone():
        conflict("desk_exists", "窗口已登记")
    cx.execute(
        """INSERT INTO desks (id, organisation, label, region, action, opened_at)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (desk_id, org["id"], name, region, action, now),
    )
    audit.append(cx, now, "registry", "desk_opened", desk_id, audience=(org["id"],),
                 payload={"action": action, "region": region})
    return {"id": desk_id, "organisation": org["id"], "action": action, "region": region}


def set_desk_active(cx, now, desk_id, active):
    current = get_desk(cx, identifier(desk_id, "窗口"))
    if type(active) is not bool:
        conflict("invalid_status", "窗口状态不合法")
    if active and not current["organisation_active"]:
        denied("窗口所属机构已停用")
    if bool(current["active"]) == active:
        return {"id": desk_id, "active": active, "changed": False}
    cx.execute("UPDATE desks SET active = ? WHERE id = ?", (active, desk_id))
    audit.append(cx, now, "registry", "desk_opened_again" if active else "desk_closed",
                 desk_id, audience=(current["organisation"],))
    return {"id": desk_id, "active": active, "changed": True}


def owner(cx, actor, case):
    org = identity.organisation(cx, actor.organisation)
    if org["kind"] != "enterprise" or actor.role != "controller" or case["enterprise"] != actor.organisation:
        denied()


def create_case(cx, now, actor, data):
    exact_object(data, required=("id", "title", "region", "document_digest"))
    org = identity.organisation(cx, actor.organisation)
    if org["kind"] != "enterprise" or actor.role != "controller":
        denied("只有企业负责人可以登记案件")
    case_id = identifier(data["id"], "案件")
    title = label(data["title"], "案件名称")
    region = identifier(data["region"], "受理地区")
    document = digest(data["document_digest"], "材料摘要")
    if cx.execute("SELECT 1 FROM cases WHERE id = ?", (case_id,)).fetchone():
        conflict("case_exists", "案件编号已登记")
    cx.execute(
        """INSERT INTO cases (id, enterprise, title, region, phase, document_digest, opened_at, changed_at)
           VALUES (?, ?, ?, ?, 'draft', ?, ?, ?)""",
        (case_id, actor.organisation, title, region, document, now, now),
    )
    audit.append(cx, now, actor.person, "case_opened", case_id, case=case_id,
                 audience=(actor.organisation,), payload={"revision": 1, "region": region})
    return describe(get_case(cx, case_id))


def describe(row):
    return {
        key: row[key] for key in (
            "id", "enterprise", "title", "region", "phase", "document_digest",
            "revision", "opened_at", "changed_at", "closed_at"
        )
    }


def editable(case, revision):
    if case["closed_at"] is not None or case["phase"] == "referred":
        conflict("case_closed", "案件已结案")
    if case["revision"] != revision:
        conflict("stale_revision", "材料已更新，请使用最新版本")


def revise(cx, now, actor, case_id, data):
    exact_object(data, required=("revision", "document_digest"))
    case = get_case(cx, identifier(case_id, "案件"))
    owner(cx, actor, case)
    revision = integer(data["revision"], "材料版本", low=1, high=2**63 - 1)
    document = digest(data["document_digest"], "材料摘要")
    editable(case, revision)
    if case["document_digest"] == document:
        return describe(case)
    cx.execute("UPDATE cases SET document_digest = ?, revision = revision + 1, changed_at = ? WHERE id = ?",
               (document, now, case_id))
    audit.append(cx, now, actor.person, "material_revised", case_id, case=case_id,
                 audience=(actor.organisation,), payload={"previous_revision": revision, "revision": revision + 1})
    return describe(get_case(cx, case_id))


def close(cx, now, actor, case_id, data):
    exact_object(data, required=("revision",))
    case = get_case(cx, identifier(case_id, "案件"))
    owner(cx, actor, case)
    revision = integer(data["revision"], "材料版本", low=1, high=2**63 - 1)
    editable(case, revision)
    cx.execute("UPDATE cases SET closed_at = ?, changed_at = ?, revision = revision + 1 WHERE id = ?",
               (now, now, case_id))
    audit.append(cx, now, actor.person, "case_closed", case_id, case=case_id,
                 audience=(actor.organisation,), payload={"revision": revision + 1})
    return describe(get_case(cx, case_id))


def target_phase(case, desk):
    if not desk["active"] or not desk["organisation_active"]:
        conflict("desk_closed", "目标窗口已停止办理")
    if desk["region"] != case["region"]:
        conflict("desk_region_mismatch", "目标窗口受理地区不匹配")
    step = PHASES.get(case["phase"])
    if case["closed_at"] is not None or step is None or step[0] != desk["action"]:
        conflict("case_phase_mismatch", "当前案件阶段无法在此窗口办理")
    return step[1]


def advance(cx, now, case, next_phase):
    result = cx.execute(
        """UPDATE cases SET phase = ?, revision = revision + 1, changed_at = ?
           WHERE id = ? AND revision = ? AND phase = ? AND closed_at IS NULL""",
        (next_phase, now, case["id"], case["revision"], case["phase"]),
    )
    if result.rowcount != 1:
        conflict("stale_revision", "案件状态已变更")
    return case["revision"] + 1


def desks_for_region(cx, region):
    identifier(region, "受理地区")
    rows = cx.execute(
        """SELECT d.id, d.label, d.organisation, d.region, d.action FROM desks d
           JOIN organisations o ON o.id = d.organisation
           WHERE d.region = ? AND d.active = 1 AND o.active = 1 ORDER BY d.action, d.id""",
        (region,),
    )
    return [dict(row) for row in rows]
