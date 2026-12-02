"""案件共同申请名单：版本化的参与企业、份额和委托赞成份额。"""

from . import audit, cases, identity
from .contracts import (
    conflict, denied, exact_object, identifier, integer, missing,
)

ROSTER_LIMIT = 50


def active_roster(cx, case_id):
    return cx.execute(
        "SELECT * FROM case_rosters WHERE case_id = ? AND state = 'active'",
        (case_id,),
    ).fetchone()


def get_roster(cx, case_id, version):
    row = cx.execute(
        "SELECT * FROM case_rosters WHERE case_id = ? AND version = ?",
        (case_id, version),
    ).fetchone()
    if row is None:
        missing("名单版本")
    return row


def pending_proposal(cx, case_id):
    return cx.execute(
        "SELECT * FROM case_rosters WHERE case_id = ? AND state = 'pending' ORDER BY version DESC LIMIT 1",
        (case_id,),
    ).fetchone()


def members(cx, roster_id):
    return cx.execute(
        """SELECT m.organisation, m.share, o.label, o.active AS organisation_active
           FROM case_roster_members m JOIN organisations o ON o.id = m.organisation
           WHERE m.roster = ? ORDER BY m.organisation""",
        (roster_id,),
    ).fetchall()


def member_shares(cx, roster_id):
    return {row["organisation"]: row["share"] for row in members(cx, roster_id)}


def is_member(cx, roster_id, organisation):
    return cx.execute(
        "SELECT 1 FROM case_roster_members WHERE roster = ? AND organisation = ?",
        (roster_id, organisation),
    ).fetchone() is not None


def approvals(cx, roster_id):
    return cx.execute(
        "SELECT organisation, confirmed_by, confirmed_at FROM case_roster_approvals WHERE roster = ?",
        (roster_id,),
    ).fetchall()


def ever_participated(cx, case_id, organisation):
    return cx.execute(
        """SELECT 1 FROM case_roster_members m JOIN case_rosters r ON r.id = m.roster
           WHERE r.case_id = ? AND m.organisation = ? LIMIT 1""",
        (case_id, organisation),
    ).fetchone() is not None


def case_visible_to(cx, case, actor):
    """负责人或审计员：当前或历史参与企业均可查看案件。"""
    if actor.role not in {"controller", "auditor"}:
        return False
    if actor.organisation == case["enterprise"]:
        return True
    return ever_participated(cx, case["id"], actor.organisation)


def host_controller(cx, actor, case):
    org = identity.organisation(cx, actor.organisation)
    if org["kind"] != "enterprise" or actor.role != "controller" or case["enterprise"] != actor.organisation:
        denied("只有主办企业负责人可以发起名单变更")


def require_open(case):
    if case["closed_at"] is not None or case["phase"] == "referred":
        conflict("case_closed", "案件已结案，名单不能再变更")


def parse_members(cx, data):
    exact_object(data, required=("members", "approval_share"))
    entries = data["members"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= ROSTER_LIMIT:
        conflict("invalid_roster", f"参与企业须为 1 至 {ROSTER_LIMIT} 家的数组")
    total = 0
    collected = {}
    for index, item in enumerate(entries, 1):
        if not isinstance(item, dict):
            conflict("invalid_roster", "参与企业项须为对象")
        exact_object(item, required=("organisation", "share"))
        org_id = identifier(item["organisation"], "参与企业")
        share = integer(item["share"], "份额", low=1, high=100)
        org = identity.organisation(cx, org_id)
        if org["kind"] != "enterprise":
            conflict("invalid_roster", "参与方须为企业机构")
        if not org["active"]:
            conflict("invalid_roster", "参与企业当前已暂停服务")
        if org_id in collected:
            conflict("invalid_roster", "参与企业名单存在重复项")
        collected[org_id] = share
        total += share
    if total != 100:
        conflict("invalid_roster", "登记后的份额合计须为 100%")
    approval_share = integer(data["approval_share"], "委托所需赞成份额", low=1, high=100)
    return collected, approval_share


def propose(cx, now, actor, case_id, data):
    case = cases.get_case(cx, identifier(case_id, "案件"))
    host_controller(cx, actor, case)
    identity.require_recent_proof(cx, actor, now)
    require_open(case)
    collected, approval_share = parse_members(cx, data)
    if actor.organisation not in collected:
        conflict("invalid_roster", "主办企业必须保留在参与名单内")
    if pending_proposal(cx, case_id):
        conflict("roster_proposal_pending", "已有正在征询的名单，请先确认或撤回")
    latest = cx.execute(
        "SELECT MAX(version) AS version FROM case_rosters WHERE case_id = ?", (case_id,),
    ).fetchone()
    version = (latest["version"] or 0) + 1
    cursor = cx.execute(
        """INSERT INTO case_rosters (case_id, version, state, approval_share, created_at)
           VALUES (?, ?, 'pending', ?, ?)""",
        (case_id, version, approval_share, now),
    )
    roster_id = cursor.lastrowid
    cx.executemany(
        "INSERT INTO case_roster_members (roster, organisation, share) VALUES (?, ?, ?)",
        ((roster_id, org_id, share) for org_id, share in collected.items()),
    )
    audience = set(collected)
    active = active_roster(cx, case_id)
    if active:
        audience.update(member_shares(cx, active["id"]))
    audit.append(
        cx, now, actor.person, "roster_proposed", str(roster_id), case=case_id,
        audience=tuple(sorted(audience)),
        payload={"version": version, "approval_share": approval_share,
                 "members": [{"organisation": org, "share": share} for org, share in sorted(collected.items())]},
    )
    return present(cx, get_roster(cx, case_id, version), now)


def confirm(cx, now, actor, case_id, version):
    case = cases.get_case(cx, identifier(case_id, "案件"))
    version = integer(version, "名单版本", low=1, high=2**63 - 1)
    proposal = get_roster(cx, case_id, version)
    if proposal["state"] != "pending":
        conflict("roster_not_pending", "该名单版本不在征询中")
    if actor.role != "controller" or not is_member(cx, proposal["id"], actor.organisation):
        denied("只有名单内企业的负责人可以确认名单")
    identity.require_recent_proof(cx, actor, now)
    cx.execute(
        """INSERT INTO case_roster_approvals (roster, organisation, confirmed_by, confirmed_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(roster, organisation) DO UPDATE SET confirmed_by = excluded.confirmed_by,
           confirmed_at = excluded.confirmed_at""",
        (proposal["id"], actor.organisation, actor.person, now),
    )
    roster_id = proposal["id"]
    confirmed = {row["organisation"] for row in approvals(cx, roster_id)}
    wanted = set(member_shares(cx, roster_id))
    audit.append(
        cx, now, actor.person, "roster_confirmation", str(roster_id), case=case_id,
        audience=tuple(sorted(wanted)),
        payload={"version": version, "organisation": actor.organisation,
                 "confirmed": len(confirmed), "required": len(wanted)},
    )
    if confirmed >= wanted and wanted:
        activate(cx, now, case, proposal)
    return present(cx, get_roster(cx, case_id, version), now)


def activate(cx, now, case, proposal):
    roster_id = proposal["id"]
    prior = active_roster(cx, case["id"])
    if prior is not None:
        cx.execute("UPDATE case_rosters SET state = 'superseded' WHERE id = ?", (prior["id"],))
        # 名单切换：旧委托不得用于新签发，但已发凭证保留原效力。
        from . import mandates
        mandates.revoke_for_roster_change(cx, now, prior["id"])
    cx.execute("UPDATE case_rosters SET state = 'active', activated_at = ? WHERE id = ?", (now, roster_id))
    audience = set(member_shares(cx, roster_id))
    if prior is not None:
        audience.update(member_shares(cx, prior["id"]))
    audit.append(
        cx, now, "system", "roster_activated", str(roster_id), case=case["id"],
        audience=tuple(sorted(audience)),
        payload={"version": proposal["version"], "superseded": prior["version"] if prior else None},
    )


def discard(cx, now, actor, case_id, version):
    case = cases.get_case(cx, identifier(case_id, "案件"))
    host_controller(cx, actor, case)
    identity.require_recent_proof(cx, actor, now)
    version = integer(version, "名单版本", low=1, high=2**63 - 1)
    proposal = get_roster(cx, case_id, version)
    if proposal["state"] != "pending":
        conflict("roster_not_pending", "该名单版本不在征询中")
    cx.execute("UPDATE case_rosters SET state = 'discarded' WHERE id = ?", (proposal["id"],))
    audience = set(member_shares(cx, proposal["id"]))
    current = active_roster(cx, case_id)
    if current:
        audience.update(member_shares(cx, current["id"]))
    audit.append(
        cx, now, actor.person, "roster_discarded", str(proposal["id"]), case=case_id,
        audience=tuple(sorted(audience)), payload={"version": version},
    )
    return present(cx, get_roster(cx, case_id, version), now)


def present(cx, row, now):
    roster_id = row["id"]
    confirmed = {item["organisation"] for item in approvals(cx, roster_id)}
    member_rows = members(cx, roster_id)
    return {
        "id": roster_id,
        "version": row["version"],
        "state": row["state"],
        "approval_share": row["approval_share"],
        "created_at": row["created_at"],
        "activated_at": row["activated_at"],
        "members": [
            {"organisation": item["organisation"], "share": item["share"],
             "confirmed": item["organisation"] in confirmed}
            for item in member_rows
        ],
        "confirmed_organisations": sorted(confirmed),
        "required_organisations": [item["organisation"] for item in member_rows],
    }


def listing(cx, now, actor, case_id):
    case = cases.get_case(cx, identifier(case_id, "案件"))
    if not case_visible_to(cx, case, actor):
        missing("案件")
    rows = cx.execute(
        "SELECT * FROM case_rosters WHERE case_id = ? ORDER BY version", (case_id,),
    ).fetchall()
    return [present(cx, row, now) for row in rows]
