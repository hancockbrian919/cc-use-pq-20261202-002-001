"""由本机登记员维护可信机构名册和窗口。"""

import os
import stat

from . import audit, cases, handoffs, identity
from .contracts import Problem, exact_object, identifier, integer, parse_json, reject

MANIFEST_LIMIT = 1_048_576
BATCH_LIMIT = 100
GROUPS = ("organisations", "people", "desks")


def manifest(path, *, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            reject("invalid_manifest_file", "输入须为普通文件")
        if private and (info.st_uid != os.getuid() or info.st_mode & 0o077):
            reject("unsafe_manifest_file", "含口令的名册须为当前本机用户独占文件")
        data = stream.read(MANIFEST_LIMIT + 1)
    if len(data) > MANIFEST_LIMIT:
        reject("manifest_too_large", "名册文件超过 1 MiB")
    return parse_json(data)


def import_roster(cx, now, data):
    exact_object(data, required=("version", *GROUPS))
    integer(data["version"], "名册版本", low=1, high=1)
    groups = {}
    for key in GROUPS:
        values = data[key]
        if not isinstance(values, list) or len(values) > BATCH_LIMIT:
            reject("invalid_roster_list", "每类名册字段须为至多 100 项的数组")
        groups[key] = values
    if not any(groups.values()):
        reject("empty_roster", "名册中没有待登记项目")
    add = {
        "organisations": identity.add_organisation,
        "people": identity.add_person,
        "desks": cases.add_desk,
    }
    imported = {}
    for group, values in groups.items():
        entries = []
        for number, item in enumerate(values, 1):
            try:
                entries.append(add[group](cx, now, item))
            except Problem as exc:
                raise Problem(exc.code, f"名册 {group} 第 {number} 项：{exc.message}", exc.status) from exc
        imported[group] = entries
    return imported


def activate(cx, now, resource, id_value, state):
    if resource == "organisation":
        result = identity.set_organisation_active(cx, now, id_value, state)
        scope = {"org": id_value}
    elif resource == "desk":
        result = cases.set_desk_active(cx, now, id_value, state)
        scope = {"desk": id_value}
    elif resource == "person":
        return identity.set_person_active(cx, now, id_value, state)
    else:
        reject("invalid_resource", "登记对象类型不合法")
    if result["changed"] and not state:
        result["canceled_handoffs"] = handoffs.cancel_for_closure(cx, now, **scope)
    return result


def temporary_user_counts(cx, now):
    return {
        "sessions": cx.execute(
            "SELECT count(*) FROM sessions WHERE revoked_at IS NULL AND issued_at <= ? AND expires_at > ?",
            (now, now),
        ).fetchone()[0],
        "cooldowns": cx.execute(
            "SELECT count(*) FROM signin_attempts WHERE cooldown_until > ?", (now,),
        ).fetchone()[0],
        "pending_handoffs": cx.execute(
            "SELECT count(*) FROM handoffs WHERE state = 'issued' AND expires_at > ?", (now,),
        ).fetchone()[0],
    }


def session_history(cx, now, principal, after, limit):
    identity.get_person(cx, identifier(principal, "人员"))
    after = integer(after, "游标", high=2**63 - 1)
    limit = integer(limit, "页大小", low=1, high=100)
    rows = cx.execute(
        """SELECT rowid AS sequence, id, issued_at, expires_at, revoked_at, last_proof_at
           FROM sessions WHERE person = ? AND rowid > ? ORDER BY rowid LIMIT ?""",
        (principal, after, limit + 1),
    ).fetchall()
    public = []
    for row in rows[:limit]:
        if row["revoked_at"] is not None:
            state = "revoked"
        elif not row["issued_at"] <= now < row["expires_at"]:
            state = "inactive"
        else:
            state = "active"
        public.append(dict(row) | {"state": state})
    return {"items": public, "next_after": public[-1]["sequence"] if len(rows) > limit else None}


def health(cx, now):
    counts = temporary_user_counts(cx, now)
    return {"audit": audit.verify(cx), **counts}
