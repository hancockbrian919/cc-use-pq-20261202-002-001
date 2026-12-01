"""分机构查询和全链完整性检查。"""

import json

from .contracts import denied, fingerprint, integer, stable_json

GENESIS = "0" * 64


def event_fields(sequence, now, actor, case, event, subject, audience, payload):
    return {
        "sequence": sequence,
        "occurred_at": now,
        "actor": actor,
        "case_id": case,
        "event": event,
        "subject": subject,
        "audience": sorted(set(audience)),
        "payload": payload,
    }


def append(cx, now, actor, event, subject, *, audience, case=None, payload=None):
    prior = cx.execute("SELECT sequence, event_hash FROM audit ORDER BY sequence DESC LIMIT 1").fetchone()
    sequence = prior["sequence"] + 1 if prior else 1
    previous = prior["event_hash"] if prior else GENESIS
    fields = event_fields(sequence, now, actor, case, event, subject, audience, payload or {})
    event_hash = fingerprint({"previous": previous, "fields": fields})
    cx.execute(
        """INSERT INTO audit VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (sequence, now, actor, case, event, subject, stable_json(fields["audience"]),
         stable_json(fields["payload"]), previous, event_hash),
    )
    cx.executemany(
        "INSERT INTO audit_audience (organisation, audit_sequence) VALUES (?, ?)",
        ((org, sequence) for org in fields["audience"]),
    )
    return sequence


def events(cx, actor, *, after=0, limit=40):
    if actor.role not in {"controller", "auditor"}:
        denied("只有机构负责人或审计员可以查阅机构审计记录")
    after = integer(after, "游标", high=2**63 - 1)
    limit = integer(limit, "页大小", low=1, high=100)
    rows = cx.execute(
        """SELECT a.sequence, a.occurred_at, a.actor, a.case_id, a.event, a.subject, a.payload
           FROM audit_audience v JOIN audit a ON a.sequence = v.audit_sequence
           WHERE v.organisation = ? AND v.audit_sequence > ?
           ORDER BY v.audit_sequence LIMIT ?""",
        (actor.organisation, after, limit + 1),
    ).fetchall()
    items = [dict(row) | {"payload": json.loads(row["payload"])} for row in rows[:limit]]
    return {"items": items, "next_after": items[-1]["sequence"] if len(rows) > limit else None}


def verify(cx):
    """验证离线数据库中的事件序列、哈希关系和组织索引。"""
    wanted = 1
    previous = GENESIS
    for row in cx.execute("SELECT * FROM audit ORDER BY sequence"):
        sequence = row["sequence"]
        audience = [item[0] for item in cx.execute(
            "SELECT organisation FROM audit_audience WHERE audit_sequence = ? ORDER BY organisation",
            (sequence,),
        )]
        try:
            embedded = json.loads(row["audience"])
            payload = json.loads(row["payload"])
        except (ValueError, TypeError):
            return {"valid": False, "first_bad_sequence": sequence, "reason": "invalid_event"}
        if sequence != wanted or previous != row["previous_hash"]:
            return {"valid": False, "first_bad_sequence": wanted, "reason": "broken_chain"}
        if not isinstance(payload, dict) or not isinstance(embedded, list):
            return {"valid": False, "first_bad_sequence": sequence, "reason": "invalid_event"}
        if audience != embedded:
            return {"valid": False, "first_bad_sequence": sequence, "reason": "audience_mismatch"}
        fields = event_fields(
            sequence, row["occurred_at"], row["actor"], row["case_id"], row["event"],
            row["subject"], embedded, payload,
        )
        expected = fingerprint({"previous": previous, "fields": fields})
        if row["event_hash"] != expected:
            return {"valid": False, "first_bad_sequence": sequence, "reason": "digest_mismatch"}
        previous = expected
        wanted += 1
    stray_mapping = cx.execute(
        """SELECT v.audit_sequence FROM audit_audience v LEFT JOIN audit a
           ON a.sequence = v.audit_sequence WHERE a.sequence IS NULL ORDER BY v.audit_sequence LIMIT 1"""
    ).fetchone()
    if stray_mapping:
        return {"valid": False, "first_bad_sequence": stray_mapping[0], "reason": "orphan_audience"}
    return {"valid": True, "count": wanted - 1, "head": previous}
