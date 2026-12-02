"""为机构审计交接生成定界、可离线核对的回执包。"""

import hashlib
import hmac

from . import receipts
from .contracts import (
    ReceiptFilters, choice, denied, digest, exact_object, identifier, integer,
    reject, stable_json,
)

BUNDLE_VERSION = 1
BUNDLE_LIMIT = 250
DOMAIN = b"patent-gate/receipt-bundle/v1\0"
EVIDENCE_KINDS = {"precheck", "mediation", "court_referral"}


def signature(key, body):
    serialized = stable_json(body).encode("utf-8")
    return hmac.new(key, DOMAIN + serialized, hashlib.sha256).hexdigest()


def nonempty_range(data):
    start = integer(data["start"], "开始时间")
    end = integer(data["end"], "结束时间")
    if not start < end <= start + 31 * 86_400:
        reject("invalid_time_range", "导出范围须为正且不超过 31 天")
    return start, end


def group_query(actor, data):
    exact_object(data, required=("start", "end"), optional=("case", "action"))
    if actor.role not in {"controller", "auditor"}:
        denied("只有机构负责人或审计员可以导出机构回执")
    start, end = nonempty_range(data)
    filters = ReceiptFilters.from_mapping({key: data[key] for key in ("case", "action") if key in data})
    visibility, parameters = receipts.visibility(actor)
    conditions = [visibility, "received_at >= ?", "received_at < ?"]
    args = [*parameters, start, end]
    if filters.case is not None:
        conditions.append("case_id = ?")
        args.append(filters.case)
    if filters.action is not None:
        conditions.append("action = ?")
        args.append(filters.action)
    return " AND ".join(conditions), args


def export(cx, now, key, actor, data):
    where, parameters = group_query(actor, data)
    rows = cx.execute(
        f"""SELECT * FROM receipts WHERE {where}
            ORDER BY sequence LIMIT ?""",
        (*parameters, BUNDLE_LIMIT + 1),
    ).fetchall()
    if len(rows) > BUNDLE_LIMIT:
        reject("bundle_limit", "回执数量超过单份导出上限，请缩小时间或案件范围", 422)
    result = {
        "version": BUNDLE_VERSION,
        "organisation": actor.organisation,
        "generated_at": now,
        "selection": dict(data),
        "receipts": [receipts.display(row) for row in rows],
    }
    return {"bundle": result, "signature": signature(key, result)}


def verify_sequence(row, last, org, criteria):
    exact_object(row, required=(*receipts.PUBLIC_FIELDS, "audiences"))
    sequence = integer(row["sequence"], "回执编号", low=1, high=2**63 - 1)
    received_at = integer(row["received_at"], "受理时间")
    if org not in row["audiences"]:
        reject("invalid_evidence", "回执不属于包的机构范围")
    if not isinstance(row["audiences"], list) or any(not isinstance(item, str) for item in row["audiences"]):
        reject("invalid_evidence", "回执可见机构列表不合法")
    if not criteria["start"] <= received_at < criteria["end"]:
        reject("invalid_evidence", "回执时间不在包的导出范围内")
    if ("case" in criteria and row["case_id"] != criteria["case"]) or (
        "action" in criteria and row["action"] != criteria["action"]
    ):
        reject("invalid_evidence", "回执不符合包的业务筛选条件")
    if sequence <= last:
        reject("invalid_evidence", "包中的回执顺序无效")
    return sequence


def verify(key, data):
    exact_object(data, required=("bundle", "signature"))
    bundled = data["bundle"]
    exact_object(bundled, required=("version", "organisation", "generated_at", "selection", "receipts"))
    integer(bundled["version"], "回执包版本", low=BUNDLE_VERSION, high=BUNDLE_VERSION)
    org = identifier(bundled["organisation"], "机构")
    integer(bundled["generated_at"], "生成时间")
    selection = bundled["selection"]
    exact_object(selection, required=("start", "end"), optional=("case", "action"))
    nonempty_range(selection)
    if "case" in selection:
        identifier(selection["case"], "案件")
    if "action" in selection:
        choice(selection["action"], EVIDENCE_KINDS, "办理方式")
    entries = bundled["receipts"]
    if not isinstance(entries, list) or len(entries) > BUNDLE_LIMIT:
        reject("invalid_evidence", "回执包条目数超出范围")
    supplied = digest(data["signature"], "回执包签名")
    try:
        expected = signature(key, bundled)
    except (UnicodeError, ValueError, TypeError, RecursionError):
        reject("invalid_evidence", "回执包格式不合法")
    if not hmac.compare_digest(expected, supplied):
        return {"valid": False, "reason": "signature_mismatch"}
    last = 0
    for row in entries:
        last = verify_sequence(row, last, org, selection)
    return {"valid": True, "organisation": org, "receipt_count": len(entries)}
