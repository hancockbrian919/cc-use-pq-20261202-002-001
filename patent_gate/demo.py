"""在临时目录内演示合成设计专利案件的跨窗口交接。"""

import hashlib
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory

from .contracts import Problem
from .service import Service
from .storage import Database


def local_fixture():
    factories = {
        "sample-factory": ("新轮样品厂", "enterprise"),
        "sample-agency": ("样式事务所", "agency"),
        "sample-center": ("模拟预审中心", "service"),
        "sample-court": ("模拟审务站", "service"),
    }
    participants = (
        ("factory-owner", "sample-factory", "样品厂负责人", "controller"),
        ("agency-agent", "sample-agency", "受托代理员", "agent"),
        ("center-clerk", "sample-center", "快维中心经办人", "clerk"),
        ("court-clerk", "sample-court", "审务站经办人", "clerk"),
        ("factory-audit", "sample-factory", "样品厂审计员", "auditor"),
    )
    windows = (
        ("file-window", "sample-center", "预审窗口", "precheck"),
        ("mediation-window", "sample-center", "调解窗口", "mediation"),
        ("court-window", "sample-court", "审务转交窗口", "court_referral"),
    )
    passwords = {person[0]: secrets.token_urlsafe(24) for person in participants}
    return {
        "version": 1,
        "organisations": [
            {"id": key, "label": name, "kind": kind} for key, (name, kind) in factories.items()
        ],
        "people": [
            {"id": person, "organisation": org, "label": name, "role": role,
             "password": passwords[person]}
            for person, org, name, role in participants
        ],
        "desks": [
            {"id": desk, "organisation": org, "label": name, "region": "sample-county",
             "action": action}
            for desk, org, name, action in windows
        ],
    }, passwords


def verified(service, principal, password):
    session = service.signin({"person": principal, "password": password})
    token = session["session_token"]
    service.recheck(token, {"password": password})
    return token


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run_scenario(service, passwords):
    owner = verified(service, "factory-owner", passwords["factory-owner"])
    agent = verified(service, "agency-agent", passwords["agency-agent"])
    center = verified(service, "center-clerk", passwords["center-clerk"])
    court = verified(service, "court-clerk", passwords["court-clerk"])
    auditor = service.signin({
        "person": "factory-audit", "password": passwords["factory-audit"],
    })["session_token"]
    case = service.open_case(owner, {
        "id": "design-sample", "title": "合成车架外观图样", "region": "sample-county",
        "document_digest": hashlib.sha256("车架草图一".encode()).hexdigest(),
    })
    grant = service.offer_delegation(owner, case["id"], {
        "id": "design-mandate", "agent": "agency-agent",
        "scopes": ["precheck", "mediation", "court_referral"], "expires_at": service.now() + 900,
    })
    service.accept_delegation(agent, grant["id"], {})
    outcomes = []
    stages = (
        ("file-window", center, "accepted"),
        ("mediation-window", center, "mediated"),
        ("court-window", court, "referred"),
    )
    for index, (desk, clerk, phase) in enumerate(stages, 1):
        ticket = service.issue(agent, {
            "request_id": f"submit-{index}", "case_id": case["id"], "revision": case["revision"],
            "desk": desk, "delegation": grant["id"],
        })
        confirmation = {"confirmation_id": f"confirm-{index}", "handoff_token": ticket["handoff_token"]}
        receipt = service.redeem(clerk, desk, confirmation)
        require(receipt == service.redeem(clerk, desk, confirmation), "重试返回了不同回执")
        require(receipt["resulting_phase"] == phase, "办件阶段未正确推进")
        case = service.look_up_case(owner, case["id"], {})
        require(case["revision"] == receipt["resulting_revision"], "回执和案件版本不一致")
        outcomes.append(receipt)
    service.revoke_delegation(owner, grant["id"], {"reason": "模拟案件已交接"})
    try:
        service.look_up_case(agent, case["id"], {})
    except Problem as exc:
        if exc.status != 404:
            raise
    else:
        raise RuntimeError("撤权后仍能查询当前案件")
    company_receipts = service.receipt_index(auditor, {"case": case["id"]})["items"]
    historical_receipts = service.receipt_index(agent, {"case": case["id"]})["items"]
    chain = service.inspect()["audit"]
    require(company_receipts == outcomes, "企业审计员未取得完整回执")
    require(historical_receipts == outcomes, "撤销授权后经办历史未保留")
    require(chain["valid"], "审计链完整性检查失败")
    return {
        "case": case, "receipts": outcomes, "delegation_state": "revoked",
        "registry_audit": chain,
    }


def run():
    """演示所需数据库和身份材料仅在本次临时目录内产生。"""
    with TemporaryDirectory(prefix="patent-gate-") as directory:
        database = Database(Path(directory) / "demo.sqlite3")
        database.initialize()
        service = Service(database, secrets.token_bytes(32))
        roster, passwords = local_fixture()
        service.roster(roster)
        return run_scenario(service, passwords)
