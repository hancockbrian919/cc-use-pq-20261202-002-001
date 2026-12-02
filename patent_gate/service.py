"""明确业务操作的事务及认证边界。"""

from dataclasses import asdict
import time

from . import (
    audit, cases, delegations, evidence, handoffs, identity, mandates,
    receipts, registry, rosters, worklists,
)
from .contracts import MAX_TIMESTAMP, Problem, exact_object, identifier, integer, missing, reject, unauthorized


def _path_integer(value):
    if not isinstance(value, str) or not value.isdigit():
        reject("invalid_number", "名单版本应为正整数")
    return integer(int(value), "名单版本", low=1, high=2**63 - 1)


class Service:
    """允许 HTTP、本地工具和嵌入式调用共享业务事务。"""

    def __init__(self, database, key, *, clock=time.time):
        if not isinstance(key, bytes) or len(key) != 32:
            raise ValueError("服务需要独立保存的 32 字节签发密钥")
        self.database = database
        self.key = key
        self.clock = clock

    def now(self):
        return integer(int(self.clock()), "服务器时钟", high=MAX_TIMESTAMP)

    @staticmethod
    def unwrap_authentication(result):
        value, error = result
        if error == "rate_limited":
            raise Problem("rate_limited", "身份核验暂时受限，请稍后重试", 429)
        if error is not None:
            unauthorized()
        return value

    def authenticated(self, token, apply, *, write=False):
        with self.database.transaction(write=write) as cx:
            now = self.now()
            actor = identity.resolve(cx, now, token)
            return apply(cx, now, actor)

    def roster(self, data):
        with self.database.transaction(write=True) as cx:
            return registry.import_roster(cx, self.now(), data)

    def activation(self, resource, key, state):
        with self.database.transaction(write=True) as cx:
            return registry.activate(cx, self.now(), resource, key, state)

    def reset(self, principal, value):
        with self.database.transaction(write=True) as cx:
            return identity.reset_password(cx, self.now(), principal, value)

    def cleanup(self):
        with self.database.transaction(write=True) as cx:
            return {"removed_attempt_counters": identity.clean_attempts(cx, self.now())}

    def inspect(self):
        with self.database.transaction() as cx:
            return registry.health(cx, self.now())

    def person_history(self, principal, after, limit):
        with self.database.transaction() as cx:
            return registry.session_history(cx, self.now(), principal, after, limit)

    def signin(self, data):
        exact_object(data, required=("person", "password"))
        with self.database.transaction(write=True) as cx:
            result = identity.signin(cx, self.now(), data["person"], data["password"])
        return self.unwrap_authentication(result)

    def recheck(self, token, data):
        exact_object(data, required=("password",))
        result = self.authenticated(
            token, lambda cx, now, actor: identity.recheck(cx, now, actor, data["password"]), write=True,
        )
        return self.unwrap_authentication(result)

    def signout(self, token, data):
        exact_object(data)
        return self.authenticated(token, identity.signout, write=True)

    def you(self, token, query):
        exact_object(query)

        def operation(cx, now, actor):
            row = identity.session_state(cx, actor.session)
            return asdict(actor) | {
                "expires_at": row["expires_at"], "last_proof_at": row["last_proof_at"],
            }

        return self.authenticated(token, operation)

    def open_case(self, token, data):
        return self.authenticated(
            token, lambda cx, now, actor: cases.create_case(cx, now, actor, data), write=True,
        )

    def look_up_case(self, token, case_id, query):
        exact_object(query)

        def operation(cx, now, actor):
            case = cases.get_case(cx, identifier(case_id, "案件"))
            if not delegations.case_visible(cx, now, actor, case):
                missing("案件")
            result = cases.describe(case)
            if actor.role in {"controller", "auditor"}:
                result["joint"] = worklists.joint_status(cx, now, case)
            return result

        return self.authenticated(token, operation)

    def revise_case(self, token, case_id, data):
        return self.authenticated(
            token, lambda cx, now, actor: cases.revise(cx, now, actor, case_id, data), write=True,
        )

    def close_case(self, token, case_id, data):
        return self.authenticated(
            token, lambda cx, now, actor: cases.close(cx, now, actor, case_id, data), write=True,
        )

    def list_desks(self, token, query):
        exact_object(query, required=("region",))
        return self.authenticated(token, lambda cx, now, actor: cases.desks_for_region(cx, query["region"]))

    def offer_delegation(self, token, case_id, data):
        return self.authenticated(
            token, lambda cx, now, actor: delegations.offer(cx, now, actor, case_id, data), write=True,
        )

    def accept_delegation(self, token, delegation_id, data):
        exact_object(data)
        return self.authenticated(
            token, lambda cx, now, actor: delegations.accept(cx, now, actor, delegation_id), write=True,
        )

    def revoke_delegation(self, token, delegation_id, data):
        return self.authenticated(
            token, lambda cx, now, actor: delegations.revoke(cx, now, actor, delegation_id, data),
            write=True,
        )

    def delegations_for_case(self, token, case_id, query):
        exact_object(query)
        return self.authenticated(
            token, lambda cx, now, actor: delegations.visible(cx, now, actor, case_id),
        )

    def delegation_inbox(self, token, query):
        exact_object(query, optional=("after", "limit"))
        after = identifier(query["after"], "游标") if "after" in query else ""
        limit = integer(query.get("limit", 40), "页大小", low=1, high=100)
        return self.authenticated(
            token, lambda cx, now, actor: delegations.inbox(cx, now, actor, after, limit),
        )

    def propose_roster(self, token, case_id, data):
        return self.authenticated(
            token, lambda cx, now, actor: rosters.propose(cx, now, actor, case_id, data), write=True,
        )

    def confirm_roster(self, token, case_id, version, data):
        exact_object(data)
        version = version if isinstance(version, int) else _path_integer(version)
        return self.authenticated(
            token, lambda cx, now, actor: rosters.confirm(cx, now, actor, case_id, version), write=True,
        )

    def discard_roster(self, token, case_id, version, data):
        exact_object(data)
        version = version if isinstance(version, int) else _path_integer(version)
        return self.authenticated(
            token, lambda cx, now, actor: rosters.discard(cx, now, actor, case_id, version), write=True,
        )

    def roster_versions(self, token, case_id, query):
        exact_object(query)
        return self.authenticated(
            token, lambda cx, now, actor: rosters.listing(cx, now, actor, case_id),
        )

    def offer_mandate(self, token, case_id, data):
        return self.authenticated(
            token, lambda cx, now, actor: mandates.offer(cx, now, actor, case_id, data), write=True,
        )

    def accept_mandate(self, token, mandate_id, data):
        exact_object(data)
        return self.authenticated(
            token, lambda cx, now, actor: mandates.accept(cx, now, actor, mandate_id), write=True,
        )

    def consent_mandate(self, token, mandate_id, data):
        exact_object(data)
        return self.authenticated(
            token, lambda cx, now, actor: mandates.consent(cx, now, actor, mandate_id), write=True,
        )

    def withdraw_mandate_consent(self, token, mandate_id, data):
        return self.authenticated(
            token, lambda cx, now, actor: mandates.withdraw(cx, now, actor, mandate_id, data),
            write=True,
        )

    def mandates_for_case(self, token, case_id, query):
        exact_object(query)

        def operation(cx, now, actor):
            case = cases.get_case(cx, identifier(case_id, "案件"))
            if not delegations.case_visible(cx, now, actor, case):
                missing("案件")
            return mandates.case_mandates(cx, now, actor, case)

        return self.authenticated(token, operation)

    def mandate_inbox(self, token, query):
        exact_object(query, optional=("after", "limit"))
        after = identifier(query["after"], "游标") if "after" in query else ""
        limit = integer(query.get("limit", 40), "页大小", low=1, high=100)
        return self.authenticated(
            token, lambda cx, now, actor: mandates.inbox(cx, now, actor, after, limit),
        )

    def issue(self, token, data):
        return self.authenticated(
            token, lambda cx, now, actor: handoffs.issue(cx, now, actor, data, self.key), write=True,
        )

    def handoff_status(self, token, ticket_id, query):
        exact_object(query)
        return self.authenticated(token, lambda cx, now, actor: handoffs.view(cx, now, actor, ticket_id))

    def cancel_handoff(self, token, ticket_id, data):
        exact_object(data)
        return self.authenticated(
            token, lambda cx, now, actor: handoffs.cancel_owned(cx, now, actor, ticket_id),
            write=True,
        )

    def redeem(self, token, desk_id, data):
        return self.authenticated(
            token, lambda cx, now, actor: handoffs.redeem(cx, now, actor, desk_id, data),
            write=True,
        )

    def receipt(self, token, sequence, query):
        exact_object(query)
        sequence = integer(sequence, "回执编号", low=1, high=2**63 - 1)
        return self.authenticated(token, lambda cx, now, actor: receipts.get(cx, actor, sequence))

    def receipt_index(self, token, query):
        return self.authenticated(token, lambda cx, now, actor: receipts.search(cx, actor, query))

    def audit_index(self, token, query):
        exact_object(query, optional=("after", "limit"))
        return self.authenticated(
            token, lambda cx, now, actor: audit.events(
                cx, actor, after=query.get("after", 0), limit=query.get("limit", 40),
            ),
        )

    def sessions(self, token, query):
        return self.authenticated(token, lambda cx, now, actor: identity.browser_sessions(cx, now, actor, query))

    def retire_session(self, token, data):
        return self.authenticated(
            token, lambda cx, now, actor: identity.retire_session(cx, now, actor, data), write=True,
        )

    def change_password(self, token, data):
        result = self.authenticated(
            token, lambda cx, now, actor: identity.change_password(cx, now, actor, data), write=True,
        )
        return self.unwrap_authentication(result)

    def enterprise_cases(self, token, query):
        return self.authenticated(token, lambda cx, now, actor: worklists.enterprise_cases(cx, now, actor, query))

    def agency_cases(self, token, query):
        return self.authenticated(token, lambda cx, now, actor: worklists.agency_cases(cx, now, actor, query))

    def institutional_desks(self, token, query):
        return self.authenticated(token, lambda cx, now, actor: worklists.institutional_desks(cx, actor, query))

    def export_receipts(self, token, data):
        def operation(cx, now, actor):
            identity.require_recent_proof(cx, actor, now)
            result = evidence.export(cx, now, self.key, actor, data)
            audit.append(cx, now, actor.person, "receipts_exported", actor.organisation,
                         audience=(actor.organisation,), payload={
                             "count": len(result["bundle"]["receipts"]),
                             "start": data["start"], "end": data["end"],
                         })
            return result
        return self.authenticated(token, operation, write=True)
