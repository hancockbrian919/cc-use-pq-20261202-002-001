"""业务输入、时间边界及错误约定。"""

from dataclasses import dataclass
import hashlib
import json
import re
from collections.abc import Mapping


class Problem(Exception):
    """可公开返回的稳定业务错误。"""

    def __init__(self, code, message, status=400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def reject(code, message, status=400):
    raise Problem(code, message, status)


def missing(entity):
    reject("not_found", f"{entity}不存在", 404)


def conflict(code, message):
    reject(code, message, 409)


def denied(message="当前身份无法执行此操作"):
    reject("forbidden", message, 403)


def unauthorized():
    reject("authentication_required", "身份凭据无效或已失效", 401)


ID = re.compile(r"[a-z][a-z0-9_-]{2,63}\Z", re.ASCII)
HEX256 = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
OPAQUE = re.compile(r"[A-Za-z0-9_-]{43}\Z", re.ASCII)
LABEL_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
MAX_TIMESTAMP = 4_102_444_800
SERVICE_ACTIONS = frozenset({"precheck", "mediation", "court_referral"})
PHASES = {
    "draft": ("precheck", "accepted"),
    "accepted": ("mediation", "mediated"),
    "mediated": ("court_referral", "referred"),
}
PERSON_ROLES = frozenset({"controller", "agent", "clerk", "auditor"})


def identifier(value, field="标识"):
    if not isinstance(value, str) or not ID.fullmatch(value):
        reject("invalid_identifier", f"{field}须为 3 至 64 位小写标识")
    return value


def label(value, field="名称", limit=100):
    if not isinstance(value, str):
        reject("invalid_text", f"{field}须为文本")
    value = value.strip()
    if not 1 <= len(value) <= limit or LABEL_CONTROL.search(value):
        reject("invalid_text", f"{field}长度或字符不合法")
    try:
        value.encode("utf-8")
    except UnicodeError:
        reject("invalid_text", f"{field}须为有效 Unicode")
    return value


def integer(value, field, *, low=0, high=MAX_TIMESTAMP):
    if type(value) is not int or not low <= value <= high:
        reject("invalid_number", f"{field}应为 {low} 至 {high} 内的整数")
    return value


def password(value):
    if not isinstance(value, str):
        reject("invalid_password", "口令格式不合法")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeError:
        reject("invalid_password", "口令格式不合法")
    if not 12 <= size <= 256 or "\0" in value:
        reject("invalid_password", "口令须包含 12 至 256 字节且无空字符")
    return value


def digest(value, field="摘要"):
    if not isinstance(value, str) or not HEX256.fullmatch(value):
        reject("invalid_digest", f"{field}须为小写 SHA-256")
    return value


def opaque(value):
    return isinstance(value, str) and OPAQUE.fullmatch(value) is not None


def choice(value, choices, field):
    if not isinstance(value, str) or value not in choices:
        reject("invalid_choice", f"{field}超出可选范围")
    return value


def scopes(value):
    if not isinstance(value, list) or not 1 <= len(value) <= len(SERVICE_ACTIONS):
        reject("invalid_scopes", "授权须指定至少一项有效办理方式")
    results = [choice(item, SERVICE_ACTIONS, "办理方式") for item in value]
    if len(set(results)) != len(results):
        reject("invalid_scopes", "办理方式有重复项")
    return tuple(sorted(results))


def exact_object(value, *, required=(), optional=()):
    if not isinstance(value, Mapping):
        reject("invalid_object", "参数须为对象")
    unknown = set(value) - set(required) - set(optional)
    absent = set(required) - set(value)
    if unknown or absent:
        reject("invalid_fields", "参数缺项或含有未知字段")
    return value


def end_after(value, now, maximum, field="到期时间"):
    return integer(value, field, low=now + 1, high=min(now + maximum, MAX_TIMESTAMP))


def stable_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def fingerprint(value):
    return hashlib.sha256(stable_json(value).encode("utf-8")).hexdigest()


def parse_json(data):
    """拒绝重复键、非有限数和无效编码。"""

    def pairs_to_dict(pairs):
        output = {}
        for name, value in pairs:
            if name in output:
                reject("invalid_json", "JSON 有重复字段")
            output[name] = value
        return output

    def unexpected_constant(_):
        reject("invalid_json", "JSON 含非有限数字")

    try:
        return json.loads(
            data.decode("utf-8"),
            object_pairs_hook=pairs_to_dict,
            parse_constant=unexpected_constant,
        )
    except (UnicodeError, ValueError, RecursionError):
        reject("invalid_json", "请求必须使用有效的 UTF-8 JSON")


@dataclass(frozen=True)
class Actor:
    """业务服务在当前事务里认证得到的身份。"""

    person: str
    organisation: str
    role: str
    session: str


@dataclass(frozen=True)
class ReceiptFilters:
    """回执清单可组合的查询条件。"""

    action: str | None = None
    case: str | None = None
    after: int = 0
    limit: int = 40

    @classmethod
    def from_mapping(cls, data):
        exact_object(data, optional=("action", "case", "after", "limit"))
        action = choice(data["action"], SERVICE_ACTIONS, "办理方式") if "action" in data else None
        case = identifier(data["case"], "案件") if "case" in data else None
        after = integer(data.get("after", 0), "游标", high=2**63 - 1)
        limit = integer(data.get("limit", 40), "页大小", low=1, high=100)
        return cls(action, case, after, limit)
