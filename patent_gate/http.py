"""仅监听回环地址的 JSON 接口。"""

from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import logging
import re
import socket
import threading
from urllib.parse import parse_qsl, urlsplit

from .contracts import Problem, opaque, parse_json, reject, stable_json

BODY_LIMIT = 65_536
TARGET_LIMIT = 2_048
MAX_CONCURRENT = 12
TRANSFER_TIMEOUT = 5
LOG = logging.getLogger(__name__)
STRING_KEYS = {"action", "case", "region", "phase"}
INTEGER = re.compile(r"[0-9]{1,19}\Z", re.ASCII)
PATH_ID = r"([a-z][a-z0-9_-]{2,63})"


@dataclass(frozen=True)
class Route:
    method: str
    expression: re.Pattern
    operation: str
    authenticated: bool
    created: bool
    number_argument: bool
    string_cursor: bool


def route(method, path, operation, *, authenticated=True, created=False, number_argument=False, string_cursor=False):
    return Route(method, re.compile(path, re.ASCII), operation, authenticated, created,
                 number_argument, string_cursor)


ROUTES = (
    route("POST", "/v1/session", "signin", authenticated=False, created=True),
    route("GET", "/v1/session", "you"),
    route("GET", "/v1/sessions", "sessions"),
    route("POST", "/v1/sessions/retire", "retire_session"),
    route("POST", "/v1/session/password", "change_password"),
    route("POST", "/v1/session/recheck", "recheck"),
    route("POST", "/v1/session/signout", "signout"),
    route("GET", "/v1/desks", "list_desks"),
    route("POST", "/v1/cases", "open_case", created=True),
    route("GET", "/v1/work/enterprise", "enterprise_cases", string_cursor=True),
    route("GET", "/v1/work/agency", "agency_cases", string_cursor=True),
    route("GET", "/v1/work/desks", "institutional_desks", string_cursor=True),
    route("GET", f"/v1/cases/{PATH_ID}", "look_up_case"),
    route("POST", f"/v1/cases/{PATH_ID}/material", "revise_case"),
    route("POST", f"/v1/cases/{PATH_ID}/close", "close_case"),
    route("POST", f"/v1/cases/{PATH_ID}/delegations", "offer_delegation", created=True),
    route("GET", f"/v1/cases/{PATH_ID}/delegations", "delegations_for_case"),
    route("POST", f"/v1/cases/{PATH_ID}/rosters/([0-9]{{1,19}})/confirm", "confirm_roster"),
    route("POST", f"/v1/cases/{PATH_ID}/rosters/([0-9]{{1,19}})/discard", "discard_roster"),
    route("GET", f"/v1/cases/{PATH_ID}/rosters", "roster_versions"),
    route("POST", f"/v1/cases/{PATH_ID}/rosters", "propose_roster", created=True),
    route("GET", f"/v1/cases/{PATH_ID}/mandates", "mandates_for_case"),
    route("POST", f"/v1/cases/{PATH_ID}/mandates", "offer_mandate", created=True),
    route("GET", "/v1/mandates/inbox", "mandate_inbox", string_cursor=True),
    route("POST", f"/v1/mandates/{PATH_ID}/accept", "accept_mandate"),
    route("POST", f"/v1/mandates/{PATH_ID}/consent", "consent_mandate"),
    route("POST", f"/v1/mandates/{PATH_ID}/withdraw", "withdraw_mandate_consent"),
    route("GET", "/v1/delegations/inbox", "delegation_inbox", string_cursor=True),
    route("POST", f"/v1/delegations/{PATH_ID}/accept", "accept_delegation"),
    route("POST", f"/v1/delegations/{PATH_ID}/revoke", "revoke_delegation"),
    route("POST", "/v1/handoffs", "issue"),
    route("GET", f"/v1/handoffs/{PATH_ID}", "handoff_status"),
    route("POST", f"/v1/handoffs/{PATH_ID}/cancel", "cancel_handoff"),
    route("POST", f"/v1/desks/{PATH_ID}/receive", "redeem"),
    route("GET", "/v1/receipts/([0-9]{1,19})", "receipt", number_argument=True),
    route("GET", "/v1/receipts", "receipt_index"),
    route("POST", "/v1/receipts/export", "export_receipts"),
    route("GET", "/v1/audit", "audit_index"),
)


def resolve(method, raw_target):
    if len(raw_target) > TARGET_LIMIT:
        reject("target_too_long", "请求地址过长", 414)
    if any(not 32 < ord(character) < 127 for character in raw_target) or "#" in raw_target:
        reject("invalid_target", "请求地址中存在非法字符")
    parts = urlsplit(raw_target)
    if parts.scheme or parts.netloc or not parts.path.startswith("/"):
        reject("invalid_target", "仅接受站点相对路径")
    allowed = set()
    for entry in ROUTES:
        match = entry.expression.fullmatch(parts.path)
        if match is None:
            continue
        if entry.method == method:
            arguments = tuple(int(item) for item in match.groups()) if entry.number_argument else match.groups()
            return entry, arguments, parts.query
        allowed.add(entry.method)
    if allowed:
        problem = Problem("method_not_allowed", "此地址不支持该请求方法", 405)
        problem.allow = ", ".join(sorted(allowed))
        raise problem
    reject("not_found", "接口不存在", 404)


def query_data(value, entry):
    try:
        pairs = parse_qsl(value, strict_parsing=True, errors="strict", max_num_fields=8)
    except (UnicodeError, ValueError):
        reject("invalid_query", "查询字符串不合法")
    result = {}
    for name, item in pairs:
        if name in result:
            reject("invalid_query", "查询字段有重复项")
        if name in STRING_KEYS or (name == "after" and entry.string_cursor):
            result[name] = item
        elif name in {"after", "limit"} and INTEGER.fullmatch(item):
            result[name] = int(item)
        else:
            reject("invalid_query", "查询字段或字段值不合法")
    return result


def session_token(headers):
    values = headers.get_all("Authorization", [])
    if len(values) != 1:
        reject("authentication_required", "请提供有效身份凭据", 401)
    scheme, _, credential = values[0].partition(" ")
    if scheme.casefold() != "bearer" or not opaque(credential):
        reject("authentication_required", "请提供有效身份凭据", 401)
    return credential


class Handler(BaseHTTPRequestHandler):
    """在业务服务前统一执行协议校验和响应隔离。"""

    server_version = "PatentGate/1.0"
    sys_version = ""

    def setup(self):
        self.request.settimeout(TRANSFER_TIMEOUT)
        super().setup()

    def log_message(self, format_string, *args):
        # 请求行可能含操作者误填的凭据，不写入服务日志。
        return

    def send_error(self, code, message=None, explain=None):
        self.reply(code, {"error": {"code": "protocol_error", "message": "HTTP 请求不合法"}})

    def reply(self, status, value, *, allow=None):
        payload = stable_json(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if status == 401:
            self.send_header("WWW-Authenticate", 'Bearer realm="patent-gate"')
        if allow:
            self.send_header("Allow", allow)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def framing(self, method):
        if self.headers.get_all("Transfer-Encoding"):
            reject("unsupported_transfer", "只接受预先声明长度的请求内容")
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) > 1 or (lengths and not INTEGER.fullmatch(lengths[0])):
            reject("invalid_content_length", "请求大小声明不合法")
        if method == "GET":
            if lengths and int(lengths[0]) != 0:
                reject("unexpected_body", "查询请求不可携带内容")
            return 0
        if not lengths:
            reject("length_required", "请声明请求内容长度", 411)
        size = int(lengths[0])
        if size > BODY_LIMIT:
            reject("body_too_large", "请求内容过大", 413)
        types = self.headers.get_all("Content-Type", [])
        if len(types) != 1 or self.headers.get_content_type() != "application/json":
            reject("unsupported_media_type", "请使用 application/json", 415)
        charset = self.headers.get_content_charset()
        if charset not in (None, "utf-8"):
            reject("unsupported_media_type", "JSON 内容应使用 UTF-8", 415)
        return size

    def read_payload(self, method, query, entry):
        size = self.framing(method)
        if method == "GET":
            return query_data(query, entry)
        if query:
            reject("unexpected_query", "写请求的参数应置于 JSON 内容中")
        data = self.rfile.read(size)
        if len(data) != size:
            reject("incomplete_body", "请求内容不完整")
        return parse_json(data)

    def dispatch(self):
        try:
            entry, arguments, query = resolve(self.command, self.path)
            args = (session_token(self.headers),) if entry.authenticated else ()
            data = self.read_payload(self.command, query, entry)
            result = getattr(self.server.service, entry.operation)(*args, *arguments, data)
            return (201 if entry.created else 200), {"data": result}, None
        except Problem as exc:
            return exc.status, {"error": {"code": exc.code, "message": exc.message}}, getattr(exc, "allow", None)
        except socket.timeout:
            return 408, {"error": {"code": "request_timeout", "message": "读取请求超时"}}, None
        except Exception as exc:
            LOG.error("处理请求失败，错误类型 %s", type(exc).__name__)
            return 500, {"error": {"code": "internal_error", "message": "服务暂时无法处理请求"}}, None

    def run_request(self):
        status, response, allow = self.dispatch()
        self.reply(status, response, allow=allow)

    do_GET = run_request
    do_POST = run_request
    do_HEAD = run_request
    do_PUT = run_request
    do_PATCH = run_request
    do_DELETE = run_request
    do_OPTIONS = run_request


class Server(ThreadingHTTPServer):
    """限制监听位置、连接并发与读取时间。"""

    daemon_threads = True

    def __init__(self, port, service):
        self.service = service
        self.capacity = threading.BoundedSemaphore(MAX_CONCURRENT)
        super().__init__(("127.0.0.1", port), Handler)

    def process_request(self, request, client_address):
        if not self.capacity.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.capacity.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.capacity.release()

    def handle_error(self, request, client_address):
        LOG.warning("本地连接中断")
