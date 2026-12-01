"""通过回环接口执行窗口与代理员日常操作的终端客户端。"""

import argparse
from dataclasses import dataclass
import getpass
import http.client
import logging
import os
from pathlib import Path
import stat
import sys
from tempfile import NamedTemporaryFile
from urllib.parse import urlencode

from .contracts import Problem, identifier, integer, opaque, parse_json, password, stable_json

REQUEST_LIMIT = 65_536
REPLY_LIMIT = 1_048_576
LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class SessionFile:
    token: str
    person: str
    expires_at: int
    port: int

    def document(self):
        return {
            "token": self.token, "person": self.person,
            "expires_at": self.expires_at, "port": self.port,
        }


def read_limited(stream, maximum=REQUEST_LIMIT):
    data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise Problem("client_file_too_large", "输入超出允许大小")
    return data


def read_private(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if (metadata.st_uid != os.getuid() or not stat.S_ISREG(metadata.st_mode)
                or metadata.st_mode & 0o077):
            raise Problem("unsafe_session_file", "会话文件须由当前本机用户独占读写")
        return parse_json(read_limited(stream))


def read_session(path, port):
    data = read_private(path)
    if (not isinstance(data, dict) or set(data) != {"token", "person", "expires_at", "port"}
            or not opaque(data["token"]) or type(data["port"]) is not int):
        raise Problem("invalid_session_file", "会话文件内容无效")
    if data["port"] != port:
        raise Problem("session_port_mismatch", "会话文件属于不同监听端口")
    principal = identifier(data["person"], "会话归属")
    expires_at = integer(data["expires_at"], "会话期限")
    return SessionFile(data["token"], principal, expires_at, port)


def save_session(path, session):
    path = Path(path).absolute()
    staged = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix=".window-session-", delete=False) as stream:
            staged = Path(stream.name)
            stream.write(stable_json(session.document()).encode())
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(staged, path)
        except FileExistsError as exc:
            raise Problem("session_file_exists", "会话文件已经存在，请选择新文件") from exc
    finally:
        if staged is not None:
            staged.unlink(missing_ok=True)


class Client:
    """连接单一本机端口，统一处理编码和服务端拒绝。"""

    def __init__(self, port):
        self.port = integer(port, "监听端口", low=1, high=65_535)

    def call(self, method, address, *, session=None, data=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=6)
        headers = {"Accept": "application/json"}
        raw = None
        if session:
            headers["Authorization"] = f"Bearer {session.token}"
        if data is not None:
            raw = stable_json(data).encode()
            if len(raw) > REQUEST_LIMIT:
                raise Problem("client_body_too_large", "请求内容超出允许大小")
            headers["Content-Type"] = "application/json"
        try:
            connection.request(method, address, body=raw, headers=headers)
            response = connection.getresponse()
            status = response.status
            if not response.headers.get_content_type() == "application/json":
                raise Problem("invalid_server_response", "本机服务返回了不受支持的响应")
            decoded = parse_json(read_limited(response, REPLY_LIMIT))
        except (OSError, http.client.HTTPException) as exc:
            raise Problem("service_unreachable", "无法与本机窗口服务通信", 503) from exc
        finally:
            connection.close()
        if not isinstance(decoded, dict):
            raise Problem("invalid_server_response", "本机服务响应结构无效")
        if status in (200, 201) and set(decoded) == {"data"}:
            return decoded["data"]
        error = decoded.get("error")
        if (isinstance(error, dict) and isinstance(error.get("code"), str)
                and isinstance(error.get("message"), str)):
            raise Problem(error["code"], error["message"], status)
        raise Problem("invalid_server_response", "本机服务响应结构无效")


def prompt_password(text):
    if not sys.stdin.isatty():
        raise Problem("terminal_required", "此操作需要交互式终端输入口令")
    return password(getpass.getpass(text))


def open_session(client, args):
    if args.session.exists() or args.session.is_symlink():
        raise Problem("session_file_exists", "会话文件已经存在，请选择新文件")
    principal = identifier(args.person, "人员")
    data = client.call("POST", "/v1/session",
                       data={"person": principal, "password": prompt_password("口令：")})
    if not isinstance(data, dict) or data.get("person") != principal or not opaque(data.get("session_token")):
        raise Problem("invalid_server_response", "本机服务缺少有效会话信息")
    session = SessionFile(
        data["session_token"], principal, integer(data.get("expires_at"), "会话期限"), client.port,
    )
    try:
        save_session(args.session, session)
    except (OSError, Problem):
        try:
            client.call("POST", "/v1/session/signout", session=session, data={})
        except Problem:
            LOGGER.warning("服务端撤出未保存会话失败，可用会话管理结束它")
        raise
    return {"person": principal, "expires_at": session.expires_at}


def load_payload(path):
    if path == "-":
        return parse_json(read_limited(sys.stdin.buffer))
    with open(path, "rb") as stream:
        return parse_json(read_limited(stream))


def address(template, value):
    return template.format(identifier(value, "编号"))


def page_query(args, keys):
    return urlencode({key: getattr(args, key) for key in keys if getattr(args, key, None) is not None})


def preview_result(ticket, output_path):
    token = ticket.get("handoff_token")
    if token is None:
        return ticket
    if not opaque(token):
        raise Problem("invalid_server_response", "交接凭证格式无效")
    fd = os.open(output_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(token + "\n")
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        Path(output_path).unlink(missing_ok=True)
        raise
    return {key: value for key, value in ticket.items() if key != "handoff_token"}


def token_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if (metadata.st_uid != os.getuid() or not stat.S_ISREG(metadata.st_mode)
                or metadata.st_mode & 0o077):
            raise Problem("unsafe_handoff_file", "凭证文件须为本机用户独占文件")
        try:
            token = read_limited(stream, 44).decode("ascii").removesuffix("\n")
        except UnicodeError:
            raise Problem("invalid_handoff_file", "凭证不是有效的 ASCII")
    if not opaque(token):
        raise Problem("invalid_handoff_file", "凭证格式无效")
    return token


def parser():
    root = argparse.ArgumentParser(description="窗口身份服务终端客户端")
    root.add_argument("--port", type=int, default=8053)
    root.add_argument("--session", type=Path, required=True, help="当前人员的独占会话文件")
    actions = root.add_subparsers(dest="action", required=True)
    login = actions.add_parser("signin", help="登录并保存独立会话")
    login.add_argument("person")
    actions.add_parser("signout", help="结束本地会话")
    actions.add_parser("recheck", help="重新核验身份")
    actions.add_parser("whoami", help="查看会话归属和到期时间")
    new_case = actions.add_parser("open-case", help="从 JSON 文件或标准输入登记案件")
    new_case.add_argument("payload")
    issue = actions.add_parser("issue", help="签发并将凭证写入独占文件")
    issue.add_argument("payload")
    issue.add_argument("handoff_file", type=Path)
    receive = actions.add_parser("receive", help="读取独占凭证文件并确认")
    receive.add_argument("desk")
    receive.add_argument("confirmation")
    receive.add_argument("handoff_file", type=Path)
    listing = actions.add_parser("receipts", help="分页查阅当前身份可见的回执")
    listing.add_argument("--case")
    listing.add_argument("--action-filter", dest="receipt_action")
    listing.add_argument("--after", type=int)
    listing.add_argument("--limit", type=int)
    status = actions.add_parser("status", help="查阅凭证状态")
    status.add_argument("handoff")
    return root


def run(args):
    client = Client(args.port)
    if args.action == "signin":
        return open_session(client, args)
    session = read_session(args.session, args.port)
    if args.action == "recheck":
        return client.call(
            "POST", "/v1/session/recheck", session=session,
            data={"password": prompt_password("重新核验口令：")},
        )
    if args.action == "signout":
        try:
            reply = client.call("POST", "/v1/session/signout", session=session, data={})
        except Problem as exc:
            if exc.status != 401:
                raise
            reply = {"session_already_inactive": True}
        if read_session(args.session, args.port) == session:
            args.session.unlink()
        return reply
    if args.action == "whoami":
        return client.call("GET", "/v1/session", session=session)
    if args.action == "open-case":
        return client.call("POST", "/v1/cases", session=session, data=load_payload(args.payload))
    if args.action == "issue":
        if args.handoff_file.exists() or args.handoff_file.is_symlink():
            raise Problem("handoff_file_exists", "凭证目标文件已存在")
        issued = client.call("POST", "/v1/handoffs", session=session, data=load_payload(args.payload))
        return preview_result(issued, args.handoff_file)
    if args.action == "receive":
        data = {
            "confirmation_id": identifier(args.confirmation, "确认编号"),
            "handoff_token": token_file(args.handoff_file),
        }
        return client.call("POST", address("/v1/desks/{}/receive", args.desk), session=session, data=data)
    if args.action == "status":
        return client.call("GET", address("/v1/handoffs/{}", args.handoff), session=session)
    if args.action == "receipts":
        query = page_query(args, ("case", "after", "limit"))
        if args.receipt_action:
            query += ("&" if query else "") + urlencode({"action": args.receipt_action})
        return client.call("GET", "/v1/receipts" + ("?" + query if query else ""), session=session)
    raise RuntimeError("未知客户端命令")


def main(argv=None):
    args = parser().parse_args(argv)
    os.umask(0o077)
    try:
        print(stable_json(run(args)))
        return 0
    except Problem as exc:
        print(stable_json({"error": {"code": exc.code, "message": exc.message}}), file=sys.stderr)
        return 2
    except (OSError, UnicodeError) as exc:
        print(f"客户端本地文件操作失败（{type(exc).__name__}）", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
