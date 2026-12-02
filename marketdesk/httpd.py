"""本机服务协议、读取限制和响应隔离。"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import logging
import re
import socket
from threading import BoundedSemaphore

from .contracts import Refusal, canonical, parse, refuse, unauthenticated

REQUEST_LIMIT = 65_536
CONNECTION_LIMIT = 14
READ_LIMIT_SECONDS = 6
SIZE = re.compile(r"[0-9]{1,12}\Z", re.ASCII)
LOG = logging.getLogger(__name__)


class Handler(BaseHTTPRequestHandler):
    """回环 HTTP 单请求连接。"""

    server_version = "MarketDesk/1.0"
    sys_version = ""

    def setup(self):
        self.request.settimeout(READ_LIMIT_SECONDS)
        super().setup()

    def log_message(self, format_string, *args):
        return

    def handle(self):
        self.close_connection = True
        self.handle_one_request()

    def reply(self, status, data, *, allow=None):
        raw = canonical(data).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        if status == 401:
            self.send_header("WWW-Authenticate", 'Bearer realm="marketdesk"')
        if allow:
            self.send_header("Allow", allow)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)
        self.close_connection = True

    def send_error(self, code, message=None, explain=None):
        self.reply(code, {"error": {"code": "http_protocol", "message": "HTTP 请求格式无效"}})

    def allowed_host(self):
        hosts = self.headers.get_all("Host", [])
        if len(hosts) != 1 or hosts[0] not in {"127.0.0.1", f"127.0.0.1:{self.server.server_port}"}:
            refuse("host", "服务只接受明确的回环主机")

    def body(self):
        self.allowed_host()
        sizes = self.headers.get_all("Content-Length", [])
        if self.headers.get_all("Transfer-Encoding"):
            refuse("framing", "服务需要预先声明的请求大小")
        if len(sizes) != 1 or not SIZE.fullmatch(sizes[0]):
            refuse("length", "请求内容长度无效", 411)
        int_size = int(sizes[0])
        if int_size > REQUEST_LIMIT:
            refuse("body_limit", "请求内容过大", 413)
        media = self.headers.get_all("Content-Type", [])
        if (len(media) != 1 or self.headers.get_content_type() != "application/json"
                or self.headers.get_content_charset() not in {None, "utf-8"}):
            refuse("media", "须使用 UTF-8 JSON", 415)
        if self.headers.get("Content-Encoding", "identity") != "identity":
            refuse("encoding", "请求内容不可压缩", 415)
        raw = self.rfile.read(int_size)
        if len(raw) != int_size:
            refuse("body_truncated", "请求内容不完整")
        return parse(raw)

    def token(self):
        values = self.headers.get_all("Authorization", [])
        if len(values) != 1:
            unauthenticated()
        scheme, _, secret = values[0].partition(" ")
        if scheme.casefold() != "bearer" or not secret:
            unauthenticated()
        return secret

    def dispatch(self):
        desk = self.server.desk
        path = self.path
        if len(path) > 200:
            refuse("path_limit", "请求地址过长", 414)
        methods = {"/v1/session", "/v1/recheck", "/v1/change-password", "/v1/call"}
        if path not in methods:
            refuse("not_found", "接口不存在", 404)
        if self.command != "POST":
            refuse("method", "接口仅支持 POST", 405)
        if path == "/v1/session":
            return desk.signin(self.body())
        token = self.token()
        body = self.body()
        if path == "/v1/recheck":
            return desk.recheck(token, body)
        if path == "/v1/change-password":
            return desk.change_password(token, body)
        return desk.invoke(token, body)

    def handle_api(self):
        try:
            result = 200, {"data": self.dispatch()}, None
        except Refusal as exc:
            result = exc.status, {"error": {"code": exc.code, "message": exc.message}}, "POST" if exc.status == 405 else None
        except socket.timeout:
            result = 408, {"error": {"code": "timeout", "message": "读取超时"}}, None
        except Exception as exc:
            LOG.error("处理本机请求失败，类型 %s", type(exc).__name__)
            result = 500, {"error": {"code": "unexpected", "message": "请求暂时无法处理"}}, None
        code, payload, allow = result
        self.reply(code, payload, allow=allow)

    do_POST = handle_api
    do_GET = handle_api
    do_HEAD = handle_api
    do_PUT = handle_api
    do_PATCH = handle_api
    do_DELETE = handle_api


class Server(ThreadingHTTPServer):
    """有限并发、本机单实例入口。"""

    daemon_threads = True

    def __init__(self, port, desk):
        self.desk = desk
        self.capacity = BoundedSemaphore(CONNECTION_LIMIT)
        super().__init__(("127.0.0.1", port), Handler)

    def process_request(self, request, address):
        if not self.capacity.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.capacity.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.capacity.release()

    def handle_error(self, request, address):
        LOG.warning("本机终端连接中断")
