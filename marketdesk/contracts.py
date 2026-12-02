"""公共请求的编号、材料摘要和期限约定。"""

from dataclasses import dataclass
from hashlib import sha256
import json
import re

IDENT = re.compile(r"[a-z][a-z0-9_-]{2,63}\Z", re.ASCII)
HEX = re.compile(r"[a-f0-9]{64}\Z", re.ASCII)
SECRET = re.compile(r"[A-Za-z0-9_-]{43}\Z", re.ASCII)
CLOCK_MAX = 4_102_444_800
MAX_REVISION = 2**63 - 1
CATEGORIES = frozenset({"household", "site", "drawing", "safety"})
SERVICE_KINDS = frozenset({"extension", "rebuild", "relocation"})
CHECKLISTS = {
    "extension": frozenset({"household", "drawing", "safety"}),
    "rebuild": frozenset({"household", "site", "safety"}),
    "relocation": frozenset({"household", "site", "drawing"}),
}
ROLE_CATEGORY = {
    "registrar": "household", "surveyor": "site", "design_reader": "drawing",
    "safety_reader": "safety",
}
STAFF_ROLES = frozenset({"stall", "coordinator", "auditor", *ROLE_CATEGORY})


class Refusal(Exception):
    """面向操作者的错误及稳定错误标识。"""

    def __init__(self, code, message, status):
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


def refuse(code, message, status=400):
    raise Refusal(code, message, status)


def stale(code, message):
    refuse(code, message, 409)


def forbidden():
    refuse("forbidden", "当前经办人无权执行此操作", 403)


def missing():
    refuse("not_found", "没有可查阅的记录", 404)


def unauthenticated():
    refuse("not_authenticated", "身份凭据无效或已到期", 401)


def fields(data, required=(), optional=()):
    if not isinstance(data, dict) or not set(required) <= data.keys() or not data.keys() <= set(required) | set(optional):
        refuse("fields", "参数须为包含指定字段的对象")
    return data


def identifier(value, name="编号"):
    if not isinstance(value, str) or not IDENT.fullmatch(value):
        refuse("identifier", f"{name}须为 3 至 64 位小写编号")
    return value


def label(value, name="文本", limit=120):
    if not isinstance(value, str):
        refuse("text", f"{name}须为文本")
    value = value.strip()
    if not 1 <= len(value) <= limit or any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in value):
        refuse("text", f"{name}的长度或字符不合法")
    try:
        value.encode("utf-8")
    except UnicodeError:
        refuse("text", f"{name}含有无效字符")
    return value


def password(value):
    if not isinstance(value, str):
        refuse("password", "口令格式无效")
    try:
        size = len(value.encode())
    except UnicodeError:
        refuse("password", "口令格式无效")
    if not 12 <= size <= 256 or "\0" in value:
        refuse("password", "口令需为 12 至 256 字节")
    return value


def integer(value, name="序号", *, low=0, high=CLOCK_MAX):
    if type(value) is not int or not low <= value <= high:
        refuse("number", f"{name}超出允许区间")
    return value


def revision(value):
    return integer(value, "版本", low=1, high=MAX_REVISION)


def boolean(value):
    if type(value) is not bool:
        refuse("boolean", "须提供布尔值")
    return value


def choose(value, options, name):
    if not isinstance(value, str) or value not in options:
        refuse("choice", f"{name}超出允许范围")
    return value


def category(value):
    return choose(value, CATEGORIES, "材料类别")


def digest(value):
    if not isinstance(value, str) or not HEX.fullmatch(value):
        refuse("digest", "材料摘要须为小写 SHA-256")
    return value


def secret(value):
    return isinstance(value, str) and SECRET.fullmatch(value) is not None


def canonical(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":"))


def fingerprint(value):
    return sha256(canonical(value).encode()).hexdigest()


def parse(raw):
    def ordered_pairs(pairs):
        document = {}
        for key, val in pairs:
            if key in document:
                refuse("json", "JSON 存在重复字段")
            document[key] = val
        return document

    def reject_nonfinite(_):
        refuse("json", "JSON 不能含有非有限数值")

    try:
        doc = json.loads(raw.decode(), object_pairs_hook=ordered_pairs, parse_constant=reject_nonfinite)
        canonical(doc).encode()
        return doc
    except (ValueError, UnicodeError, RecursionError):
        refuse("json", "请求须为合法的 UTF-8 JSON")


@dataclass(frozen=True)
class Person:
    """事务里核验出的会话主体。"""

    code: str
    office: str | None
    role: str
    epoch: int
    session: str
