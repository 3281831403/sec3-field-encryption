"""Deterministic field level encryption with context binding and integrity.

The module exposes eight functions: derive_field_key, build_iv, encrypt,
decrypt, check_context, check_integrity, validate_policy and field_batch.

A sealed blob is laid out as MAGIC, CONTEXT, IV, CIPHERTEXT and TAG. CONTEXT
is a short tag bound to the full field name and the full tenant id, IV is
derived deterministically from the field, tenant and plaintext, CIPHERTEXT
carries the block-padded value (so its length only reveals the size bucket),
and TAG authenticates MAGIC, CONTEXT, IV and the whole CIPHERTEXT.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any, Iterable

__all__ = [
    "derive_field_key",
    "build_iv",
    "encrypt",
    "decrypt",
    "check_context",
    "check_integrity",
    "validate_policy",
    "field_batch",
]

MAGIC = b"FENC1"
CTX_SIZE = 16
IV_SIZE = 16
TAG_SIZE = 32
BLOCK_SIZE = 16

_MAGIC_SIZE = len(MAGIC)
_CTX_OFFSET = _MAGIC_SIZE
_IV_OFFSET = _CTX_OFFSET + CTX_SIZE
_HEADER_SIZE = _IV_OFFSET + IV_SIZE
_MIN_SIZE = _HEADER_SIZE + TAG_SIZE

_POLICY_FLAGS = ("field_binding", "tenant_binding", "integrity")


def _as_bytes(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8")
    raise ValueError("value must be text or bytes")


def _pack(text: Any) -> bytes:
    raw = _as_bytes(text)
    if len(raw) > 0xFFFF:
        raise ValueError("field is too long")
    return len(raw).to_bytes(2, "big") + raw


def derive_field_key(master: Any, field: str, tenant: str) -> bytes:
    """从主密钥派生字段与租户专属的 32 字节密钥。

    完整字段名与完整租户标识都参与派生，任何一项不同都会得到不同密钥。
    """
    material = b"FENC-KEY|1" + _pack(field) + _pack(tenant)
    return hmac.new(_as_bytes(master), material, hashlib.sha256).digest()


def build_iv(field: str, tenant: str, value: Any) -> bytes:
    """由字段、租户与明文构建确定性初始向量（不含随机成分）。"""
    seed = _pack(field) + _pack(tenant) + _pack(value)
    return hashlib.sha256(b"FENC-IV|1" + seed).digest()[:IV_SIZE]


def _context_tag(field: str, tenant: str) -> bytes:
    material = b"FENC-CTX|1" + _pack(field) + _pack(tenant)
    return hashlib.sha256(material).digest()[:CTX_SIZE]


def _keystream(key: bytes, iv: bytes, size: int) -> bytes:
    blocks = []
    for counter in range((size + 31) // 32):
        blocks.append(
            hmac.new(
                key,
                b"FENC-CTR|1" + iv + counter.to_bytes(4, "big"),
                hashlib.sha256,
            ).digest()
        )
    return b"".join(blocks)[:size]


def _xor(data: bytes, stream: bytes) -> bytes:
    return bytes(pair[0] ^ pair[1] for pair in zip(data, stream))


def _pad(plain: bytes) -> bytes:
    """按 BLOCK_SIZE 做 PKCS#7 分组填充，正文长度只反映长度档位。"""
    pad_len = BLOCK_SIZE - (len(plain) % BLOCK_SIZE)
    return plain + bytes([pad_len]) * pad_len


def _unpad(padded: bytes) -> bytes:
    if not padded or len(padded) % BLOCK_SIZE:
        raise ValueError("malformed padding")
    pad_len = padded[-1]
    if not 1 <= pad_len <= BLOCK_SIZE or pad_len > len(padded):
        raise ValueError("malformed padding")
    if padded[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("malformed padding")
    return padded[:-pad_len]


def _iv(raw: bytes) -> bytes:
    return raw[_IV_OFFSET : _IV_OFFSET + IV_SIZE]


def _body(raw: bytes) -> bytes:
    return raw[_HEADER_SIZE:-TAG_SIZE]


def _mac_key(key: bytes) -> bytes:
    return hmac.new(key, b"FENC-MAC|1", hashlib.sha256).digest()


def _signed_input(signed: bytes) -> bytes:
    """返回参与认证的字节：格式标记、上下文标签、初始向量与全部密文主体。"""
    return signed


def _tag_for(key: bytes, signed: bytes) -> bytes:
    return hmac.new(
        _mac_key(key), b"FENC-BODY|1" + _signed_input(signed), hashlib.sha256
    ).digest()


def _scope_problem(field: Any, tenant: Any) -> str:
    """返回缺失的作用域名称，空串表示通过。"""
    if not isinstance(field, str) or not field:
        return "field"
    if not isinstance(tenant, str) or not tenant:
        return "tenant"
    return ""


def check_context(blob: Any, field: str, tenant: str) -> bool:
    """检查密文记录的上下文与给定字段、租户是否一致。

    任何畸形或无法识别的密文都返回 False，谓词本身不抛异常。
    """
    if _scope_problem(field, tenant):
        return False
    try:
        raw = _as_bytes(blob)
    except (TypeError, ValueError):
        return False
    if len(raw) < _MIN_SIZE or not raw.startswith(MAGIC):
        return False
    recorded = raw[_CTX_OFFSET:_IV_OFFSET]
    return hmac.compare_digest(recorded, _context_tag(field, tenant))


def check_integrity(blob: Any, key: Any) -> bool:
    """检查密文标签是否与给定密钥一致。

    标签覆盖 MAGIC、上下文标签、IV 与全部密文主体；任何一位被翻转
    都会校验失败。畸形输入一律返回 False。
    """
    try:
        raw = _as_bytes(blob)
        mac_key = _as_bytes(key)
        if len(raw) < _MIN_SIZE or not raw.startswith(MAGIC):
            return False
        expected = _tag_for(mac_key, raw[:-TAG_SIZE])
        return hmac.compare_digest(expected, raw[-TAG_SIZE:])
    except (TypeError, ValueError):
        return False


def _seal(key: bytes, field: str, tenant: str, value: str) -> bytes:
    iv = build_iv(field, tenant, value)
    payload = _pad(value.encode("utf-8"))
    signed = MAGIC + _context_tag(field, tenant) + iv
    signed += _xor(payload, _keystream(key, iv, len(payload)))
    return signed + _tag_for(key, signed)


def _open(key: bytes, field: str, tenant: str, blob: Any) -> str:
    raw = _as_bytes(blob)
    if len(raw) < _MIN_SIZE or not raw.startswith(MAGIC):
        raise ValueError("malformed ciphertext")
    if not check_context(raw, field, tenant):
        raise ValueError("context mismatch")
    if not check_integrity(raw, key):
        raise ValueError("integrity check failed")
    body = _body(raw)
    if not body or len(body) % BLOCK_SIZE:
        raise ValueError("malformed ciphertext")
    payload = _xor(body, _keystream(key, _iv(raw), len(body)))
    try:
        plain = _unpad(payload)
        return plain.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid plaintext encoding") from exc


def encrypt(master: Any, field: str, tenant: str, value: str) -> bytes:
    """加密一个字段值；相同上下文的相同明文会得到逐字节相同的密文。"""
    problem = _scope_problem(field, tenant)
    if problem:
        raise ValueError("missing " + problem)
    if not isinstance(value, str):
        raise ValueError("value must be text")
    key = derive_field_key(master, field, tenant)
    return _seal(key, field, tenant, value)


def decrypt(master: Any, field: str, tenant: str, blob: Any) -> str:
    """解密一个字段值；上下文或完整性不成立时抛出 ValueError。"""
    problem = _scope_problem(field, tenant)
    if problem:
        raise ValueError("missing " + problem)
    key = derive_field_key(master, field, tenant)
    return _open(key, field, tenant, blob)


def validate_policy(policy: Any) -> list[str]:
    """返回策略缺少的保护项。"""
    if not isinstance(policy, dict):
        return ["policy"]
    problems: list[str] = []
    if not policy.get("master"):
        problems.append("master")
    for flag in _POLICY_FLAGS:
        if not policy.get(flag):
            problems.append(flag)
    return sorted(problems)


def field_batch(records: Iterable[dict], policy: dict) -> dict:
    """批量加解密，每条记录用自己的字段与租户独立派生密钥、独立处理。"""
    problems = validate_policy(policy)
    if problems:
        raise ValueError("invalid policy: " + ",".join(problems))
    master = policy["master"]
    results: list[dict] = []
    for record in list(records or []):
        if not isinstance(record, dict):
            raise ValueError("record must be a mapping")
        field = record.get("field")
        tenant = record.get("tenant")
        operation = record.get("op") or "encrypt"
        problem = _scope_problem(field, tenant)
        if problem:
            raise ValueError("record is missing " + problem)
        if operation == "encrypt":
            if not isinstance(record.get("value"), str):
                raise ValueError("value must be text")
            blob = encrypt(master, field, tenant, record["value"])
            results.append(
                {"op": "encrypt", "field": field, "tenant": tenant, "blob": blob}
            )
        elif operation == "decrypt":
            value = decrypt(master, field, tenant, record.get("blob"))
            results.append(
                {"op": "decrypt", "field": field, "tenant": tenant, "value": value}
            )
        else:
            raise ValueError("unsupported operation")
    return {"results": results, "count": len(results)}
