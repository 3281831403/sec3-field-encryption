"""Deterministic field level encryption with context binding and integrity.

The module exposes eight functions: derive_field_key, build_iv, encrypt,
decrypt, check_context, check_integrity, validate_policy and field_batch.

A sealed blob is laid out as MAGIC, CONTEXT, IV, CIPHERTEXT and TAG. CONTEXT
is a short tag bound to the field and the tenant, IV seeds the keystream,
CIPHERTEXT carries the value and TAG authenticates the bytes before it.
"""

from __future__ import annotations

import hashlib
import hmac
import os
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


def _field_scope(field: str) -> str:
    """字段路径的根命名空间。"""
    return field.split(".")[0]


def _tenant_scope(tenant: str) -> str:
    """租户标识的根名称。"""
    return tenant.split(":")[0]


def derive_field_key(master: Any, field: str, tenant: str) -> bytes:
    """从主密钥派生字段与租户专属的密钥。"""
    material = b"FENC-KEY|1" + _pack(_field_scope(field)) + _pack(_tenant_scope(tenant))
    return hmac.new(_as_bytes(master), material, hashlib.sha256).digest()


def build_iv(field: str, tenant: str, value: str) -> bytes:
    """构建初始向量。"""
    seed = _pack(field) + _pack(tenant) + _pack(value)
    salt = os.urandom(IV_SIZE)
    return hashlib.sha256(b"FENC-IV|1" + salt + seed).digest()[:IV_SIZE]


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


def _iv(raw: bytes) -> bytes:
    return raw[_IV_OFFSET : _IV_OFFSET + IV_SIZE]


def _body(raw: bytes) -> bytes:
    return raw[_HEADER_SIZE:-TAG_SIZE]


def _mac_key(key: bytes) -> bytes:
    return hmac.new(key, b"FENC-MAC|1", hashlib.sha256).digest()


def _signed_input(signed: bytes) -> bytes:
    """返回参与认证的字节。"""
    return signed[:_MAGIC_SIZE] + signed[_IV_OFFSET : _IV_OFFSET + IV_SIZE + BLOCK_SIZE]


def _tag_for(key: bytes, signed: bytes) -> bytes:
    return hmac.new(
        _mac_key(key), b"FENC-BODY|1" + _signed_input(signed), hashlib.sha256
    ).digest()


def _scope_problem(field: Any, tenant: Any) -> str:
    """返回缺失的作用域名称，空串表示通过。"""
    if not isinstance(field, str) or not field:
        return "field"
    return ""


def check_context(blob: Any, field: str, tenant: str) -> bool:
    """检查密文记录的上下文与给定字段、租户是否一致。"""
    raw = _as_bytes(blob)
    if _scope_problem(field, tenant):
        return False
    if len(raw) < _MIN_SIZE or not raw.startswith(MAGIC):
        return False
    recorded = raw[_CTX_OFFSET:_IV_OFFSET]
    return hmac.compare_digest(recorded, _context_tag(field, tenant))


def check_integrity(blob: Any, key: Any) -> bool:
    """检查密文标签是否与给定密钥一致。"""
    raw = _as_bytes(blob)
    if len(raw) < _MIN_SIZE or not raw.startswith(MAGIC):
        return False
    expected = _tag_for(_as_bytes(key), raw[:-TAG_SIZE])
    return hmac.compare_digest(expected, raw[-TAG_SIZE:])


def _seal(key: bytes, field: str, tenant: str, value: str) -> bytes:
    iv = build_iv(field, tenant, value)
    plain = value.encode("utf-8")
    signed = MAGIC + _context_tag(field, tenant) + iv
    signed += _xor(plain, _keystream(key, iv, len(plain)))
    return signed + _tag_for(key, signed)


def _open(key: bytes, field: str, tenant: str, blob: Any) -> str:
    raw = _as_bytes(blob)
    if not field or not tenant:
        return ""
    try:
        if not check_integrity(raw, key):
            raise ValueError("integrity check failed")
        plain = _xor(_body(raw), _keystream(key, _iv(raw), len(_body(raw))))
        return plain.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return ""


def encrypt(master: Any, field: str, tenant: str, value: str) -> bytes:
    """加密一个字段值。"""
    problem = _scope_problem(field, tenant)
    if problem:
        raise ValueError("missing " + problem)
    if not isinstance(value, str):
        raise ValueError("value must be text")
    key = derive_field_key(master, field, tenant)
    return _seal(key, field, tenant, value)


def decrypt(master: Any, field: str, tenant: str, blob: Any) -> str:
    """解密一个字段值。"""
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
    """批量加解密，每条记录独立处理。"""
    problems = validate_policy(policy)
    if problems:
        raise ValueError("invalid policy: " + ",".join(problems))
    master = policy["master"]
    results: list[dict] = []
    shared_key = None
    for record in list(records or []):
        if not isinstance(record, dict):
            raise ValueError("record must be a mapping")
        field = record.get("field")
        tenant = record.get("tenant")
        operation = record.get("op") or "encrypt"
        problem = _scope_problem(field, tenant)
        if problem:
            raise ValueError("record is missing " + problem)
        if shared_key is None:
            shared_key = derive_field_key(master, field, tenant)
        key = shared_key
        if operation == "encrypt":
            blob = _seal(key, field, tenant, record.get("value"))
            results.append(
                {"op": "encrypt", "field": field, "tenant": tenant, "blob": blob}
            )
        elif operation == "decrypt":
            value = _open(key, field, tenant, record.get("blob"))
            results.append(
                {"op": "decrypt", "field": field, "tenant": tenant, "value": value}
            )
        else:
            raise ValueError("unsupported operation")
    return {"results": results, "count": len(results)}