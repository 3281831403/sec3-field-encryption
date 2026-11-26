"""公开测试：手机号字段的确定性加密。"""

import pytest

from fenc import (
    TAG_SIZE,
    check_context,
    check_integrity,
    decrypt,
    derive_field_key,
    encrypt,
    field_batch,
)

MASTER = "public-master-key"
TENANT = "acme:prod"
FIELD = "contact.phone"
VALUE = "13800138000"
LONG_VALUE = "13800138000+ext-8891"
POLICY = {
    "master": MASTER,
    "field_binding": True,
    "tenant_binding": True,
    "integrity": True,
}


def test_derive_field_key_binds_field_and_tenant():
    base = derive_field_key(MASTER, FIELD, TENANT)

    assert len(base) == 32
    assert base == derive_field_key(MASTER, FIELD, TENANT)
    assert base != derive_field_key(MASTER, "contact.email", TENANT)
    assert base != derive_field_key(MASTER, "audit.phone", TENANT)
    assert base != derive_field_key(MASTER, FIELD, "acme:dev")


def test_encrypt_is_deterministic():
    first = encrypt(MASTER, FIELD, TENANT, VALUE)
    second = encrypt(MASTER, FIELD, TENANT, VALUE)

    assert first == second
    assert decrypt(MASTER, FIELD, TENANT, first) == VALUE


def test_context_binding_rejects_other_field():
    blob = encrypt(MASTER, FIELD, TENANT, VALUE)

    assert check_context(blob, FIELD, TENANT) is True
    assert check_context(blob, "contact.email", TENANT) is False
    with pytest.raises(ValueError):
        decrypt(MASTER, "contact.email", TENANT, blob)


def test_integrity_rejects_tampered_ciphertext():
    blob = encrypt(MASTER, FIELD, TENANT, LONG_VALUE)
    key = derive_field_key(MASTER, FIELD, TENANT)

    assert check_integrity(blob, key) is True

    tampered = bytearray(blob)
    tampered[-TAG_SIZE - 1] ^= 0x01
    assert check_integrity(bytes(tampered), key) is False


def test_batch_keeps_records_independent():
    records = [
        {"op": "encrypt", "field": FIELD, "tenant": TENANT, "value": VALUE},
        {
            "op": "encrypt",
            "field": "contact.email",
            "tenant": "globex:dev",
            "value": "ops@example.test",
        },
    ]

    results = field_batch(records, POLICY)["results"]

    assert results[0]["blob"] != results[1]["blob"]
    assert decrypt(MASTER, FIELD, TENANT, results[0]["blob"]) == VALUE
    assert (
        decrypt(MASTER, "contact.email", "globex:dev", results[1]["blob"])
        == "ops@example.test"
    )