import os

import pytest

from pcdcutils.errors import Unauthorized
from pcdcutils.signature import SignatureManager

KEYS = os.path.join(os.path.dirname(__file__), "keys")


def _manager(name):
    return SignatureManager(os.path.join(KEYS, name))


def _headers(key_name, payload):
    return {"Signature": "signature " + _manager(key_name).sign(payload)}


def test_each_verification_uses_the_signature_in_its_own_headers():
    manager = _manager("public_key1.pem")

    assert manager.verify_signature("hello", _headers("private_key1.pem", "hello")) is True
    # signed with a different key, so it must not pass on the previous signature
    assert manager.verify_signature("hello", _headers("private_key2.pem", "hello")) is False


def test_a_second_valid_request_is_accepted():
    manager = _manager("public_key1.pem")

    assert manager.verify_signature("first", _headers("private_key1.pem", "first")) is True
    assert manager.verify_signature("second", _headers("private_key1.pem", "second")) is True


def test_an_unsigned_request_is_rejected_after_a_signed_one():
    manager = _manager("public_key1.pem")
    assert manager.verify_signature("hello", _headers("private_key1.pem", "hello")) is True

    with pytest.raises(Unauthorized):
        manager.verify_signature("hello", {})


def test_own_signature_can_be_verified_without_headers():
    manager = _manager("private_key1.pem")
    manager.sign("hello")

    assert manager.verify_signature("hello") is True
