"""
Tests exercising the third-party APIs pcdcutils relies on (gen3, pycryptodome,
requests), so that dependency upgrades are caught by the test suite.
"""
import os
import time

import pytest
import requests
from unittest.mock import MagicMock, patch

from pcdcutils.client import FenceClientManager, GuppyManager
from pcdcutils.errors import Unauthorized
from pcdcutils.gen3 import Gen3RequestManager, SignaturePayload
from pcdcutils.signature import SignatureManager

KEYS = os.path.join(os.path.dirname(__file__), "keys")


def _key(name):
    return SignatureManager(os.path.join(KEYS, name)).get_key()


# --- pycryptodome: sign -> verify round trip --------------------------------

def test_sign_verify_roundtrip_with_public_key():
    private = SignatureManager(os.path.join(KEYS, "private_key1.pem"))
    signature = private.sign("hello")

    public = SignatureManager(os.path.join(KEYS, "public_key1.pem"))
    assert public.verify_signature(
        "hello", {"Signature": "signature " + signature}
    ) is True


def test_verify_rejects_wrong_key_and_tampered_payload():
    signature = SignatureManager(os.path.join(KEYS, "private_key1.pem")).sign("hello")
    headers = {"Signature": "signature " + signature}

    assert SignatureManager(os.path.join(KEYS, "public_key2.pem")).verify_signature(
        "hello", headers
    ) is False
    assert SignatureManager(os.path.join(KEYS, "public_key1.pem")).verify_signature(
        "tampered", headers
    ) is False


def test_gen3_request_manager_sign_and_validate():
    headers = {"Gen3-Service": "AMANUENSIS"}
    payload = SignaturePayload("POST", "http://x/test/path", headers, '{"a": 1}')
    signature = Gen3RequestManager(headers).make_gen3_signature(
        payload, {"AMANUENSIS_PRIVATE_KEY": _key("private_key1.pem")}
    )

    signed = {**headers, "Signature": "signature " + signature}
    config = {"AMANUENSIS_PUBLIC_KEY": _key("public_key1.pem")}
    assert Gen3RequestManager(signed).valid_gen3_signature(payload, config) is True

    bad_config = {"AMANUENSIS_PUBLIC_KEY": _key("public_key2.pem")}
    # legacy fallback returns False on a bad signature
    assert Gen3RequestManager(signed).valid_gen3_signature(payload, bad_config) is False


def test_gen3_request_manager_unconfigured_service_raises():
    headers = {"Gen3-Service": "AMANUENSIS"}
    with pytest.raises(Unauthorized):
        Gen3RequestManager(headers).make_gen3_signature("x", {})


# --- gen3: Gen3Auth via FenceClientManager (token endpoint mocked) ----------

def _token_response():
    resp = MagicMock()
    resp.status_code = 200
    resp.ok = True
    resp.json.return_value = {"access_token": "mock.jwt.token"}
    return resp


def test_fence_client_manager_authenticates_with_client_credentials():
    manager = FenceClientManager(
        base_url="https://example.org", client_id="id", client_secret="secret"
    )
    with patch("gen3.auth.requests.post", return_value=_token_response()) as post, \
            patch("gen3.auth.decode_token", return_value={"exp": time.time() + 3600}):
        manager.authenticate()

        assert manager.is_authenticated()
        assert manager.get_auth_token() == "mock.jwt.token"

    args, kwargs = post.call_args
    assert args[0].startswith("https://example.org/user/oauth2/token")
    assert "grant_type=client_credentials" in args[0]
    assert "scope=openid user" in args[0]
    assert kwargs["auth"] == ("id", "secret")


def test_fence_client_manager_invalid_config_does_not_authenticate():
    manager = FenceClientManager(base_url="https://example.org")
    manager.authenticate()
    assert not manager.is_authenticated()


def test_fence_client_manager_handles_gen3_auth_error(capsys):
    from gen3.auth import Gen3AuthError

    manager = FenceClientManager(
        base_url="https://example.org", client_id="id", client_secret="secret"
    )
    with patch("pcdcutils.client.Gen3Auth", side_effect=Gen3AuthError("nope")):
        manager.authenticate()

    assert not manager.is_authenticated()
    assert "AUTH ERROR" in capsys.readouterr().out


# --- requests: GuppyManager --------------------------------------------------

def _ok(json_value=None, text=""):
    resp = MagicMock()
    resp.raise_for_status.return_value = None
    resp.json.return_value = json_value
    resp.text = text
    return resp


def test_guppy_graphql_query_sends_auth_and_returns_json():
    guppy = GuppyManager("https://example.org", access_token="tok")
    with patch("pcdcutils.client.requests.post", return_value=_ok({"data": 1})) as post:
        assert guppy.graphql_query("query {}", {"filter": {}}) == {"data": 1}

    args, kwargs = post.call_args
    assert args[0] == "https://example.org/guppy/graphql/"
    assert kwargs["headers"]["Authorization"] == "bearer tok"
    assert kwargs["json"] == {"query": "query {}", "variables": {"filter": {}}}


def test_guppy_download_query_and_data_version():
    guppy = GuppyManager("https://example.org")
    with patch("pcdcutils.client.requests.post", return_value=_ok([{"a": 1}])) as post:
        assert guppy.download_query("subject", ["a"], None, None) == [{"a": 1}]
    assert post.call_args[1]["json"] == {
        "type": "subject", "fields": ["a"], "accessibility": "accessible"
    }

    with patch("pcdcutils.client.requests.get", return_value=_ok(text="42")):
        assert guppy.data_version() == "42"


def test_guppy_timeout_raises_pcdcutils_timeout():
    from pcdcutils.client import TimeoutError as PcdcTimeout

    guppy = GuppyManager("https://example.org")
    with patch(
        "pcdcutils.client.requests.post", side_effect=requests.exceptions.Timeout
    ):
        with pytest.raises(PcdcTimeout):
            guppy.graphql_query("query {}", {})


def test_guppy_http_error_is_reraised():
    guppy = GuppyManager("https://example.org")
    resp = _ok()
    resp.status_code = 500
    resp.text = "boom"
    resp.raise_for_status.side_effect = requests.HTTPError("500")
    with patch("pcdcutils.client.requests.post", return_value=resp):
        with pytest.raises(requests.HTTPError):
            guppy.graphql_query("query {}", {})


# --- base_url normalization --------------------------------------------------

@pytest.mark.parametrize("suffix", ["", "/", "//", "/\n"])
@pytest.mark.parametrize("base", ["https://example.org", "https://example.org/portal"])
def test_guppy_endpoints_ignore_trailing_slash(base, suffix):
    guppy = GuppyManager(base + suffix)

    assert guppy.graphql_endpoint == base + "/guppy/graphql/"
    assert guppy.download_endpoint == base + "/guppy/download/"
    assert guppy.data_version_endpoint == base + "/guppy/_data_version"


@pytest.mark.parametrize("base_url", [None, ""])
def test_guppy_requires_base_url(base_url):
    with pytest.raises(ValueError):
        GuppyManager(base_url)


def test_fence_token_url_has_no_double_slash():
    manager = FenceClientManager(
        base_url="https://example.org/", client_id="id", client_secret="secret"
    )
    with patch("gen3.auth.requests.post", return_value=_token_response()) as post, \
            patch("gen3.auth.decode_token", return_value={"exp": time.time() + 3600}):
        manager.authenticate()

    assert post.call_args[0][0].startswith("https://example.org/user/oauth2/token")
