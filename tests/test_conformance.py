"""Conformance tests pinning all 4 canonical Paymos SDK contract vectors
from ``plugins/sdk-conformance/contract.json``, RFC 3986 encode-before-sort
query canonicalization, raw unstripped path ID validation, dual-v1 webhook
rotation & hardening, RFC 9457 ProblemDetails parsing, and product-fact invariants.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import Any

import pytest

from dlt_paymos import (
    CRYPTO_CURRENCIES,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
    GOLD_BACKED_ASSETS,
    PAYMOS_BASE_URL,
    STABLECOINS,
    SUPPORTED_CURRENCIES,
    USER_AGENT,
    WITHDRAWAL_NETWORKS,
    ProblemDetails,
    SignedRequest,
    WebhookPayloadError,
    WebhookVerificationError,
    WebhookVerifier,
    __version__,
    build_webhook_signature_header,
    canonicalize_query,
    encode_path_segment,
    is_crypto_currency,
    is_deposit_network,
    is_deposit_only_network,
    is_fiat_currency,
    is_supported_currency,
    is_withdrawal_network,
    parse_problem_details,
    parse_webhook_signature_header,
    redact_secrets,
    sha256_hex,
    sign,
    sign_request,
    sign_webhook_payload,
    to_wire_network,
    validate_api_key,
    validate_api_secret,
    validate_path_id,
    validate_request_path,
    verify_webhook_signature_detailed,
)

# ── Canonical test vectors from plugins/sdk-conformance/contract.json ─────────


def test_contract_vector_1_post_signing() -> None:
    """Pin contract.json vectors.post_signing verbatim."""
    signed = sign_request(
        api_key="pk_test_key",
        api_secret="sk_test_secret",
        timestamp="1700000000",
        method="POST",
        path="/v1/invoices",
        query="",
        body='{"amount":"10.00"}',
    )
    assert signed.body_hash == "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53"
    assert signed.signature == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert (
        signed.authorization
        == "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    )
    assert signed.headers == {
        "Authorization": "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
        "X-Request-Timestamp": "1700000000",
    }


def test_contract_vector_2_post_empty_body_signing() -> None:
    """Pin contract.json vectors.post_empty_body_signing verbatim.

    Empty body hash MUST be empty string "" (never sha256("") = e3b0c442...).
    """
    assert sha256_hex(b"") == ""
    assert sha256_hex("") == ""
    assert sha256_hex(None) == ""

    signed = sign_request(
        api_key="pk_test_key",
        api_secret="sk_test_secret",
        timestamp="1700000000",
        method="POST",
        path="/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
        query="",
        body="",
    )
    assert signed.body_hash == ""
    assert signed.string_to_sign.endswith("\n")
    assert signed.signature == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    assert (
        signed.authorization
        == "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    )


def test_contract_vector_3_get_query_signing() -> None:
    """Pin contract.json vectors.get_query_signing verbatim (string and dict forms)."""
    expected_sig = "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="

    signed_from_str = sign_request(
        api_key="pk_test_key",
        api_secret="sk_test_secret",
        timestamp="1700000000",
        method="GET",
        path="/v1/invoices",
        query="?limit=50&project_id=prj%2Fa&status=paid&status=paid_over",
        body="",
    )
    assert signed_from_str.signature == expected_sig

    signed_from_dict = sign_request(
        api_key="pk_test_key",
        api_secret="sk_test_secret",
        timestamp=1700000000,
        method="get",
        path="/v1/invoices",
        query={
            "status": ["paid_over", "paid"],
            "project_id": "prj/a",
            "limit": 50,
            "ignored_none": None,
        },
        body=None,
    )
    assert signed_from_dict.signature == expected_sig
    assert signed_from_dict.string_to_sign == (
        "1700000000\nGET\n/v1/invoices\n?limit=50&project_id=prj%2Fa&status=paid&status=paid_over\n"
    )


def test_contract_vector_4_webhook_dual_v1() -> None:
    """Pin contract.json vectors.webhook verbatim (dual-v1 secret rotation)."""
    secret = "whsec_test_secret"
    raw_body = (
        '{"event_id":"evt_123","event_type":"invoice.paid","version":1,'
        '"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}'
    )
    expected_hex = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    header = (
        "t=1700000000,"
        "v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,"
        f"v1={expected_hex}"
    )

    assert sign_webhook_payload(secret, 1700000000, raw_body) == expected_hex
    assert WebhookVerifier.verify(
        raw_body.encode("utf-8"),
        header,
        secret,
        tolerance_seconds=300,
        now_seconds=1700000000,
    )

    detailed = verify_webhook_signature_detailed(
        raw_body.encode("utf-8"),
        header,
        secret,
        tolerance_seconds=300,
        now_seconds=1700000000,
    )
    assert detailed.valid is True
    assert detailed.matched_index == 1
    assert detailed.signature_count == 2
    assert detailed.skew_seconds == 0

    event = WebhookVerifier.construct_event(
        raw_body.encode("utf-8"),
        header,
        secret,
        tolerance_seconds=300,
        now_seconds=1700000000,
    )
    assert event["event_id"] == "evt_123"
    assert event["event_type"] == "invoice.paid"
    assert event["data"] == {"invoice_id": "inv_123"}


def test_contract_ton_webhook_vectors() -> None:
    """Verify synthetic TON raw and friendly webhook vectors from contract.json."""
    secret = "whsec_sdk_fixture"
    invoice_raw = (
        '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,'
        '"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid",'
        '"is_test":false,"payment":{"network":"TON","currency":"USDT",'
        '"address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e",'
        '"contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe",'
        '"expected":"10.50"}}}'
    )
    event_raw = WebhookVerifier.construct_event(
        invoice_raw.encode("utf-8"),
        "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
        secret,
        now_seconds=1700000000,
    )
    assert event_raw["data"]["payment"]["network"] == "TON"

    deposit_friendly = (
        '{"event_id":"evt_channel_deposit_friendly",'
        '"event_type":"payment_channel.deposit.confirmed","version":1,'
        '"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed",'
        '"is_test":false,"network":"TON","currency":"USDT","gross":"10.50",'
        '"contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs",'
        '"source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",'
        '"destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}'
    )
    event_dep = WebhookVerifier.construct_event(
        deposit_friendly.encode("utf-8"),
        "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
        secret,
        now_seconds=1700000000,
    )
    assert event_dep["data"]["gross"] == "10.50"


def test_contract_problem_details_vectors() -> None:
    """Verify RFC 9457 flat and multi-error ProblemDetails vectors from contract.json."""
    flat = parse_problem_details(
        '{"type":"about:blank","title":"Conflict","status":409,'
        '"detail":"Conflict.","code":"conflict","field":"client_request_id"}',
        status=409,
    )
    assert isinstance(flat, ProblemDetails)
    assert flat.type == "about:blank"
    assert flat.title == "Conflict"
    assert flat.status == 409
    assert flat.detail == "Conflict."
    assert flat.code == "conflict"
    assert flat.field == "client_request_id"
    assert flat.errors == ()

    multi = parse_problem_details(
        '{"type":"about:blank","title":"Bad Request","status":400,'
        '"detail":"Validation failed.","code":"validation_failed",'
        '"errors":[{"code":"field_required","field":"address","message":"Required."}]}',
        status=400,
    )
    assert isinstance(multi, ProblemDetails)
    assert multi.code == "validation_failed"
    assert multi.errors == ({"code": "field_required", "field": "address", "message": "Required."},)

    # Non-standard JSON NaN/Infinity rejected by parse_problem_details.
    assert parse_problem_details('{"title":"Bad","detail":NaN}', status=400) is None


# ── RFC 3986 Encode-Before-Sort Query Canonicalization ────────────────────────


def test_canonicalize_query_rfc3986_encode_before_sort() -> None:
    assert canonicalize_query(None) == ""
    assert canonicalize_query("") == ""
    assert canonicalize_query("?") == ""
    assert canonicalize_query({}) == ""

    # Literal '+' becomes '%2B', space becomes '%20', '/' becomes '%2F', unreserved '-._~' kept.
    encoded = canonicalize_query(
        {
            "z_key": "a+b c/d~e-f_g.h",
            "a_key": ["z", "a", "m"],
            "skip": None,
        }
    )
    assert encoded == "?a_key=a&a_key=m&a_key=z&z_key=a%2Bb%20c%2Fd~e-f_g.h"

    # String form preserves literal '+' as '%2B' and sorts repeated keys/values.
    from_str = canonicalize_query("status=paid_over&a=x+y&status=paid")
    assert from_str == "?a=x%2By&status=paid&status=paid_over"

    # Encode-before-sort: '%' (0x25) < '.' (0x2E), so 'a/' ('a%2F') precedes 'a.'
    assert canonicalize_query({"k": ["a.", "a/"]}) == "?k=a%2F&k=a."
    assert canonicalize_query("k=a.&k=a%2F") == "?k=a%2F&k=a."
    assert canonicalize_query({"a.": "2", "a/": "1"}) == "?a%2F=1&a.=2"
    assert canonicalize_query("a.=2&a%2F=1") == "?a%2F=1&a.=2"


@pytest.mark.parametrize(
    "bad_query",
    [
        "?a=1#frag",
        "?a=1\r\nb=2",
        "?a=1&",
        "?a=1&&b=2",
        "?a",
        "?=val",
        "?a=",
        "?a=%ZZ",
        "?a=%C0%AF",
        "?a=1?b=2",
        "?a=has space",
        {"a": True},
        {"a": []},
        {"a": ""},
        {"bad\nkey": "1"},
        {"a": "bad\x00val"},
    ],
)
def test_canonicalize_query_rejects_malformed_inputs(bad_query: Any) -> None:
    with pytest.raises((ValueError, TypeError)):
        canonicalize_query(bad_query)


# ── Raw Unstripped Path ID Validation ─────────────────────────────────────────


def test_validate_path_id_rejects_whitespace_and_traversal_without_stripping() -> None:
    assert validate_path_id("inv_74BPZFhr9qy9Uz2fbRkdJX", "invoice_id") == (
        "inv_74BPZFhr9qy9Uz2fbRkdJX"
    )
    assert validate_path_id("pch-1.2_3~4", "payment_channel_id") == "pch-1.2_3~4"

    for bad_id in [
        "",
        " ",
        " inv_1",
        "inv_1 ",
        "inv 1",
        "inv\t1",
        "inv\n1",
        ".",
        "..",
        "inv..1",
        "inv/1",
        "inv\\1",
        "inv%2f1",
        "inv?limit=1",
        "inv#frag",
        "inv;matrix=1",
        "inv_\u00e9",
        "inv_\x00",
        123,
        None,
    ]:
        with pytest.raises(ValueError):
            validate_path_id(bad_id, "invoice_id")


# ── Webhook Security, Replay & Secret Redaction ───────────────────────────────


def test_webhook_rotation_replay_overflow_and_payload_hardening() -> None:
    primary = "whsec_primary_key_1"
    secondary = "whsec_secondary_key_2"
    body = b'{"event_id":"evt_rot","event_type":"invoice.paid","version":1,"data":{}}'
    ts = 1_700_000_000

    header = build_webhook_signature_header(primary, ts, body, secondary_secret=secondary)
    assert WebhookVerifier.verify(body, header, primary, tolerance_seconds=300, now_seconds=ts)
    assert WebhookVerifier.verify(body, header, secondary, tolerance_seconds=300, now_seconds=ts)

    assert WebhookVerifier.verify(
        body, header, primary, tolerance_seconds=300, now_seconds=ts + 300
    )
    assert not WebhookVerifier.verify(
        body, header, primary, tolerance_seconds=300, now_seconds=ts + 301
    )
    assert not WebhookVerifier.verify(
        body, header, primary, tolerance_seconds=300, now_seconds=ts - 301
    )
    assert not WebhookVerifier.verify(
        body + b" ", header, primary, tolerance_seconds=300, now_seconds=ts
    )

    for bad_header in [
        None,
        "",
        "   ",
        "t=1700000000",
        "v1=" + "a" * 64,
        f"t=1700000000,t=1700000000,v1={'a' * 64}",
        f"t=01700000000,v1={'a' * 64}",
        f"t=0,v1={'a' * 64}",
        f"t=-1,v1={'a' * 64}",
        f"t=9999999999999,v1={'a' * 64}",
        "t=1700000000,v1=short",
        f"t=1700000000,v1={'g' * 64}",
        f"t=1700000000,v1={'a' * 64}\r\nX-Injected: 1",
        f"t=1700000000,,v1={'a' * 64}",
        f"t= 1700000000 ,v1={'a' * 64}",
    ]:
        assert parse_webhook_signature_header(bad_header) is None
        assert not WebhookVerifier.verify(body, bad_header, primary, now_seconds=ts)

    with pytest.raises(WebhookVerificationError) as exc_empty:
        WebhookVerifier.construct_event(body, header, "", now_seconds=ts)
    assert exc_empty.value.reason == "empty_secret"

    nan_body = b'{"amount": NaN}'
    nan_hdr = build_webhook_signature_header(primary, ts, nan_body)
    with pytest.raises(WebhookPayloadError) as exc_nan:
        WebhookVerifier.construct_event(nan_body, nan_hdr, primary, now_seconds=ts)
    assert exc_nan.value.reason == "invalid_json"


def test_redact_secrets_scrubs_headers_and_tokens() -> None:
    raw = (
        "Authorization: HMAC-SHA256 pk_live_abc:Base64Sig== "
        "secret=sk_live_topsecret wh=whsec_topsecret custom=my_custom_val"
    )
    cleaned = redact_secrets(raw, secrets=("my_custom_val",))
    assert "Base64Sig" not in cleaned
    assert "sk_live_topsecret" not in cleaned
    assert "whsec_topsecret" not in cleaned
    assert "my_custom_val" not in cleaned
    assert "HMAC-SHA256 [REDACTED]" in cleaned

    # Underscore-prefixed tokens (e.g. wgt_sk_test_*, prefix_whsec_*) are redacted while
    # unrelated alphanumeric words like "task_name" stay intact.
    underscore_raw = "token=wgt_sk_test_leak1 hook=prefix_whsec_leak2 ok=task_name"
    underscore_cleaned = redact_secrets(underscore_raw)
    assert "sk_test_leak1" not in underscore_cleaned
    assert "whsec_leak2" not in underscore_cleaned
    assert "wgt_[REDACTED]" in underscore_cleaned
    assert "prefix_[REDACTED]" in underscore_cleaned
    assert "ok=task_name" in underscore_cleaned

    # Explicit secrets are sorted by descending length so a shorter prefix cannot leak a suffix.
    overlap = redact_secrets(
        "val=abc_longer_suffix",
        secrets=("abc", "abc_longer_suffix"),
    )
    assert overlap == "val=[REDACTED]"
    assert "_longer_suffix" not in overlap

    # Case-insensitive env-prefixed secrets, whsec_*, and explicit secrets without mangling
    # ordinary words like desk_test_123, task_12345678, or uppercase bare SK_.
    case_raw = (
        "a=SK_TEST_TOPSECRET123 b=Sk_Live_Mixed99 c=RK_LIVE_PAYOUT99 "
        "d=WHSEC_UPPER_SECRET e=MY_SECRET_XYZ "
        "ok1=desk_test_123 ok2=task_12345678 ok3=SK_PLAIN_WORD"
    )
    case_cleaned = redact_secrets(case_raw, secrets=("my_secret_xyz",))
    for leaked in (
        "SK_TEST_TOPSECRET123",
        "Sk_Live_Mixed99",
        "RK_LIVE_PAYOUT99",
        "WHSEC_UPPER_SECRET",
        "MY_SECRET_XYZ",
    ):
        assert leaked not in case_cleaned
    assert "ok1=desk_test_123" in case_cleaned
    assert "ok2=task_12345678" in case_cleaned
    assert "ok3=SK_PLAIN_WORD" in case_cleaned

    # Single-pass replacement & placeholder immunity: explicit secret "RED" MUST NOT corrupt
    # "[REDACTED]" into "[[REDACTED]ACTED]" on first or repeated passes.
    placeholder_safe = redact_secrets("foo=secret_1 bar=RED", secrets=("secret_1", "RED"))
    assert placeholder_safe == "foo=[REDACTED] bar=[REDACTED]"
    assert redact_secrets(placeholder_safe, secrets=("secret_1", "RED")) == (
        "foo=[REDACTED] bar=[REDACTED]"
    )
    auth_and_red = redact_secrets(
        "Authorization: HMAC-SHA256 pk_live_abc:Base64Sig== bar=RED",
        secrets=("RED",),
    )
    assert auth_and_red == "Authorization: HMAC-SHA256 [REDACTED] bar=[REDACTED]"
    assert redact_secrets(auth_and_red, secrets=("RED",)) == (
        "Authorization: HMAC-SHA256 [REDACTED] bar=[REDACTED]"
    )


def test_signed_request_headers_immutable_and_repr_redacted() -> None:
    signed = sign_request(
        api_key="pk_test_key",
        api_secret="sk_test_secret",
        timestamp="1700000000",
        method="POST",
        path="/v1/invoices",
        query="",
        body='{"amount":"10.00"}',
    )
    assert isinstance(signed.headers, MappingProxyType)
    with pytest.raises(TypeError):
        signed.headers["Authorization"] = "tampered"  # type: ignore[index]

    for rendered in (repr(signed), str(signed)):
        assert signed.signature not in rendered
        assert signed.authorization not in rendered
        assert "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=" not in rendered
        assert "signature='[REDACTED]'" in rendered
        assert "HMAC-SHA256 [REDACTED]" in rendered

    # Non-Authorization headers in SignedRequest.__repr__ are also redacted.
    custom_signed = SignedRequest(
        timestamp="1700000000",
        body_hash="",
        string_to_sign="1700000000\nGET\n/v1/invoices\n\n",
        signature="sig_secret",
        authorization="HMAC-SHA256 pk_test_key:sig_secret",
        headers={
            "Authorization": "HMAC-SHA256 pk_test_key:sig_secret",
            "X-Debug": "SK_TEST_HEADER_SECRET",
        },
    )
    assert "SK_TEST_HEADER_SECRET" not in repr(custom_signed)
    assert "'X-Debug': '[REDACTED]'" in repr(custom_signed)


def test_validate_api_key_and_secret_reject_swapped_prefixes_and_whitespace() -> None:
    assert validate_api_key("pk_test_valid") == "pk_test_valid"
    assert validate_api_key("rk_live_valid") == "rk_live_valid"
    assert validate_api_secret("sk_test_valid") == "sk_test_valid"
    assert validate_api_secret("sk_live_valid") == "sk_live_valid"

    for bad_key in [
        "sk_live_swapped",
        "sk_test_swapped",
        "sk_swapped",
        "whsec_swapped",
        "SK_LIVE_UPPER",
        "WHSEC_UPPER",
    ]:
        with pytest.raises(ValueError):
            validate_api_key(bad_key)

    for bad_secret in [
        "",
        "   ",
        " sk_test_leading",
        "sk_test_trailing ",
        "sk_test_inner space",
        "sk_test_inner\ttab",
        "sk_test_inner\nnewline",
        "pk_live_swapped",
        "pk_test_swapped",
        "pk_swapped",
        "rk_live_swapped",
        "rk_test_swapped",
        "rk_swapped",
        "whsec_swapped",
        "PK_TEST_UPPER",
        "PK_UPPER",
        "RK_UPPER",
        "WHSEC_UPPER",
        "sk_live_",
        "sk_test_",
        "sk_",
    ]:
        with pytest.raises(ValueError):
            validate_api_secret(bad_secret)


def test_signing_exceptions_strip_cause_and_context() -> None:
    surrogate_secret = "sk_test_secret_\ud800_tail"
    with pytest.raises(ValueError) as exc_sec:
        validate_api_secret(surrogate_secret)
    assert exc_sec.value.__cause__ is None
    assert exc_sec.value.__context__ is None
    assert "sk_test_secret_" not in str(exc_sec.value)

    with pytest.raises(ValueError) as exc_sign_val:
        sign("sk_test_valid", "payload_\ud800")
    assert exc_sign_val.value.__cause__ is None
    assert exc_sign_val.value.__context__ is None
    with pytest.raises(TypeError):
        sign("sk_test_valid", 123)  # type: ignore[arg-type]

    with pytest.raises(ValueError) as exc_wh_sec:
        sign_webhook_payload("whsec_\ud800_secret", 1_700_000_000, b"{}")
    assert exc_wh_sec.value.__cause__ is None
    assert exc_wh_sec.value.__context__ is None

    with pytest.raises(ValueError) as exc_body:
        sha256_hex("body_\ud800_secret")
    assert exc_body.value.__cause__ is None
    assert exc_body.value.__context__ is None

    with pytest.raises(ValueError) as exc_seg:
        encode_path_segment("seg_\ud800")
    assert exc_seg.value.__cause__ is None
    assert exc_seg.value.__context__ is None

    for bad_q in [
        "?a=%ff",
        {"bad_\ud800": "1"},
        {"k": "bad_\ud800"},
        {"k": ["bad_\ud800"]},
    ]:
        with pytest.raises(ValueError) as exc_q:
            canonicalize_query(bad_q)
        assert exc_q.value.__cause__ is None
        assert exc_q.value.__context__ is None

    with pytest.raises(ValueError) as exc_path:
        validate_request_path("/v1/%ff")
    assert exc_path.value.__cause__ is None
    assert exc_path.value.__context__ is None

    wh_secret = "whsec_ctx_check"
    ts = 1_700_000_000
    bad_utf8_body = b"\xff\xfe"
    hdr_utf8 = build_webhook_signature_header(wh_secret, ts, bad_utf8_body)
    with pytest.raises(WebhookPayloadError) as exc_utf8:
        WebhookVerifier.construct_event(bad_utf8_body, hdr_utf8, wh_secret, now_seconds=ts)
    assert exc_utf8.value.__cause__ is None
    assert exc_utf8.value.__context__ is None

    bad_json_body = b"{invalid"
    hdr_json = build_webhook_signature_header(wh_secret, ts, bad_json_body)
    with pytest.raises(WebhookPayloadError) as exc_json:
        WebhookVerifier.construct_event(bad_json_body, hdr_json, wh_secret, now_seconds=ts)
    assert exc_json.value.__cause__ is None
    assert exc_json.value.__context__ is None


# ── Product Facts & Canonical Constant Invariants ─────────────────────────────


def test_product_fact_constants() -> None:
    assert __version__ == "1.0.0"
    assert PAYMOS_BASE_URL == "https://api.paymos.io"
    assert USER_AGENT == "paymos-dlt/1.0.0"

    assert STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert GOLD_BACKED_ASSETS == ("XAUT",)
    assert "XAUT" not in STABLECOINS
    assert CRYPTO_CURRENCIES == ("USDT", "USDC", "USD1", "DAI", "XAUT")
    assert len(FIAT_CURRENCIES) == 45
    assert len(SUPPORTED_CURRENCIES) == 50

    assert len(DEPOSIT_NETWORKS) == 13
    assert len(WITHDRAWAL_NETWORKS) == 11
    assert DEPOSIT_ONLY_NETWORKS == ("NEAR", "SUI")
    assert set(DEPOSIT_NETWORKS) - set(WITHDRAWAL_NETWORKS) == {"NEAR", "SUI"}

    for net in DEPOSIT_NETWORKS:
        assert is_deposit_network(net)
    for net in WITHDRAWAL_NETWORKS:
        assert is_withdrawal_network(net)
    for net in ("NEAR", "SUI"):
        assert is_deposit_network(net)
        assert is_deposit_only_network(net)
        assert not is_withdrawal_network(net)

    assert to_wire_network("TRON") == "TRC20"
    assert to_wire_network("TRC20") == "TRC20"
    assert to_wire_network("ETH") == "ERC20"
    assert to_wire_network("BSC") == "BEP20"
    assert to_wire_network("AVALANCHE") == "AVAX"
    assert to_wire_network("SOLANA") == "SOL"
    assert is_crypto_currency("XAUT")
    assert is_fiat_currency("USD")
    assert is_supported_currency("USDT")
    assert is_supported_currency("EUR")
    assert not is_supported_currency("BTC")
