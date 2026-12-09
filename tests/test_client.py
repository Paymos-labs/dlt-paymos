"""Unit tests for PaymosClient (requests.Session transport, HTTPS/anti-SSRF guards,
key-scope enforcement, retry/Retry-After logic, strict JSON parsing, RFC 9457
ProblemDetails errors, secret redaction, and pagination loop guards).
"""

from __future__ import annotations

import io
import json
from collections.abc import Callable
from typing import Any

import pytest
import requests
from requests.adapters import BaseAdapter

from dlt_paymos import (
    MAX_RESPONSE_BYTES,
    MAX_RETRY_DELAY_SECONDS,
    PAYMOS_TIMESTAMP_HEADER,
    USER_AGENT,
    PaymosApiError,
    PaymosAuthenticationError,
    PaymosClient,
    PaymosConfigurationError,
    PaymosConflictError,
    PaymosError,
    PaymosGoneError,
    PaymosNotFoundError,
    PaymosPermissionError,
    PaymosRateLimitError,
    PaymosScopeError,
    PaymosServerError,
    PaymosUnavailableError,
    PaymosValidationError,
    build_api_error,
    parse_retry_after_seconds,
)


class _MockResponseAdapter(BaseAdapter):
    """Deterministic requests adapter recording send kwargs and returning fake responses."""

    def __init__(
        self,
        handler: Callable[[requests.PreparedRequest], requests.Response],
    ) -> None:
        super().__init__()
        self._handler = handler
        self.calls: list[dict[str, Any]] = []

    def send(
        self,
        request: requests.PreparedRequest,
        stream: bool = False,
        timeout: float | tuple[float, float] | tuple[float, None] | None = None,
        verify: bool | str = True,
        cert: bytes | str | tuple[bytes | str, bytes | str] | None = None,
        proxies: Any = None,
    ) -> requests.Response:
        self.calls.append(
            {
                "method": request.method,
                "url": request.url,
                "path_url": request.path_url,
                "headers": dict(request.headers),
                "body": request.body,
                "stream": stream,
                "timeout": timeout,
                "verify": verify,
            }
        )
        resp = self._handler(request)
        if resp.request is None:
            resp.request = request
        if not resp.url and request.url:
            resp.url = request.url
        return resp

    def close(self) -> None:
        return None


def _make_response(
    status_code: int = 200,
    *,
    json_data: Any = None,
    raw_bytes: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> requests.Response:
    resp = requests.Response()
    resp.status_code = status_code
    if raw_bytes is not None:
        payload = raw_bytes
    elif json_data is not None:
        payload = json.dumps(json_data).encode("utf-8")
    else:
        payload = b""
    resp.raw = io.BytesIO(payload)
    resp.headers.update({"Content-Type": "application/json", **(headers or {})})
    return resp


def _mock_session(
    handler: Callable[[requests.PreparedRequest], requests.Response],
) -> tuple[requests.Session, _MockResponseAdapter]:
    session = requests.Session()
    adapter = _MockResponseAdapter(handler)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session, adapter


# ── Strict base_url HTTPS / anti-SSRF validation ──────────────────────────────


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://api.paymos.io",
        "https://user:pass@api.paymos.io",
        "https://api.paymos.io/v1",
        "https://api.paymos.io?a=1",
        "https://api.paymos.io#frag",
        "https://api.paymos.io\r\nX-Injected: 1",
        "https://localhost",
        "https://127.0.0.1",
        "https://10.0.0.1",
        "https://169.254.169.254",
        "https://192.168.1.1",
        "https://[::1]",
        "https://metadata.google.internal",
        "https://service.local",
        " https://api.paymos.io ",
    ],
)
def test_client_rejects_invalid_base_urls(bad_url: str) -> None:
    with pytest.raises(PaymosConfigurationError):
        PaymosClient(api_key="pk_test_1", api_secret="sk_test_1", base_url=bad_url)


def test_client_normalizes_valid_base_url_and_redacts_repr() -> None:
    secret = "sk_live_super_secret_do_not_leak"
    payout_secret = "sk_live_payout_secret_do_not_leak"
    with PaymosClient(
        api_key="pk_live_1234567890",
        api_secret=secret,
        payout_api_key="rk_live_0987654321",
        payout_api_secret=payout_secret,
        base_url="https://API.PAYMOS.IO:443/",
    ) as client:
        assert client.base_url == "https://api.paymos.io"
        for rendered in (repr(client), str(client)):
            assert secret not in rendered
            assert payout_secret not in rendered
            assert "[REDACTED]" in rendered
            assert "pk_live_***" in rendered
            assert "rk_live_***" in rendered


# ── Strict Key-Scope Enforcement (Fails Closed Locally) ───────────────────────


def test_cross_scope_calls_fail_closed_before_any_http_request() -> None:
    session, adapter = _mock_session(lambda _req: _make_response(200, json_data={}))

    # 1. Payment key (pk_*) calling Payout endpoint (get_balances) -> PaymosScopeError.
    pay_only = PaymosClient(api_key="pk_test_1", api_secret="sk_test_1", session=session)
    with pytest.raises(PaymosScopeError):
        pay_only.get_balances()

    # 2. Payout key (rk_*) passed in api_key calling Payment endpoints -> PaymosScopeError.
    rk_in_pay = PaymosClient(api_key="rk_test_1", api_secret="sk_test_1", session=session)
    with pytest.raises(PaymosScopeError):
        rk_in_pay.list_invoices()
    with pytest.raises(PaymosScopeError):
        rk_in_pay.list_payment_channels()
    with pytest.raises(PaymosScopeError):
        rk_in_pay.list_payment_channel_deposits()

    # 3. Payment key (pk_*) passed in payout_api_key calling get_balances -> PaymosScopeError.
    pk_in_payout = PaymosClient(
        api_key="pk_test_1",
        api_secret="sk_test_1",
        payout_api_key="pk_test_wrong",
        payout_api_secret="sk_test_2",
        session=session,
    )
    with pytest.raises(PaymosScopeError):
        pk_in_payout.get_balances()

    # 4. Unrecognized prefix -> PaymosScopeError.
    bad_prefix = PaymosClient(api_key="ak_test_unknown", api_secret="sk_test_1", session=session)
    with pytest.raises(PaymosScopeError):
        bad_prefix.list_invoices()

    # 5. Missing credentials -> PaymosScopeError.
    empty_client = PaymosClient(session=session)
    with pytest.raises(PaymosScopeError):
        empty_client.list_invoices()
    with pytest.raises(PaymosScopeError):
        empty_client.get_balances()

    # Zero HTTP requests were ever attempted!
    assert adapter.calls == []


# ── Exact Wire Signing, Raw Path ID Validation, & Strict Transport Flags ─────


def test_wire_signing_matches_contract_vector_and_enforces_tls() -> None:
    session, adapter = _mock_session(
        lambda _req: _make_response(200, json_data={"items": [], "next_cursor": None})
    )
    client = PaymosClient(
        api_key="pk_test_key",
        api_secret="sk_test_secret",
        session=session,
        clock=lambda: 1700000000.0,
    )

    client.list_invoices(
        project_id="prj/a",
        status=["paid_over", "paid"],
        limit=50,
    )

    assert len(adapter.calls) == 1
    call = adapter.calls[0]
    assert call["verify"] is True
    assert call["stream"] is True
    assert (
        call["path_url"] == "/v1/invoices?limit=50&project_id=prj%2Fa&status=paid&status=paid_over"
    )
    assert call["headers"]["User-Agent"] == USER_AGENT
    assert call["headers"][PAYMOS_TIMESTAMP_HEADER] == "1700000000"
    assert (
        call["headers"]["Authorization"]
        == "HMAC-SHA256 pk_test_key:O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="
    )


def test_path_id_validation_fails_closed_before_http_request() -> None:
    session, adapter = _mock_session(lambda _req: _make_response(200, json_data={}))
    client = PaymosClient(api_key="pk_test_1", api_secret="sk_test_1", session=session)

    for bad_id in [" inv_1", "inv_1 ", "../other", "inv/1", "inv%2f1", "inv?x=1", "inv#h"]:
        with pytest.raises(PaymosConfigurationError):
            client.get_invoice(bad_id)
        with pytest.raises(PaymosConfigurationError):
            client.get_payment_channel(bad_id)
        with pytest.raises(PaymosConfigurationError):
            client.get_payment_channel_deposit(bad_id)

    assert adapter.calls == []


# ── Retries, Retry-After, & Non-Idempotent Safety ─────────────────────────────


def test_get_retries_on_429_respecting_retry_after_and_5xx_and_transport() -> None:
    sleeps: list[float] = []
    now_ts = [1700000000.0]

    def clock() -> float:
        val = now_ts[0]
        now_ts[0] += 1.0
        return val

    responses: list[Any] = [
        _make_response(
            429,
            json_data={"title": "Too Many Requests", "status": 429},
            headers={"Retry-After": "4"},
        ),
        _make_response(503, json_data={"title": "Service Unavailable", "status": 503}),
        _make_response(200, json_data={"server_time": 1700000002}),
    ]

    def handler(_req: requests.PreparedRequest) -> requests.Response:
        nxt = responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    session, adapter = _mock_session(handler)
    client = PaymosClient(
        api_key="pk_test_1",
        api_secret="sk_test_1",
        max_retries=2,
        base_delay_seconds=0.15,
        session=session,
        clock=clock,
        sleep=sleeps.append,
    )

    result = client.get_time()
    assert result == {"server_time": 1700000002}
    assert len(adapter.calls) == 3
    assert sleeps == [4.0, 0.3]

    # Retry-After capped at MAX_RETRY_DELAY_SECONDS (30s) + HTTP-date parsing.
    assert parse_retry_after_seconds({"Retry-After": "9999999999999"}) is not None
    http_date_sec = parse_retry_after_seconds(
        {"Retry-After": "Tue, 14 Nov 2023 22:13:30 GMT"},
        now=1700000000.0,
    )
    assert http_date_sec == pytest.approx(10.0)


def test_get_retries_on_connection_error_and_post_does_not_retry_5xx() -> None:
    sleeps: list[float] = []
    attempts = {"get": 0, "post": 0}

    def handler(req: requests.PreparedRequest) -> requests.Response:
        if req.method == "GET":
            attempts["get"] += 1
            if attempts["get"] == 1:
                raise requests.exceptions.ConnectionError("transient network reset")
            return _make_response(200, json_data={"server_time": 1700000001})
        attempts["post"] += 1
        return _make_response(500, json_data={"title": "Internal Error", "status": 500})

    session, _ = _mock_session(handler)
    client = PaymosClient(
        api_key="pk_test_1",
        api_secret="sk_test_1",
        max_retries=2,
        base_delay_seconds=0.1,
        session=session,
        clock=lambda: 1700000000.0,
        sleep=sleeps.append,
    )

    assert client.get_time() == {"server_time": 1700000001}
    assert attempts["get"] == 2
    assert sleeps == [0.1]

    with pytest.raises(PaymosServerError):
        client.request("POST", "/v1/invoices", scope="payment", payload={"amount": "10.00"})
    assert attempts["post"] == 1


# ── Strict JSON (NaN/Infinity), Size Limit, & RFC 9457 Error Hierarchy ────────


@pytest.mark.parametrize(
    "raw_json", [b'{"value": NaN}', b'{"value": Infinity}', b'{"value": -Infinity}']
)
def test_strict_json_rejects_nan_and_infinity(raw_json: bytes) -> None:
    session, _ = _mock_session(lambda _req: _make_response(200, raw_bytes=raw_json))
    client = PaymosClient(api_key="pk_test_1", api_secret="sk_test_1", session=session)
    with pytest.raises(PaymosError, match="invalid JSON"):
        client.get_time()


def test_response_size_cap_enforced() -> None:
    session, _ = _mock_session(
        lambda _req: _make_response(
            200,
            raw_bytes=b"{}",
            headers={"Content-Length": str(MAX_RESPONSE_BYTES + 1)},
        )
    )
    client = PaymosClient(api_key="pk_test_1", api_secret="sk_test_1", session=session)
    with pytest.raises(PaymosError, match="maximum allowed size"):
        client.get_time()


@pytest.mark.parametrize(
    ("status", "expected_cls"),
    [
        (400, PaymosValidationError),
        (401, PaymosAuthenticationError),
        (403, PaymosPermissionError),
        (404, PaymosNotFoundError),
        (409, PaymosConflictError),
        (410, PaymosGoneError),
        (429, PaymosRateLimitError),
        (500, PaymosServerError),
        (503, PaymosUnavailableError),
        (418, PaymosApiError),
    ],
)
def test_rfc9457_error_hierarchy_and_unicode_escape_secret_redaction(
    status: int,
    expected_cls: type[PaymosApiError],
) -> None:
    secret = "sk_test_secret_leak_check"
    escaped_secret = r"\u0073k_test_secret_leak_check"
    raw = (
        f'{{"type":"about:blank","title":"Error","status":{status},'
        f'"detail":"Leak attempt: {escaped_secret} and HMAC-SHA256 pk_test_1:SIG==",'
        f'"code":"err_{status}","field":"amount"}}'
    ).encode()

    session, _ = _mock_session(
        lambda _req: _make_response(
            status,
            raw_bytes=raw,
            headers={"Authorization": "HMAC-SHA256 pk_test_1:LEAKED", "X-Trace": secret},
        )
    )
    client = PaymosClient(
        api_key="pk_test_1",
        api_secret=secret,
        max_retries=0,
        session=session,
    )

    with pytest.raises(expected_cls) as exc_info:
        client.list_invoices()

    err = exc_info.value
    assert err.status == status
    assert err.code == f"err_{status}"
    assert err.field == "amount"
    assert err.problem is not None
    assert "authorization" not in err.headers
    for text in (str(err), err.raw_body, err.detail or "", err.headers.get("x-trace", "")):
        assert secret not in text
        assert "SIG==" not in text
        assert "[REDACTED]" in text


# ── Repeated-Cursor Loop Guard & Pre-Yield Validation ─────────────────────────


def test_iter_invoices_and_channels_guard_against_repeated_cursor() -> None:
    def inv_handler(_req: requests.PreparedRequest) -> requests.Response:
        return _make_response(
            200,
            json_data={"items": [{"invoice_id": "inv_1"}], "next_cursor": "stuck_cursor"},
        )

    session, _ = _mock_session(inv_handler)
    client = PaymosClient(api_key="pk_test_1", api_secret="sk_test_1", session=session)

    with pytest.raises(PaymosError, match="repeated pagination cursor"):
        list(client.iter_invoices())

    with pytest.raises(PaymosError, match="repeated pagination cursor"):
        list(client.iter_payment_channels())


def test_iter_validates_items_and_cursor_before_yielding() -> None:
    # 1. Non-dict item in items -> raises BEFORE yielding even the valid first item.
    session_bad_item, _ = _mock_session(
        lambda _req: _make_response(
            200,
            json_data={"items": [{"invoice_id": "inv_valid"}, "not-a-dict"], "next_cursor": None},
        )
    )
    client_bad_item = PaymosClient(
        api_key="pk_test_1", api_secret="sk_test_1", session=session_bad_item
    )
    yielded_inv: list[dict[str, Any]] = []
    with pytest.raises(PaymosError, match="malformed"):
        for item in client_bad_item.iter_invoices():
            yielded_inv.append(item)
    assert yielded_inv == []

    yielded_ch: list[dict[str, Any]] = []
    with pytest.raises(PaymosError, match="malformed"):
        for item in client_bad_item.iter_payment_channels():
            yielded_ch.append(item)
    assert yielded_ch == []

    # 2. Missing or null items -> fail closed with PaymosError.
    for missing_payload in ({}, {"items": None, "next_cursor": None}):
        session_missing, _ = _mock_session(
            lambda _req, mp=missing_payload: _make_response(200, json_data=mp)
        )
        client_missing = PaymosClient(
            api_key="pk_test_1", api_secret="sk_test_1", session=session_missing
        )
        with pytest.raises(PaymosError, match="malformed"):
            list(client_missing.iter_invoices())
        with pytest.raises(PaymosError, match="malformed"):
            list(client_missing.iter_payment_channels())

    # 3. Whitespace, embedded/unicode whitespace, control chars, or lone surrogates in next_cursor
    #    -> raises BEFORE yielding any row.
    for bad_cursor in [
        "   ",
        "cur\r\n",
        "cur\x00",
        " leading ",
        "cur 1",
        "cur\u00a01",
        "cur\u20281",
        "cur_\ud800",
        123,
    ]:
        session_bad_cur, _ = _mock_session(
            lambda _req, bc=bad_cursor: _make_response(
                200,
                raw_bytes=(
                    b'{"items":[{"id":"row_1"}],"next_cursor":"cur_\\ud800"}'
                    if bc == "cur_\ud800"
                    else None
                ),
                json_data=(
                    None if bc == "cur_\ud800" else {"items": [{"id": "row_1"}], "next_cursor": bc}
                ),
            )
        )
        client_bad_cur = PaymosClient(
            api_key="pk_test_1", api_secret="sk_test_1", session=session_bad_cur
        )
        seen_rows: list[dict[str, Any]] = []
        with pytest.raises(PaymosError, match="invalid pagination cursor") as exc_bad_cur:
            for item in client_bad_cur.iter_invoices():
                seen_rows.append(item)
        assert seen_rows == []
        assert exc_bad_cur.value.__cause__ is None
        assert exc_bad_cur.value.__context__ is None

    # 4. Repeated cursor on page 2 -> raises BEFORE yielding page 2 rows.
    pages = [
        {"items": [{"invoice_id": "inv_p1"}], "next_cursor": "cur_1"},
        {"items": [{"invoice_id": "inv_p2_should_not_yield"}], "next_cursor": "cur_1"},
    ]
    session_rep, _ = _mock_session(lambda _req: _make_response(200, json_data=pages.pop(0)))
    client_rep = PaymosClient(api_key="pk_test_1", api_secret="sk_test_1", session=session_rep)
    emitted: list[dict[str, Any]] = []
    with pytest.raises(PaymosError, match="repeated pagination cursor"):
        for item in client_rep.iter_invoices():
            emitted.append(item)
    assert emitted == [{"invoice_id": "inv_p1"}]


# ── Live/Test Parity, Swapped Credentials, Project Default, Redirects & Streams


def test_client_enforces_live_test_environment_parity() -> None:
    mismatched_configs: list[dict[str, Any]] = [
        {"api_key": "pk_live_1", "api_secret": "sk_test_1"},
        {"api_key": "pk_test_1", "api_secret": "sk_live_1"},
        {"api_key": "pk_live_1", "api_secret": "SK_TEST_1"},
        {"api_key": "pk_test_1", "api_secret": "Sk_Live_1"},
        {"api_key": "PK_LIVE_1", "api_secret": "sk_test_1"},
        {"api_key": "rk_live_1", "api_secret": "sk_test_1"},
        {"api_key": "rk_test_1", "api_secret": "sk_live_1"},
        {
            "api_key": "pk_test_1",
            "api_secret": "sk_test_1",
            "payout_api_key": "rk_live_1",
            "payout_api_secret": "sk_live_1",
        },
        {
            "api_key": "pk_test_1",
            "api_secret": "sk_test_1",
            "payout_api_key": "RK_LIVE_1",
            "payout_api_secret": "SK_LIVE_1",
        },
        {
            "api_key": "pk_live_1",
            "api_secret": "sk_live_1",
            "payout_api_key": "rk_test_1",
            "payout_api_secret": "sk_test_1",
        },
        {
            "api_key": "pk_live_1",
            "api_secret": "sk_live_1",
            "payout_api_key": "rk_live_1",
            "payout_api_secret": "sk_test_1",
        },
    ]
    for cfg in mismatched_configs:
        with pytest.raises(PaymosScopeError):
            PaymosClient(**cfg)


def test_build_api_error_redacts_uppercase_leaks_and_header_keys() -> None:
    err = build_api_error(
        400,
        '{"title":"Bad Request","status":400,'
        '"detail":"Leak SK_TEST_TOPSECRET123 WHSEC_UPPER_SECRET MY_SECRET_XYZ"}',
        headers={"X-SK_TEST_HDRKEY": "WHSEC_HDRVAL", "X-RED": "RED"},
        secrets_to_redact=("my_secret_xyz", "RED"),
    )
    assert isinstance(err, PaymosValidationError)
    for rendered in (str(err), err.raw_body, err.detail or ""):
        assert "SK_TEST_TOPSECRET123" not in rendered
        assert "WHSEC_UPPER_SECRET" not in rendered
        assert "MY_SECRET_XYZ" not in rendered
        assert "[REDACTED]" in rendered
        assert "[[REDACTED]" not in rendered
    assert all("sk_test_hdrkey" not in k.lower() for k in err.headers)
    assert all("WHSEC_HDRVAL" not in v for v in err.headers.values())
    assert err.headers.get("x-[REDACTED]") == "[REDACTED]"


def test_retry_backoff_exponent_capped_for_large_retry_counts() -> None:
    sleeps: list[float] = []
    attempts = {"n": 0}

    def handler(_req: requests.PreparedRequest) -> requests.Response:
        attempts["n"] += 1
        if attempts["n"] <= 35:
            return _make_response(503, json_data={"title": "Busy", "status": 503})
        return _make_response(200, json_data={"server_time": 1700000099})

    session, _ = _mock_session(handler)
    client = PaymosClient(
        api_key="pk_test_1",
        api_secret="sk_test_1",
        max_retries=40,
        base_delay_seconds=0.15,
        session=session,
        sleep=sleeps.append,
    )
    assert client.get_time() == {"server_time": 1700000099}
    assert len(sleeps) == 35
    assert sleeps[-1] == MAX_RETRY_DELAY_SECONDS


def test_client_rejects_swapped_key_secret_and_strips_exception_chain() -> None:
    swapped_secret = "sk_test_swapped_do_not_leak"
    with pytest.raises(PaymosConfigurationError) as exc_swap:
        PaymosClient(api_key=swapped_secret, api_secret="pk_test_swapped")
    assert exc_swap.value.__cause__ is None
    assert exc_swap.value.__context__ is None
    assert swapped_secret not in str(exc_swap.value)

    surrogate_secret = "sk_test_surrogate_\ud800_secret"
    with pytest.raises(PaymosConfigurationError) as exc_surrogate:
        PaymosClient(api_key="pk_test_1", api_secret=surrogate_secret)
    assert exc_surrogate.value.__cause__ is None
    assert exc_surrogate.value.__context__ is None
    assert "sk_test_surrogate_" not in str(exc_surrogate.value)


def test_client_project_id_default_and_override_on_list_methods() -> None:
    session, adapter = _mock_session(
        lambda _req: _make_response(200, json_data={"items": [], "next_cursor": None})
    )
    client = PaymosClient(
        api_key="pk_test_1",
        api_secret="sk_test_1",
        project_id="prj_default",
        session=session,
    )

    client.list_invoices()
    list(client.iter_invoices())
    client.list_payment_channels()
    list(client.iter_payment_channels())
    client.list_payment_channel_deposits()

    assert [call["path_url"] for call in adapter.calls] == [
        "/v1/invoices?project_id=prj_default",
        "/v1/invoices?limit=100&project_id=prj_default",
        "/v1/payment-channels?project_id=prj_default",
        "/v1/payment-channels?limit=100&project_id=prj_default",
        "/v1/payment-channel-deposits?project_id=prj_default",
    ]

    adapter.calls.clear()
    client.list_invoices(project_id="prj_override")
    client.list_payment_channels(project_id="prj_override")
    client.list_payment_channel_deposits(project_id="prj_override")
    assert [call["path_url"] for call in adapter.calls] == [
        "/v1/invoices?project_id=prj_override",
        "/v1/payment-channels?project_id=prj_override",
        "/v1/payment-channel-deposits?project_id=prj_override",
    ]


def test_client_transport_decode_and_payload_errors_strip_cause_context_and_redact() -> None:
    secret = "sk_test_super_secret_transport"

    # 1. Payload UnicodeEncodeError: __cause__ and __context__ are None, secret redacted.
    session_noop, _ = _mock_session(lambda _req: _make_response(200, json_data={}))
    client_noop = PaymosClient(
        api_key="pk_test_1", api_secret=secret, max_retries=0, session=session_noop
    )
    with pytest.raises(PaymosConfigurationError) as exc_payload:
        client_noop.request(
            "POST",
            "/v1/invoices",
            scope="payment",
            payload={"note": f"{secret}_\ud800"},
        )
    assert exc_payload.value.__cause__ is None
    assert exc_payload.value.__context__ is None
    assert secret not in str(exc_payload.value)

    # 2. RequestException carrying live PreparedRequest with Authorization header.
    def fail_send(req: requests.PreparedRequest) -> requests.Response:
        auth = req.headers.get("Authorization", "")
        raise requests.exceptions.ConnectionError(
            f"boom header={auth} secret={secret}",
            request=req,
        )

    session_send, _ = _mock_session(fail_send)
    client_send = PaymosClient(
        api_key="pk_test_1", api_secret=secret, max_retries=0, session=session_send
    )
    with pytest.raises(PaymosError) as exc_send:
        client_send.list_invoices()
    assert exc_send.value.__cause__ is None
    assert exc_send.value.__context__ is None
    assert secret not in str(exc_send.value)
    assert "pk_test_1:" not in str(exc_send.value)
    assert "[REDACTED]" in str(exc_send.value)

    # 3. ContentDecodingError from session.send -> stripped & redacted.
    def fail_decode(req: requests.PreparedRequest) -> requests.Response:
        raise requests.exceptions.ContentDecodingError(f"bad gzip {secret}", request=req)

    session_dec, _ = _mock_session(fail_decode)
    client_dec = PaymosClient(
        api_key="pk_test_1", api_secret=secret, max_retries=0, session=session_dec
    )
    with pytest.raises(PaymosError) as exc_dec:
        client_dec.list_invoices()
    assert exc_dec.value.__cause__ is None
    assert exc_dec.value.__context__ is None
    assert secret not in str(exc_dec.value)

    # 4. Mid-stream RequestException & ContentDecodingError from response.iter_content.
    class _FailingStreamResponse(requests.Response):
        def __init__(self, req: requests.PreparedRequest, exc_cls: type[Exception]) -> None:
            super().__init__()
            self.status_code = 200
            self.request = req
            self.raw = io.BytesIO(b"")
            self.headers["Content-Type"] = "application/json"
            self._exc_cls = exc_cls

        def iter_content(self, chunk_size: int | None = 1, decode_unicode: bool = False) -> Any:
            auth = self.request.headers.get("Authorization", "")
            raise self._exc_cls(
                f"stream cut {auth} {secret}",
                request=self.request,
            )

    for stream_exc_cls in (
        requests.exceptions.ChunkedEncodingError,
        requests.exceptions.ContentDecodingError,
    ):
        session_stream, _ = _mock_session(
            lambda req, cls=stream_exc_cls: _FailingStreamResponse(req, cls)
        )
        client_stream = PaymosClient(
            api_key="pk_test_1", api_secret=secret, max_retries=0, session=session_stream
        )
        with pytest.raises(PaymosError) as exc_stream:
            client_stream.list_invoices()
        assert exc_stream.value.__cause__ is None
        assert exc_stream.value.__context__ is None
        assert secret not in str(exc_stream.value)
        assert "pk_test_1:" not in str(exc_stream.value)
        assert "[REDACTED]" in str(exc_stream.value)

    # 5. Non-UTF-8 response body & invalid JSON response -> stripped __cause__ and __context__.
    session_utf8, _ = _mock_session(lambda _req: _make_response(200, raw_bytes=b"\xff\xfe"))
    client_utf8 = PaymosClient(api_key="pk_test_1", api_secret=secret, session=session_utf8)
    with pytest.raises(PaymosError) as exc_utf8:
        client_utf8.get_time()
    assert exc_utf8.value.__cause__ is None
    assert exc_utf8.value.__context__ is None

    session_json, _ = _mock_session(lambda _req: _make_response(200, raw_bytes=b"{not json"))
    client_json = PaymosClient(api_key="pk_test_1", api_secret=secret, session=session_json)
    with pytest.raises(PaymosError) as exc_json:
        client_json.get_time()
    assert exc_json.value.__cause__ is None
    assert exc_json.value.__context__ is None


def test_chunked_response_exceeding_max_bytes_without_content_length() -> None:
    closed = {"value": False}

    class _LargeChunkedResponse(requests.Response):
        def __init__(self) -> None:
            super().__init__()
            self.status_code = 200
            self.raw = io.BytesIO(b"")
            self.headers["Content-Type"] = "application/json"

        def iter_content(self, chunk_size: int | None = 1, decode_unicode: bool = False) -> Any:
            chunk = b"a" * (1024 * 1024)  # 1 MiB per chunk
            for _ in range((MAX_RESPONSE_BYTES // len(chunk)) + 2):
                yield chunk

        def close(self) -> None:
            closed["value"] = True
            super().close()

    session, _ = _mock_session(lambda _req: _LargeChunkedResponse())
    client = PaymosClient(api_key="pk_test_1", api_secret="sk_test_1", session=session)
    with pytest.raises(PaymosError, match="maximum allowed size"):
        client.get_time()
    assert closed["value"] is True


def test_302_redirect_is_rejected_and_never_followed() -> None:
    session, adapter = _mock_session(
        lambda _req: _make_response(
            302,
            raw_bytes=b"",
            headers={"Location": "https://evil.example/steal-auth"},
        )
    )
    client = PaymosClient(
        api_key="pk_test_1",
        api_secret="sk_test_1",
        max_retries=2,
        session=session,
    )
    with pytest.raises(PaymosApiError) as exc_info:
        client.list_invoices()
    assert exc_info.value.status == 302
    assert len(adapter.calls) == 1


def test_post_429_retry_respects_idempotent_flag() -> None:
    sleeps: list[float] = []
    responses = [
        _make_response(
            429,
            json_data={"title": "Too Many Requests", "status": 429},
            headers={"Retry-After": "1"},
        ),
        _make_response(200, json_data={"invoice_id": "inv_retried"}),
    ]

    # idempotent=False (default): MUST NOT retry POST on 429.
    session_no, adapter_no = _mock_session(
        lambda _req: _make_response(
            429,
            json_data={"title": "Too Many Requests", "status": 429},
            headers={"Retry-After": "1"},
        )
    )
    client_no = PaymosClient(
        api_key="pk_test_1",
        api_secret="sk_test_1",
        max_retries=2,
        session=session_no,
        sleep=sleeps.append,
    )
    with pytest.raises(PaymosRateLimitError):
        client_no.request("POST", "/v1/invoices", scope="payment", payload={"amount": "10.00"})
    assert len(adapter_no.calls) == 1
    assert sleeps == []

    # idempotent=True: retries POST on 429 honoring Retry-After.
    session_yes, adapter_yes = _mock_session(lambda _req: responses.pop(0))
    client_yes = PaymosClient(
        api_key="pk_test_1",
        api_secret="sk_test_1",
        max_retries=2,
        base_delay_seconds=0.1,
        session=session_yes,
        sleep=sleeps.append,
    )
    result = client_yes.request(
        "POST",
        "/v1/invoices",
        scope="payment",
        payload={"amount": "10.00"},
        idempotent=True,
    )
    assert result == {"invoice_id": "inv_retried"}
    assert len(adapter_yes.calls) == 2
    assert sleeps == [1.0]

    # Even with idempotent=True, POST MUST NEVER retry HTTP 500.
    session_500, adapter_500 = _mock_session(
        lambda _req: _make_response(500, json_data={"title": "Server Error", "status": 500})
    )
    client_500 = PaymosClient(
        api_key="pk_test_1",
        api_secret="sk_test_1",
        max_retries=2,
        session=session_500,
        sleep=sleeps.append,
    )
    with pytest.raises(PaymosServerError):
        client_500.request(
            "POST",
            "/v1/invoices",
            scope="payment",
            payload={"amount": "10.00"},
            idempotent=True,
        )
    assert len(adapter_500.calls) == 1
