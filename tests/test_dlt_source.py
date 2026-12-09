"""End-to-end tests for dlt_paymos.paymos_source (and `source` alias) running real
dlt pipelines into a temporary DuckDB database.

Covers:
- Real dlt.pipeline(..., destination="duckdb") extraction, normalization, and SQL verification
- Multi-page cursor pagination for invoices and payment_channels
- Idempotent merge deduplication across runs for invoices, payment_channels, and deposits
- Stateful 24-hour cursor persistence in dlt.current.resource_state()["next_cursor"]
  (including advancement on empty pages!)
- Opt-in balances resource (included ONLY when payout_api_key rk_* + payout_api_secret provided)
- Cross-scope fail-closed PaymosScopeError before any HTTP request
- Automatic dlt.secrets.value / dlt.config.value resolution from SOURCES__PAYMOS__* env vars
- Repeated-cursor loop protection and blocked feed position warning
"""

from __future__ import annotations

import io
import json
import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import dlt
import duckdb
import pytest
import requests
from dlt.pipeline.exceptions import PipelineStepFailed
from requests.adapters import BaseAdapter

import dlt_paymos
from dlt_paymos import (
    PaymosConfigurationError,
    PaymosError,
    PaymosScopeError,
    paymos_source,
    source,
)


class _RecordingAdapter(BaseAdapter):
    def __init__(
        self,
        handler: Callable[[requests.PreparedRequest], requests.Response],
    ) -> None:
        super().__init__()
        self._handler = handler
        self.requests: list[requests.PreparedRequest] = []

    def send(
        self,
        request: requests.PreparedRequest,
        stream: bool = False,
        timeout: float | tuple[float, float] | tuple[float, None] | None = None,
        verify: bool | str = True,
        cert: bytes | str | tuple[bytes | str, bytes | str] | None = None,
        proxies: Any = None,
    ) -> requests.Response:
        self.requests.append(request)
        return self._handler(request)

    def close(self) -> None:
        return None


def _json_response(payload: Any, status_code: int = 200) -> requests.Response:
    resp = requests.Response()
    resp.status_code = status_code
    resp.raw = io.BytesIO(json.dumps(payload).encode("utf-8"))
    resp.headers["Content-Type"] = "application/json"
    return resp


def _build_session(
    handler: Callable[[requests.PreparedRequest], requests.Response],
) -> tuple[requests.Session, _RecordingAdapter]:
    session = requests.Session()
    adapter = _RecordingAdapter(handler)
    session.mount("https://", adapter)
    return session, adapter


def test_source_alias_and_opt_in_balances_and_scope_guards() -> None:
    assert source is paymos_source
    assert dlt_paymos.source is dlt_paymos.paymos_source

    # Without payout credentials -> balances resource is NOT included.
    payment_only = paymos_source(
        api_key="pk_test_payment",
        api_secret="sk_test_payment",
    )
    assert set(payment_only.resources.keys()) == {
        "invoices",
        "payment_channels",
        "payment_channel_deposits",
    }
    assert "balances" not in payment_only.resources

    # With payout credentials -> balances resource IS included.
    with_payout = paymos_source(
        api_key="pk_test_payment",
        api_secret="sk_test_payment",
        payout_api_key="rk_test_payout",
        payout_api_secret="sk_test_payout",
    )
    assert set(with_payout.resources.keys()) == {
        "invoices",
        "payment_channels",
        "payment_channel_deposits",
        "balances",
    }

    # Partial payout credentials -> fails closed with PaymosScopeError.
    with pytest.raises(PaymosScopeError):
        paymos_source(
            api_key="pk_test_payment",
            api_secret="sk_test_payment",
            payout_api_key="rk_test_payout",
            payout_api_secret=None,
        )

    # Swapped keys -> fails closed with PaymosScopeError before any HTTP call.
    with pytest.raises(PaymosScopeError):
        paymos_source(
            api_key="rk_test_wrong_slot",
            api_secret="sk_test_payment",
        )
    with pytest.raises(PaymosScopeError):
        paymos_source(
            api_key="pk_test_payment",
            api_secret="sk_test_payment",
            payout_api_key="pk_test_wrong_slot",
            payout_api_secret="sk_test_payout",
        )

    # Invalid pagination parameters fail fast.
    with pytest.raises(PaymosConfigurationError):
        paymos_source(api_key="pk_test_1", api_secret="sk_test_1", limit=0)
    with pytest.raises(PaymosConfigurationError):
        paymos_source(api_key="pk_test_1", api_secret="sk_test_1", limit=101)
    with pytest.raises(PaymosConfigurationError):
        paymos_source(api_key="pk_test_1", api_secret="sk_test_1", max_pages=0)


def test_secrets_and_config_env_injection(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SOURCES__PAYMOS__API_KEY", "pk_test_env_key")
    monkeypatch.setenv("SOURCES__PAYMOS__API_SECRET", "sk_test_env_secret")
    monkeypatch.setenv("SOURCES__PAYMOS__PROJECT_ID", "prj_from_env")
    monkeypatch.setenv("SOURCES__PAYMOS__PAYOUT_API_KEY", "rk_test_env_payout")
    monkeypatch.setenv("SOURCES__PAYMOS__PAYOUT_API_SECRET", "sk_test_env_payout_secret")

    src = paymos_source()
    assert set(src.resources.keys()) == {
        "invoices",
        "payment_channels",
        "payment_channel_deposits",
        "balances",
    }


def test_real_duckdb_pipeline_full_load_merge_dedup_and_stateful_deposit_cursor(
    tmp_path: Path,
) -> None:
    """Real end-to-end dlt.pipeline(..., destination="duckdb") test across 3 runs:
    - Run 1: loads multi-page invoices, payment_channels, deposits (2 pages ending on empty page),
      and opt-in balances; verifies SQL rows and exact pk_* vs rk_* wire auth headers.
    - Run 2: merges updated + new invoices & channels without duplicates, resumes deposits from
      persisted dlt.current.resource_state()["next_cursor"], and replaces balances snapshot.
    - Run 3: quiet deposit poll returning empty page with new next_cursor advances persisted state.
    """
    run_number = {"value": 1}
    deposit_cursors_seen: list[str | None] = []
    auth_by_path: dict[str, set[str]] = {}

    def handler(req: requests.PreparedRequest) -> requests.Response:
        parsed = urlsplit(req.url or "")
        params = parse_qs(parsed.query)
        cursor = params.get("cursor", [None])[0]
        auth = req.headers.get("Authorization", "")
        auth_by_path.setdefault(parsed.path, set()).add(auth.split(":", 1)[0])

        if parsed.path == "/v1/invoices":
            assert params.get("project_id") == ["prj_dlt"]
            assert sorted(params.get("status", [])) == ["paid", "paid_over"]
            expected_limit = "1" if run_number["value"] == 1 else "50"
            assert params.get("limit") == [expected_limit]
            if run_number["value"] == 1:
                if cursor is None:
                    return _json_response(
                        {
                            "items": [
                                {
                                    "invoice_id": "inv_001",
                                    "project_id": "prj_dlt",
                                    "external_order_id": "ord-1",
                                    "status": "paid",
                                    "amount": "100.00",
                                    "currency": "USDT",
                                    "created_at": 1700000100,
                                }
                            ],
                            "next_cursor": "inv_page_2",
                        }
                    )
                assert cursor == "inv_page_2"
                return _json_response(
                    {
                        "items": [
                            {
                                "invoice_id": "inv_002",
                                "project_id": "prj_dlt",
                                "external_order_id": "ord-2",
                                "status": "paid_over",
                                "amount": "250.50",
                                "currency": "USDC",
                                "created_at": 1700000200,
                            }
                        ],
                        "next_cursor": None,
                    }
                )
            # Run 2: inv_002 updated (should merge cleanly!) + inv_003 added.
            return _json_response(
                {
                    "items": [
                        {
                            "invoice_id": "inv_002",
                            "project_id": "prj_dlt",
                            "external_order_id": "ord-2",
                            "status": "paid",
                            "amount": "250.50",
                            "currency": "USDC",
                            "created_at": 1700000200,
                        },
                        {
                            "invoice_id": "inv_003",
                            "project_id": "prj_dlt",
                            "external_order_id": "ord-3",
                            "status": "paid",
                            "amount": "1.00",
                            "currency": "XAUT",
                            "created_at": 1700000300,
                        },
                    ],
                    "next_cursor": None,
                }
            )

        if parsed.path == "/v1/payment-channels":
            if run_number["value"] == 1:
                if cursor is None:
                    return _json_response(
                        {
                            "items": [
                                {
                                    "id": "pch_001",
                                    "project_id": "prj_dlt",
                                    "external_id": "cust-1",
                                    "status": "active",
                                    "created_at": 1700000100,
                                }
                            ],
                            "next_cursor": "pch_page_2",
                        }
                    )
                assert cursor == "pch_page_2"
                return _json_response(
                    {
                        "items": [
                            {
                                "id": "pch_002",
                                "project_id": "prj_dlt",
                                "external_id": "cust-2",
                                "status": "active",
                                "created_at": 1700000200,
                            }
                        ],
                        "next_cursor": None,
                    }
                )
            # Run 2: duplicate pch_001 updated to blocked -> must merge, not duplicate.
            return _json_response(
                {
                    "items": [
                        {
                            "id": "pch_001",
                            "project_id": "prj_dlt",
                            "external_id": "cust-1",
                            "status": "blocked",
                            "created_at": 1700000100,
                        }
                    ],
                    "next_cursor": None,
                }
            )

        if parsed.path == "/v1/payment-channel-deposits":
            deposit_cursors_seen.append(cursor)
            if run_number["value"] == 1:
                if cursor is None:
                    return _json_response(
                        {
                            "items": [
                                {
                                    "id": "pcd_001",
                                    "payment_channel_id": "pch_001",
                                    "currency": "USDT",
                                    "network": "TRC20",
                                    "gross": "50.00",
                                    "net": "49.50",
                                    "status": "confirmed",
                                    "confirmed_at": 1700000150,
                                }
                            ],
                            "next_cursor": "dep_cur_2",
                        }
                    )
                assert cursor == "dep_cur_2"
                # Empty tail page still advances next_cursor!
                return _json_response({"items": [], "next_cursor": "dep_cur_3"})

            if run_number["value"] == 2:
                # Short page (2 items < limit=50): persists dep_cur_4 and stops early!
                assert cursor == "dep_cur_3"
                return _json_response(
                    {
                        "items": [
                            {
                                "id": "pcd_001",
                                "payment_channel_id": "pch_001",
                                "currency": "USDT",
                                "network": "TRC20",
                                "gross": "50.00",
                                "net": "49.50",
                                "status": "confirmed",
                                "confirmed_at": 1700000150,
                            },
                            {
                                "id": "pcd_002",
                                "payment_channel_id": "pch_002",
                                "currency": "USDC",
                                "network": "POLYGON",
                                "gross": "75.00",
                                "net": "74.25",
                                "status": "confirmed",
                                "confirmed_at": 1700000250,
                            },
                        ],
                        "next_cursor": "dep_cur_4",
                    }
                )

            # Run 3: quiet empty page advancing 24-hour cursor without yielding rows.
            assert cursor == "dep_cur_4"
            return _json_response({"items": [], "next_cursor": "dep_cur_5_quiet"})

        if parsed.path == "/v1/balances":
            if run_number["value"] == 1:
                return _json_response(
                    [
                        {"currency": "USDT", "available": "1500.00"},
                        {"currency": "USDC", "available": "750.00"},
                        {"currency": "XAUT", "available": "1.25"},
                    ]
                )
            # Run 2: replace disposition replaces full balances snapshot (USDC dropped).
            return _json_response(
                [
                    {"currency": "USDT", "available": "2000.00"},
                    {"currency": "XAUT", "available": "2.25"},
                ]
            )

        return _json_response({"title": "Not Found", "status": 404}, status_code=404)

    session, _ = _build_session(handler)
    db_path = tmp_path / "paymos_test.duckdb"
    pipeline = dlt.pipeline(
        pipeline_name="paymos_duckdb_e2e",
        destination=dlt.destinations.duckdb(str(db_path)),
        dataset_name="paymos_ledger",
        pipelines_dir=str(tmp_path / "dlt_pipelines"),
    )

    # ── Run 1: full multi-page load (limit=1 tests full deposit page -> empty tail) ──
    info1 = pipeline.run(
        paymos_source(
            api_key="pk_test_dlt_key",
            api_secret="sk_test_dlt_secret",
            project_id="prj_dlt",
            payout_api_key="rk_test_dlt_payout",
            payout_api_secret="sk_test_dlt_payout_secret",
            invoice_status=["paid", "paid_over"],
            limit=1,
            session=session,
        )
    )
    assert not info1.has_failed_jobs

    # Assert exact wire key-scope separation.
    assert auth_by_path["/v1/invoices"] == {"HMAC-SHA256 pk_test_dlt_key"}
    assert auth_by_path["/v1/payment-channels"] == {"HMAC-SHA256 pk_test_dlt_key"}
    assert auth_by_path["/v1/payment-channel-deposits"] == {"HMAC-SHA256 pk_test_dlt_key"}
    assert auth_by_path["/v1/balances"] == {"HMAC-SHA256 rk_test_dlt_payout"}

    # Verify exact DuckDB rows after Run 1.
    with duckdb.connect(str(db_path), read_only=True) as con:
        inv_rows = con.execute(
            "SELECT id, invoice_id, status, amount, currency "
            "FROM paymos_ledger.invoices ORDER BY id"
        ).fetchall()
        assert inv_rows == [
            ("inv_001", "inv_001", "paid", "100.00", "USDT"),
            ("inv_002", "inv_002", "paid_over", "250.50", "USDC"),
        ]

        ch_rows = con.execute(
            "SELECT id, status FROM paymos_ledger.payment_channels ORDER BY id"
        ).fetchall()
        assert ch_rows == [("pch_001", "active"), ("pch_002", "active")]

        dep_rows = con.execute(
            "SELECT id, currency, gross FROM paymos_ledger.payment_channel_deposits ORDER BY id"
        ).fetchall()
        assert dep_rows == [("pcd_001", "USDT", "50.00")]

        bal_rows = con.execute(
            "SELECT currency, available FROM paymos_ledger.balances ORDER BY currency"
        ).fetchall()
        assert bal_rows == [
            ("USDC", "750.00"),
            ("USDT", "1500.00"),
            ("XAUT", "1.25"),
        ]

    # Verify deposit cursor persisted after empty tail page of Run 1.
    dep_state_1 = pipeline.state["sources"]["paymos"]["resources"]["payment_channel_deposits"]
    assert dep_state_1["next_cursor"] == "dep_cur_3"

    # ── Run 2: idempotent merge deduplication + cursor resume + replace ──────
    run_number["value"] = 2
    info2 = pipeline.run(
        paymos_source(
            api_key="pk_test_dlt_key",
            api_secret="sk_test_dlt_secret",
            project_id="prj_dlt",
            payout_api_key="rk_test_dlt_payout",
            payout_api_secret="sk_test_dlt_payout_secret",
            invoice_status=["paid", "paid_over"],
            limit=50,
            session=session,
        )
    )
    assert not info2.has_failed_jobs

    with duckdb.connect(str(db_path), read_only=True) as con:
        inv_rows2 = con.execute(
            "SELECT id, status, currency FROM paymos_ledger.invoices ORDER BY id"
        ).fetchall()
        assert inv_rows2 == [
            ("inv_001", "paid", "USDT"),
            ("inv_002", "paid", "USDC"),
            ("inv_003", "paid", "XAUT"),
        ]

        ch_rows2 = con.execute(
            "SELECT id, status FROM paymos_ledger.payment_channels ORDER BY id"
        ).fetchall()
        assert ch_rows2 == [("pch_001", "blocked"), ("pch_002", "active")]

        dep_rows2 = con.execute(
            "SELECT id, currency, net FROM paymos_ledger.payment_channel_deposits ORDER BY id"
        ).fetchall()
        assert dep_rows2 == [
            ("pcd_001", "USDT", "49.50"),
            ("pcd_002", "USDC", "74.25"),
        ]

        bal_rows2 = con.execute(
            "SELECT currency, available FROM paymos_ledger.balances ORDER BY currency"
        ).fetchall()
        assert bal_rows2 == [
            ("USDT", "2000.00"),
            ("XAUT", "2.25"),
        ]

    dep_state_2 = pipeline.state["sources"]["paymos"]["resources"]["payment_channel_deposits"]
    assert dep_state_2["next_cursor"] == "dep_cur_4"

    # ── Run 3: quiet deposit run (empty page still advances 24h cursor) ──────
    run_number["value"] = 3
    info3 = pipeline.run(
        paymos_source(
            api_key="pk_test_dlt_key",
            api_secret="sk_test_dlt_secret",
            project_id="prj_dlt",
            limit=50,
            session=session,
        ).with_resources("payment_channel_deposits")
    )
    assert not info3.has_failed_jobs

    assert deposit_cursors_seen == [None, "dep_cur_2", "dep_cur_3", "dep_cur_4"]
    dep_state_3 = pipeline.state["sources"]["paymos"]["resources"]["payment_channel_deposits"]
    assert dep_state_3["next_cursor"] == "dep_cur_5_quiet"

    with duckdb.connect(str(db_path), read_only=True) as con:
        count = con.execute(
            "SELECT COUNT(*) FROM paymos_ledger.payment_channel_deposits"
        ).fetchone()
        assert count == (2,)


def test_deposit_repeated_cursor_guard_and_blocked_warning(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # 1. Non-empty page repeating next_cursor MUST fail with PaymosError.
    def looping_handler(_req: requests.PreparedRequest) -> requests.Response:
        return _json_response(
            {
                "items": [{"id": "pcd_loop", "status": "confirmed"}],
                "next_cursor": "stuck_dep_cursor",
            }
        )

    loop_session, _ = _build_session(looping_handler)
    loop_pipeline = dlt.pipeline(
        pipeline_name="paymos_loop_guard",
        destination=dlt.destinations.duckdb(str(tmp_path / "loop.duckdb")),
        dataset_name="loop_ds",
        pipelines_dir=str(tmp_path / "loop_pipelines"),
    )
    with pytest.raises(PipelineStepFailed) as exc_info:
        loop_pipeline.run(
            paymos_source(
                api_key="pk_test_loop",
                api_secret="sk_test_loop",
                limit=1,
                session=loop_session,
            ).with_resources("payment_channel_deposits")
        )
    assert isinstance(exc_info.value.__cause__, PaymosError) or "repeated pagination cursor" in str(
        exc_info.value
    )

    # 2. Blocked deposit feed position logs warning, stops pagination, and saves next_cursor.
    def blocked_handler(_req: requests.PreparedRequest) -> requests.Response:
        return _json_response(
            {
                "items": [{"id": "pcd_before_block", "status": "confirmed"}],
                "next_cursor": "cursor_at_block",
                "blocked": {"deposit_id": "pcd_stuck", "reason": "transfer_missing"},
            }
        )

    blocked_session, blocked_adapter = _build_session(blocked_handler)
    blocked_pipeline = dlt.pipeline(
        pipeline_name="paymos_blocked_feed",
        destination=dlt.destinations.duckdb(str(tmp_path / "blocked.duckdb")),
        dataset_name="blocked_ds",
        pipelines_dir=str(tmp_path / "blocked_pipelines"),
    )
    with caplog.at_level(logging.WARNING, logger="dlt_paymos"):
        info = blocked_pipeline.run(
            paymos_source(
                api_key="pk_test_block",
                api_secret="sk_test_block",
                limit=1,
                session=blocked_session,
            ).with_resources("payment_channel_deposits")
        )
    assert not info.has_failed_jobs
    assert len(blocked_adapter.requests) == 1
    assert "pcd_stuck" in caplog.text
    assert "transfer_missing" in caplog.text
    assert (
        blocked_pipeline.state["sources"]["paymos"]["resources"]["payment_channel_deposits"][
            "next_cursor"
        ]
        == "cursor_at_block"
    )


def test_paymos_source_enforces_live_test_env_parity_explicit_and_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Explicit key/secret mismatch.
    with pytest.raises(PaymosScopeError):
        paymos_source(api_key="pk_live_1", api_secret="sk_test_1")

    # Explicit Payment vs Payout environment mismatch.
    with pytest.raises(PaymosScopeError):
        paymos_source(
            api_key="pk_test_1",
            api_secret="sk_test_1",
            payout_api_key="rk_live_1",
            payout_api_secret="sk_live_1",
        )
    with pytest.raises(PaymosScopeError):
        paymos_source(
            api_key="pk_live_1",
            api_secret="sk_live_1",
            payout_api_key="rk_test_1",
            payout_api_secret="sk_test_1",
        )

    # Auto-injected via dlt.secrets.value with mismatched live vs test environments.
    monkeypatch.setenv("SOURCES__PAYMOS__API_KEY", "pk_test_env")
    monkeypatch.setenv("SOURCES__PAYMOS__API_SECRET", "sk_test_env")
    monkeypatch.setenv("SOURCES__PAYMOS__PAYOUT_API_KEY", "rk_live_env")
    monkeypatch.setenv("SOURCES__PAYMOS__PAYOUT_API_SECRET", "sk_live_env")
    with pytest.raises(PaymosScopeError):
        paymos_source()

    # Explicit test payment key paired with auto-injected live payout credentials.
    with pytest.raises(PaymosScopeError):
        paymos_source(api_key="pk_test_explicit", api_secret="sk_test_explicit")


def test_deposit_rejects_bad_items_and_cursor_before_yield_or_state_mutation(
    tmp_path: Path,
) -> None:
    raw_mode: dict[str, bytes | None] = {"bytes": None}
    response_payload: dict[str, Any] = {
        "value": {
            "items": [{"id": "pcd_seed", "status": "confirmed"}],
            "next_cursor": "saved_good_cur",
        }
    }

    def val_handler(_req: requests.PreparedRequest) -> requests.Response:
        if raw_mode["bytes"] is not None:
            resp = requests.Response()
            resp.status_code = 200
            resp.raw = io.BytesIO(raw_mode["bytes"])
            resp.headers["Content-Type"] = "application/json"
            return resp
        return _json_response(response_payload["value"])

    session, _ = _build_session(val_handler)
    db_path = tmp_path / "deposit_validation.duckdb"
    pipeline = dlt.pipeline(
        pipeline_name="paymos_dep_validation",
        destination=dlt.destinations.duckdb(str(db_path)),
        dataset_name="dep_val",
        pipelines_dir=str(tmp_path / "dep_val_pipelines"),
    )

    info = pipeline.run(
        paymos_source(
            api_key="pk_test_val",
            api_secret="sk_test_val",
            limit=10,
            session=session,
        ).with_resources("payment_channel_deposits")
    )
    assert not info.has_failed_jobs
    assert (
        pipeline.state["sources"]["paymos"]["resources"]["payment_channel_deposits"]["next_cursor"]
        == "saved_good_cur"
    )

    bad_payloads: list[dict[str, Any]] = [
        {"next_cursor": "cur_never_saved"},
        {"items": None, "next_cursor": "cur_never_saved"},
        {"items": [{"id": "pcd_bad_item"}, "not-a-dict"], "next_cursor": "cur_never_saved"},
        {"items": [{"id": "pcd_bad_ws_cur"}], "next_cursor": "   "},
        {"items": [{"id": "pcd_bad_space"}], "next_cursor": "cur 1"},
        {"items": [{"id": "pcd_bad_nbsp"}], "next_cursor": "cur\u00a01"},
        {"items": [{"id": "pcd_bad_ls"}], "next_cursor": "cur\u20281"},
        {"items": [], "next_cursor": "bad\r\ncursor"},
        {"items": [{"id": "pcd_bad_rep_cur"}], "next_cursor": "saved_good_cur"},
    ]
    for bad_payload in bad_payloads:
        raw_mode["bytes"] = None
        response_payload["value"] = bad_payload
        with pytest.raises(PipelineStepFailed) as exc_info:
            pipeline.run(
                paymos_source(
                    api_key="pk_test_val",
                    api_secret="sk_test_val",
                    limit=10,
                    session=session,
                ).with_resources("payment_channel_deposits")
            )
        assert isinstance(exc_info.value.__cause__, PaymosError) or "Paymos API" in str(
            exc_info.value
        )
        # Saved cursor was NOT mutated by any failed page.
        assert (
            pipeline.state["sources"]["paymos"]["resources"]["payment_channel_deposits"][
                "next_cursor"
            ]
            == "saved_good_cur"
        )

    # Lone UTF-16 surrogate in JSON-escaped next_cursor also fails closed before state mutation.
    raw_mode["bytes"] = b'{"items":[{"id":"pcd_surrogate"}],"next_cursor":"cur_\\ud800"}'
    with pytest.raises(PipelineStepFailed):
        pipeline.run(
            paymos_source(
                api_key="pk_test_val",
                api_secret="sk_test_val",
                limit=10,
                session=session,
            ).with_resources("payment_channel_deposits")
        )
    assert (
        pipeline.state["sources"]["paymos"]["resources"]["payment_channel_deposits"]["next_cursor"]
        == "saved_good_cur"
    )

    # None of the rejected pages' rows were loaded into DuckDB.
    with duckdb.connect(str(db_path), read_only=True) as con:
        rows = con.execute("SELECT id FROM dep_val.payment_channel_deposits ORDER BY id").fetchall()
        assert rows == [("pcd_seed",)]


def test_deposit_explicit_cursor_override_and_short_page_early_stop(tmp_path: Path) -> None:
    cursors_requested: list[str | None] = []
    pages: list[dict[str, Any]] = [
        # Run 1 (seeded): 2 items < limit=10 -> stops early after 1 GET, saves cur_2.
        {
            "items": [
                {"id": "pcd_s1", "status": "confirmed"},
                {"id": "pcd_s2", "status": "confirmed"},
            ],
            "next_cursor": "cur_2",
        },
        # Run 2 (resumed from state cur_2): 1 item < limit=10 -> 1 GET, saves cur_3.
        {
            "items": [{"id": "pcd_s3", "status": "confirmed"}],
            "next_cursor": "cur_3",
        },
        # Run 3 (recovered via deposit_cursor="recovered_9"): overrides cur_3 -> saves cur_10.
        {
            "items": [{"id": "pcd_s4", "status": "confirmed"}],
            "next_cursor": "cur_10",
        },
        # Run 4 (direct resource .bind(cursor="direct_20")): overrides cur_10 -> saves cur_21.
        {
            "items": [{"id": "pcd_s5", "status": "confirmed"}],
            "next_cursor": "cur_21",
        },
    ]

    def handler(req: requests.PreparedRequest) -> requests.Response:
        params = parse_qs(urlsplit(req.url or "").query)
        cursors_requested.append(params.get("cursor", [None])[0])
        return _json_response(pages.pop(0))

    session, adapter = _build_session(handler)
    db_path = tmp_path / "cursor_override.duckdb"
    pipeline = dlt.pipeline(
        pipeline_name="paymos_cursor_override",
        destination=dlt.destinations.duckdb(str(db_path)),
        dataset_name="cur_ov",
        pipelines_dir=str(tmp_path / "cur_ov_pipelines"),
    )

    # Invalid deposit_cursor fails fast.
    for bad_cur in ["", "   ", "bad\ncur"]:
        with pytest.raises(PaymosConfigurationError):
            paymos_source(api_key="pk_test_ov", api_secret="sk_test_ov", deposit_cursor=bad_cur)

    # Run 1: seed via paymos_source(deposit_cursor=...) + short-page early stop.
    info1 = pipeline.run(
        paymos_source(
            api_key="pk_test_ov",
            api_secret="sk_test_ov",
            deposit_cursor="seed_cur_1",
            limit=10,
            session=session,
        ).with_resources("payment_channel_deposits")
    )
    assert not info1.has_failed_jobs
    assert len(adapter.requests) == 1
    assert (
        pipeline.state["sources"]["paymos"]["resources"]["payment_channel_deposits"]["next_cursor"]
        == "cur_2"
    )

    # Run 2: resume automatically from persisted state cur_2.
    info2 = pipeline.run(
        paymos_source(
            api_key="pk_test_ov",
            api_secret="sk_test_ov",
            limit=10,
            session=session,
        ).with_resources("payment_channel_deposits")
    )
    assert not info2.has_failed_jobs
    assert len(adapter.requests) == 2
    assert (
        pipeline.state["sources"]["paymos"]["resources"]["payment_channel_deposits"]["next_cursor"]
        == "cur_3"
    )

    # Run 3: recover from expired cursor via paymos_source(deposit_cursor="recovered_9").
    info3 = pipeline.run(
        paymos_source(
            api_key="pk_test_ov",
            api_secret="sk_test_ov",
            deposit_cursor="recovered_9",
            limit=10,
            session=session,
        ).with_resources("payment_channel_deposits")
    )
    assert not info3.has_failed_jobs
    assert len(adapter.requests) == 3
    assert (
        pipeline.state["sources"]["paymos"]["resources"]["payment_channel_deposits"]["next_cursor"]
        == "cur_10"
    )

    # Run 4: direct resource override via .bind(cursor="direct_20").
    src4 = paymos_source(
        api_key="pk_test_ov",
        api_secret="sk_test_ov",
        limit=10,
        session=session,
    )
    info4 = pipeline.run(src4.payment_channel_deposits.bind(cursor="direct_20"))
    assert not info4.has_failed_jobs
    assert len(adapter.requests) == 4
    assert (
        pipeline.state["sources"]["paymos"]["resources"]["payment_channel_deposits"]["next_cursor"]
        == "cur_21"
    )

    assert cursors_requested == ["seed_cur_1", "cur_2", "recovered_9", "direct_20"]
    with duckdb.connect(str(db_path), read_only=True) as con:
        rows = con.execute("SELECT id FROM cur_ov.payment_channel_deposits ORDER BY id").fetchall()
        assert rows == [("pcd_s1",), ("pcd_s2",), ("pcd_s3",), ("pcd_s4",), ("pcd_s5",)]
