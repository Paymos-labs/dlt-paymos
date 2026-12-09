# dlt-paymos

[![PyPI version](https://img.shields.io/badge/version-1.0.0-FF6B35)](https://github.com/Paymos-labs/dlt-paymos)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-blue)](https://github.com/Paymos-labs/dlt-paymos)
[![dlt](https://img.shields.io/badge/dlt-%3E%3D1.7.0-59C1BD)](https://dlthub.com/docs/dlt-ecosystem/verified-sources/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](https://github.com/Paymos-labs/dlt-paymos/blob/main/LICENSE)

Official [Paymos](https://paymos.io) source for **`dlt` (data load tool)** — maintained by Paymos Labs for the Paymos custodial crypto payment processor (stablecoins and tokenized gold) and compatible with `dlt` and `dlt-hub/verified-sources` conventions (independent of dltHub).

Load Paymos invoices, Payment Channels, stateful confirmed Payment Channel deposits, and opt-in unified treasury balances directly into DuckDB, BigQuery, Snowflake, Postgres, Redshift, or any other `dlt` destination with zero extra HTTP dependencies beyond `dlt` and `requests`.

---

## Why Paymos with `dlt`

- **4 stablecoins + 1 gold-backed asset:** Accept **USDT, USDC, USD1, DAI** (stablecoins) and **XAUT** (a gold-backed asset) across **13 mainnet deposit networks** (`TRON`, `ETH`, `BSC`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `AVALANCHE`, `SOLANA`, `TON`, `NEAR`, `SUI`, `PLASMA`) and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only), plus **45 fiat invoicing currencies**.
- **Transparent fees:** **1.0%** standard incoming processing fee (**0.3%** available on request for high-volume merchants), **0% Paymos withdrawal commission** (subsidised network fee only), and **100% of `amount + fee` returned** on failed or cancelled withdrawals.
- **Unified merchant ledger:** Double-entry merchant accounting kept separately per account in the Paymos ledger, with no reserves, no rolling reserves, and no settlement holding periods.
- **Strict key-scope isolation:** Payment keys (**`pk_live_*` / `pk_test_*`**) load `invoices`, `payment_channels`, and `payment_channel_deposits`. Unified `balances` (`GET /v1/balances`) is strictly opt-in and only exposed when Payout credentials (**`rk_live_*` / `rk_test_*`**) are supplied. Cross-scope calls fail closed locally with `PaymosScopeError` before any HTTP request is made.
- **Single canonical API origin:** `https://api.paymos.io` serves both Sandbox (`pk_test_*` / `rk_test_*`) and Production (`pk_live_*` / `rk_live_*`), with self-serve onboarding.
- **Upstream `dlt-hub/verified-sources` ready:** Runtime dependencies are strictly `dlt>=1.7.0` and `requests>=2.31.0`, exposing both `paymos_source` and the `source` alias (`dlt_paymos.source`).

---

## Installation

```bash
pip install dlt-paymos
```

To run the DuckDB example locally:

```bash
pip install dlt-paymos duckdb
```

Requires **Python 3.10+**, **`dlt>=1.7.0`**, and **`requests>=2.31.0`**.

---

## Resources Included

| Resource | Paymos Endpoint | Key Scope | Write Disposition | Primary Key | Incremental / Cursor Behavior |
|---|---|---|---|---|---|
| `invoices` | `GET /v1/invoices` | Payment (`pk_*`) | `merge` | `id` | Keyset cursor pagination (`limit` 1–100, optional `project_id` & `status`, repeated-cursor guard) |
| `payment_channels` | `GET /v1/payment-channels` | Payment (`pk_*`) | `merge` | `id` | Keyset cursor pagination (`limit` 1–100, optional `project_id` & `status`, repeated-cursor guard) |
| `payment_channel_deposits` | `GET /v1/payment-channel-deposits` | Payment (`pk_*`) | `merge` | `id` | Stateful 24-hour deposit cursor persisted in `dlt.current.resource_state()["next_cursor"]` (even on empty pages) |
| `balances` *(opt-in)* | `GET /v1/balances` | Payout (`rk_*`) | `replace` | `currency` | Included **only** when `payout_api_key` (`rk_*`) and `payout_api_secret` are provided |

> **Note on `invoices` primary key:** Paymos's wire response identifies invoices by `invoice_id`. The `invoices` resource preserves `invoice_id` verbatim and populates `id` from `invoice_id` whenever `id` is absent so `write_disposition="merge"` on `primary_key="id"` deduplicates cleanly across runs.

---

## Quick Start

### 1. Configure Credentials in `.dlt/secrets.toml` (or Environment Variables)

```toml
# .dlt/secrets.toml
[sources.paymos]
api_key = "pk_test_your_payment_key"
api_secret = "sk_test_your_payment_secret"

# Optional — omit unless you also want to load the `balances` resource:
payout_api_key = "rk_test_your_payout_key"
payout_api_secret = "sk_test_your_payout_secret"
```

Optional `.dlt/config.toml`:

```toml
# .dlt/config.toml
[sources.paymos]
project_id = "prj_your_project"
base_url = "https://api.paymos.io"
```

Equivalent environment variables:

```bash
export SOURCES__PAYMOS__API_KEY="pk_test_your_payment_key"
export SOURCES__PAYMOS__API_SECRET="sk_test_your_payment_secret"
export SOURCES__PAYMOS__PROJECT_ID="prj_your_project"
# Optional for balances:
export SOURCES__PAYMOS__PAYOUT_API_KEY="rk_test_your_payout_key"
export SOURCES__PAYMOS__PAYOUT_API_SECRET="sk_test_your_payout_secret"
```

### 2. Run a Pipeline into DuckDB

```python
import dlt
from dlt_paymos import paymos_source

pipeline = dlt.pipeline(
    pipeline_name="paymos_to_duckdb",
    destination="duckdb",
    dataset_name="paymos_data",
)

# Credentials resolve automatically from .dlt/secrets.toml or SOURCES__PAYMOS__* env vars,
# or can be passed explicitly as keyword arguments.
load_info = pipeline.run(
    paymos_source(
        invoice_status=["paid", "paid_over"],
        limit=100,
    )
)
print(load_info)
```

### 3. Explicit Credentials & Opt-In `balances`

```python
import os
import dlt
from dlt_paymos import paymos_source

pipeline = dlt.pipeline(
    pipeline_name="paymos_treasury",
    destination="duckdb",
    dataset_name="paymos_treasury",
)

source = paymos_source(
    api_key=os.environ["PAYMOS_API_KEY"],
    api_secret=os.environ["PAYMOS_API_SECRET"],
    project_id=os.environ.get("PAYMOS_PROJECT_ID"),
    payout_api_key=os.environ["PAYMOS_PAYOUT_API_KEY"],
    payout_api_secret=os.environ["PAYMOS_PAYOUT_API_SECRET"],
)

load_info = pipeline.run(source)
print(load_info)
```

### 4. Selecting Specific Resources

```python
# Load only confirmed Payment Channel deposits (resumes automatically via resource_state):
load_info = pipeline.run(paymos_source().with_resources("payment_channel_deposits"))
```

### 5. Stateful 24-Hour Deposit Cursor Semantics

Paymos's `GET /v1/payment-channel-deposits` endpoint is a continuous confirmed deposit feed where `next_cursor` is returned on every response — including empty pages — so callers can advance past skipped global positions within the 24-hour cursor window.

The `payment_channel_deposits` resource automatically:
1. Reads `dlt.current.resource_state().get("next_cursor")` on startup (or uses an explicit `deposit_cursor` / `cursor` override to seed or recover from an expired 24-hour cursor without editing dlt state manually).
2. Persists `next_cursor` back into `dlt.current.resource_state()["next_cursor"]` on every page, **including empty pages**, and stops early on short pages (`0 < len(items) < limit`) without making an extra redundant request.
3. Enforces strict item/cursor validation and a repeated-cursor loop guard before yielding rows or mutating state, and logs a warning if Paymos reports a `blocked` feed position.

---

## Fail-Closed Webhook Verification

`dlt-paymos` also exports Paymos's canonical dual-`v1` fail-closed `WebhookVerifier` for downstream webhook ingestion services:

```python
from dlt_paymos import WebhookVerifier

event = WebhookVerifier.construct_event(
    raw_body=request_body_bytes,
    signature_header=request_headers.get("X-Webhook-Signature"),
    secret=webhook_secret,
    tolerance_seconds=300,
)
print(event["event_type"], event["data"])
```

---

## Security & Protocol Guarantees

- **Canonical HMAC-SHA256 Request Signing:** Every signed call sends `Authorization: HMAC-SHA256 {api_key}:{base64_signature}` and `X-Request-Timestamp: {unix_seconds}` over `"{timestamp}\n{METHOD}\n{path}\n{canonical_query}\n{body_sha256_hex}"` where `body_sha256_hex` is the lowercase hex SHA-256 of the exact body bytes or `""` when the body is empty.
- **RFC 3986 Encode-Before-Sort Query Canonicalization:** Keys and repeated parameter values are RFC 3986 percent-encoded (`+` becomes `%2B`) before lexicographic sorting, with a leading `?` included whenever parameters are present.
- **Raw Unstripped Path ID Validation:** Path IDs (`invoice_id`, `payment_channel_id`, `deposit_id`) are validated raw without silent stripping against whitespace, non-ASCII characters, control characters, `.` / `..`, and reserved path delimiters (`%`, `/`, `\`, `?`, `#`, `;`).
- **Strict HTTPS, TLS, Anti-SSRF & No-Redirect Hardening:** `PaymosClient` uses `requests.Session` with `verify=True`, `allow_redirects=False`, `trust_env=False`, and validates `base_url` against cleartext `http://`, embedded userinfo, non-root paths, CRLF/control characters, loopback/private/link-local/metadata IP ranges, and localhost/internal hostnames.
- **Strict JSON & RFC 9457 `ProblemDetails`:** Rejects non-standard `NaN` / `Infinity` JSON constants via `parse_constant`, parses RFC 9457 Problem Details into typed `PaymosApiError` subclasses, and redacts `HMAC-SHA256` headers, `sk_*`, `whsec_*`, and configured secrets across `repr()`, `str()`, headers, and exceptions.
- **Safe Idempotent Retries:** `GET`, `HEAD`, and `OPTIONS` retry on transport errors, HTTP `5xx`, and HTTP `429` (honoring `Retry-After` capped at 30 seconds). `POST` never retries on ambiguous `5xx` or transport errors and retries `429` only when explicitly marked idempotent.

---

## Development

```bash
pip install -e ".[dev]"
ruff check dlt_paymos examples tests
ruff format --check dlt_paymos examples tests
mypy dlt_paymos
pytest -v
python -m build && python -m twine check dist/*
```

---

## Documentation & Support

- Website: [paymos.io](https://paymos.io)
- API Overview: [paymos.io/docs/overview](https://paymos.io/docs/overview)
- Server SDKs & Signing: [paymos.io/docs/server-sdks](https://paymos.io/docs/server-sdks)
- Webhooks Guide: [paymos.io/docs/webhooks](https://paymos.io/docs/webhooks)
- Error Codes (RFC 9457): [paymos.io/docs/errors/codes](https://paymos.io/docs/errors/codes)
- Support: `support@paymos.io`

---

## License

MIT License — Copyright (c) 2026 Paymos Labs. See [LICENSE](https://github.com/Paymos-labs/dlt-paymos/blob/main/LICENSE).
