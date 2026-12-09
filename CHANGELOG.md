# Changelog

All notable changes to `dlt-paymos` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-09

### Added
- Initial release of `dlt-paymos`, the official Paymos source for `dlt` (data load tool), maintained by Paymos Labs and compatible with `dlt` and `dlt-hub/verified-sources` conventions (independent of dltHub).
- `@dlt.source(name="paymos")` entrypoint `paymos_source` (plus `source = paymos_source` alias matching `dlt-hub/verified-sources` conventions) with seamless explicit-argument and `dlt.secrets.value` / `dlt.config.value` credential injection.
- Four production `dlt` resources:
  - `invoices` (`write_disposition="merge"`, `primary_key="id"`): cursor-paginates `GET /v1/invoices` with optional `project_id`, `status`, and `limit` (1–100) filters and repeated-cursor loop protection.
  - `payment_channels` (`write_disposition="merge"`, `primary_key="id"`): cursor-paginates `GET /v1/payment-channels` with optional `project_id`, `status`, and `limit` filters and repeated-cursor loop protection.
  - `payment_channel_deposits` (`write_disposition="merge"`, `primary_key="id"`): cursor-paginates `GET /v1/payment-channel-deposits`, persisting `next_cursor` in `dlt.current.resource_state()["next_cursor"]` even on empty pages to preserve Paymos's 24-hour deposit cursor semantics.
  - `balances` (opt-in; only included when `payout_api_key` `rk_*` and `payout_api_secret` are supplied; `write_disposition="replace"`, `primary_key="currency"`): loads unified per-asset merchant balances from `GET /v1/balances`.
- `PaymosClient` built strictly on `requests.Session` (zero extra third-party HTTP dependencies beyond `dlt` and `requests`), featuring strict public `https://` origin validation, `verify=True`, `allow_redirects=False`, Retry-After-aware `429`/`5xx` retries, strict JSON decoding rejecting `NaN`/`Infinity`, local `PaymosScopeError` key-scope enforcement, and automatic secret redaction.
- Canonical Paymos HMAC-SHA256 request signing (`Authorization: HMAC-SHA256 {api_key}:{signature}` + `X-Request-Timestamp`), RFC 3986 encode-before-sort `canonicalize_query`, raw unstripped path ID validation, dual-`v1` `WebhookVerifier`, and RFC 9457 `ProblemDetails` error parsing.
- Conformance tests pinning all four canonical Paymos SDK contract vectors plus end-to-end `dlt.pipeline(..., destination="duckdb")` loading, merge deduplication, and stateful deposit cursor resume tests.
