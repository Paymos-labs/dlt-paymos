"""Runnable demo pipeline loading Paymos data into a local DuckDB database.

Configure credentials via `.dlt/secrets.toml` or environment variables:

    export SOURCES__PAYMOS__API_KEY="pk_test_..."
    export SOURCES__PAYMOS__API_SECRET="sk_test_..."
    export SOURCES__PAYMOS__PROJECT_ID="prj_..."
    # Optional — include unified balances resource (requires Payout rk_* key):
    export SOURCES__PAYMOS__PAYOUT_API_KEY="rk_test_..."
    export SOURCES__PAYMOS__PAYOUT_API_SECRET="sk_test_..."

Run:

    python examples/paymos_pipeline.py
"""

from __future__ import annotations

import dlt

from dlt_paymos import paymos_source


def load_paymos_to_duckdb() -> None:
    """Load Paymos invoices, payment channels, channel deposits, and opt-in balances."""
    pipeline = dlt.pipeline(
        pipeline_name="paymos_demo",
        destination="duckdb",
        dataset_name="paymos_data",
    )

    data = paymos_source(
        invoice_status=["paid", "paid_over"],
        limit=100,
    )
    load_info = pipeline.run(data)
    print(load_info)


if __name__ == "__main__":
    load_paymos_to_duckdb()
