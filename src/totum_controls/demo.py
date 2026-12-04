"""Runnable walkthrough: ``python -m totum_controls.demo`` or ``totum-controls-demo``.

Part 1 mints an approval seal for an outbound invoice email, shows that a
one-character edit is refused (and does not burn the approval), that the
approval for the unchanged payload is consumed once, and that a replay is
refused. The receipt carries the verified canonical payload, which is what an
executor would dispatch.

Part 2 totals three bank accounts with ``sum_with_coverage``: with one account
missing the answer is ``Unknown``, not a smaller number; with all three
reported it is an exact integer-cent total.
"""

from __future__ import annotations

import json
import secrets
import sys
import tempfile
from pathlib import Path
from typing import Any

from .money import Money, sum_with_coverage
from .seal import SealError, SQLiteSealStore, mint_seal


PURPOSE = "send_invoice_email"


def _attempt(store: SQLiteSealStore, seal: Any, payload: dict, key: bytes) -> dict[str, Any]:
    try:
        receipt = store.consume(seal, payload, secret_key=key, expected_purpose=PURPOSE)
    except SealError as exc:
        return {"allowed": False, "error": type(exc).__name__, "detail": str(exc)}
    # A real executor sends this verified snapshot, never the caller's dict.
    verified = json.loads(receipt["canonical_payload"])
    return {
        "allowed": True,
        "consumed_at": receipt["consumed_at"],
        "verified_payload_matches": verified == payload,
    }


def run_seal_demo(db_dir: Path) -> dict[str, Any]:
    # In a real deployment this key lives only in the human approval service.
    secret_key = secrets.token_bytes(32)
    approved = {
        "action": "send_invoice_email",
        "to": "billing@example.com",
        "subject": "Invoice 1042",
        "body_text": "Amount due: $1,250.00 by 2027-01-15.",
        "amount_cents": 125000,
        "currency": "USD",
    }
    tampered = dict(approved, body_text="Amount due: $1,250.01 by 2027-01-15.")

    with SQLiteSealStore(db_dir / "seals.db") as store:
        seal = mint_seal(
            approved,
            secret_key=secret_key,
            purpose=PURPOSE,
            approver_id="reviewer-1",
            ttl_seconds=600,
        )
        store.register(seal, secret_key=secret_key)
        steps = {
            "tampered_payload": _attempt(store, seal, tampered, secret_key),
            "status_after_tamper": store.status(seal.seal_id)["state"],
            "approved_payload": _attempt(store, seal, approved, secret_key),
            "replay": _attempt(store, seal, approved, secret_key),
            "status_after_replay": store.status(seal.seal_id)["state"],
        }
    return {"seal_id": seal.seal_id, "payload_digest": seal.payload_digest, "steps": steps}


def run_money_demo() -> dict[str, Any]:
    expected = ["checking", "savings", "payroll"]
    partial = {
        "checking": Money.parse("12,450.10"),
        "savings": Money.parse("3,000.00"),
        "payroll": Money.parse_or_unknown("", source="payroll"),
    }
    complete = dict(partial, payroll=Money.parse("-1,200.55"))
    all_zero = {name: Money.from_cents(0) for name in expected}
    return {
        "partial": sum_with_coverage(partial, expected_sources=expected).to_dict(),
        "complete": sum_with_coverage(complete, expected_sources=expected).to_dict(),
        "all_confirmed_zero": sum_with_coverage(all_zero, expected_sources=expected).to_dict(),
    }


def main(argv: list[str] | None = None) -> int:
    with tempfile.TemporaryDirectory(prefix="totum-controls-demo-") as tmp:
        seal_result = run_seal_demo(Path(tmp))
    money_result = run_money_demo()
    report = {"seal": seal_result, "money": money_result}
    print(json.dumps(report, indent=2, sort_keys=True))

    steps = seal_result["steps"]
    ok = (
        steps["tampered_payload"]["allowed"] is False
        and steps["status_after_tamper"] == "unconsumed"
        and steps["approved_payload"]["allowed"] is True
        and steps["approved_payload"]["verified_payload_matches"] is True
        and steps["replay"]["allowed"] is False
        and money_result["partial"]["status"] == "unknown"
        and money_result["complete"]["status"] == "known"
    )
    print()
    print("Summary")
    print(f"  Tampered payload refused: {steps['tampered_payload']['error']} (seal still unused)")
    print("  Approval consumed once.")
    print(f"  Replay refused: {steps['replay']['error']}")
    print(f"  Partial bank total: UNKNOWN, missing {money_result['partial']['missing_sources']}")
    print(f"  Complete bank total: {money_result['complete']['decimal']} USD")
    print(f"  All accounts confirmed zero: {money_result['all_confirmed_zero']['decimal']} USD")
    print("  Result:", "OK" if ok else "UNEXPECTED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
