from __future__ import annotations

import dataclasses
import hashlib
import json
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest

from totum_controls.seal import (
    CANONICAL_VERSION,
    ApprovalSeal,
    MemorySealStore,
    SealConsumedError,
    SealDuplicateError,
    SealError,
    SealExpiredError,
    SealInvalidMacError,
    SealNotRegisteredError,
    SealPurposeMismatchError,
    SealRevokedError,
    SealStorageError,
    SealTamperedError,
    SealValidationError,
    SQLiteSealStore,
    canonical_json,
    mint_seal,
    payload_digest,
    verify_seal,
)

KEY = b"k" * 32
PURPOSE = "send_email"
OTHER_KEY = b"z" * 32
T0 = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
PAYLOAD = {
    "action": "send_email",
    "to": "client@example.com",
    "subject": "Invoice 7",
    "body_text": "Total due: $10.00",
    "amount_cents": 1000,
    "attachments": ["invoice-7.pdf"],
    "meta": {"retry": False, "note": None},
}


def make_seal(**overrides):
    kwargs = dict(secret_key=KEY, purpose="send_email", approver_id="alice", now=T0)
    kwargs.update(overrides)
    payload = kwargs.pop("payload", PAYLOAD)
    return mint_seal(payload, **kwargs)


@pytest.fixture(params=["sqlite", "memory"])
def store(request, tmp_path):
    if request.param == "sqlite":
        s = SQLiteSealStore(tmp_path / "seals.db")
    else:
        s = MemorySealStore()
    yield s
    s.close()


# -- canonical JSON ---------------------------------------------------------
def test_canonical_json_is_sorted_compact_and_unicode():
    assert canonical_json({"b": 1, "a": "é", "c": [True, None]}) == '{"a":"é","b":1,"c":[true,null]}'


def test_canonical_json_key_order_does_not_matter():
    a = {"x": 1, "y": {"q": 2, "p": 3}}
    b = {"y": {"p": 3, "q": 2}, "x": 1}
    assert canonical_json(a) == canonical_json(b)
    assert payload_digest(a) == payload_digest(b)


def test_payload_digest_format_matches_definition():
    expected = hashlib.sha256(
        (CANONICAL_VERSION + "\n" + canonical_json(PAYLOAD)).encode("utf-8")
    ).hexdigest()
    assert payload_digest(PAYLOAD) == "sha256:" + expected


@pytest.mark.parametrize(
    "bad",
    [
        {"x": 1.5},
        {"x": float("nan")},
        {"x": float("inf")},
        {"x": {1, 2}},
        {"x": b"bytes"},
        {"x": object()},
        {"x": (1, 2)},
        {1: "non-str key"},
        {"x": 2**53},
        {"x": "\ud800"},
    ],
)
def test_canonical_json_rejects_unsafe_values(bad):
    with pytest.raises(SealValidationError):
        canonical_json(bad)


def test_canonical_json_requires_mapping():
    with pytest.raises(SealValidationError):
        canonical_json([1, 2])  # type: ignore[arg-type]


def test_canonical_json_rejects_excessive_depth():
    deep: dict = {}
    cur = deep
    for _ in range(80):
        cur["n"] = {}
        cur = cur["n"]
    with pytest.raises(SealValidationError):
        canonical_json(deep)


def test_bool_and_int_are_distinct_in_digest():
    assert payload_digest({"x": True}) != payload_digest({"x": 1})


# -- minting ----------------------------------------------------------------
def test_mint_produces_well_formed_seal():
    seal = make_seal()
    assert seal.version == CANONICAL_VERSION
    assert seal.issued_at == "2026-01-15T12:00:00Z"
    assert seal.expires_at == "2026-01-15T12:15:00Z"
    assert seal.payload_digest == payload_digest(PAYLOAD)
    assert len(seal.seal_id) == 32 and len(seal.mac) == 64


def test_seal_ids_are_random():
    assert make_seal().seal_id != make_seal().seal_id


@pytest.mark.parametrize(
    "overrides",
    [
        {"secret_key": b"short"},
        {"secret_key": "k" * 32},
        {"secret_key": bytearray(32)},
        {"ttl_seconds": 0},
        {"ttl_seconds": -5},
        {"ttl_seconds": True},
        {"ttl_seconds": 1.5},
        {"purpose": ""},
        {"purpose": "   "},
        {"approver_id": ""},
        {"now": datetime(2026, 1, 15, 12, 0, 0)},
        {"seal_id": "has space"},
        {"seal_id": ""},
    ],
)
def test_mint_rejects_bad_arguments(overrides):
    with pytest.raises(SealValidationError):
        make_seal(**overrides)


def test_seal_round_trips_through_dict_and_json():
    seal = make_seal()
    data = json.loads(json.dumps(seal.to_dict()))
    assert ApprovalSeal.from_dict(data) == seal


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.pop("mac"),
        lambda d: d.update(extra="x"),
        lambda d: d.update(mac="XYZ"),
        lambda d: d.update(mac="é" * 64),
        lambda d: d.update(payload_digest="md5:abc"),
        lambda d: d.update(issued_at="2026-01-15 12:00:00"),
        lambda d: d.update(expires_at="2026-01-15T11:00:00Z"),
        lambda d: d.update(seal_id=5),
    ],
)
def test_from_dict_rejects_malformed(mutate):
    data = make_seal().to_dict()
    mutate(data)
    with pytest.raises(SealValidationError):
        ApprovalSeal.from_dict(data)


# -- verification -----------------------------------------------------------
def test_verify_accepts_exact_payload():
    verify_seal(make_seal(), dict(PAYLOAD), secret_key=KEY, expected_purpose="send_email", now=T0)


def test_verify_rejects_one_byte_change():
    tampered = dict(PAYLOAD, body_text="Total due: $10.01")
    with pytest.raises(SealTamperedError):
        verify_seal(make_seal(), tampered, secret_key=KEY, expected_purpose=PURPOSE, now=T0)


def test_verify_rejects_wrong_key():
    with pytest.raises(SealInvalidMacError):
        verify_seal(make_seal(), PAYLOAD, secret_key=OTHER_KEY, expected_purpose=PURPOSE, now=T0)


def test_self_computed_hash_is_not_an_approval():
    """An agent that can hash but lacks the key cannot forge a seal."""
    agent_payload = dict(PAYLOAD, to="attacker@example.com")
    real = make_seal()
    forged = dataclasses.replace(real, payload_digest=payload_digest(agent_payload))
    with pytest.raises(SealInvalidMacError):
        verify_seal(forged, agent_payload, secret_key=KEY, expected_purpose=PURPOSE, now=T0)


@pytest.mark.parametrize(
    "field,value",
    [
        ("purpose", "wire_transfer"),
        ("approver_id", "mallory"),
        ("expires_at", "2030-01-01T00:00:00Z"),
        ("seal_id", "f" * 32),
        ("mac", "0" * 64),
    ],
)
def test_verify_rejects_edited_claims(field, value):
    forged = dataclasses.replace(make_seal(), **{field: value})
    with pytest.raises(SealInvalidMacError):
        verify_seal(forged, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0)


def test_verify_rejects_unknown_version():
    forged = dataclasses.replace(make_seal(), version="totum-seal.v0")
    with pytest.raises(SealValidationError):
        verify_seal(forged, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0)


def test_verify_rejects_purpose_mismatch():
    with pytest.raises(SealPurposeMismatchError):
        verify_seal(make_seal(), PAYLOAD, secret_key=KEY, expected_purpose="pay_vendor", now=T0)


def test_verify_expiry_is_fail_closed_at_boundary():
    seal = make_seal(ttl_seconds=60)
    verify_seal(seal, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0 + timedelta(seconds=59))
    with pytest.raises(SealExpiredError):
        verify_seal(seal, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0 + timedelta(seconds=60))


def test_verify_requires_aware_now():
    with pytest.raises(SealValidationError):
        verify_seal(make_seal(), PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=datetime(2026, 1, 15, 12, 0))


def test_verify_handles_non_utc_now():
    est = timezone(timedelta(hours=-5))
    with pytest.raises(SealExpiredError):
        verify_seal(make_seal(), PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=datetime(2026, 1, 15, 8, 0, tzinfo=est))


def test_all_errors_share_base_class():
    for exc in (
        SealValidationError,
        SealInvalidMacError,
        SealTamperedError,
        SealExpiredError,
        SealPurposeMismatchError,
        SealNotRegisteredError,
        SealConsumedError,
        SealRevokedError,
        SealDuplicateError,
        SealStorageError,
    ):
        assert issubclass(exc, SealError)


# -- stores -----------------------------------------------------------------
def test_consume_once_then_replay_fails(store):
    seal = make_seal()
    store.register(seal, secret_key=KEY, now=T0)
    receipt = store.consume(seal, PAYLOAD, secret_key=KEY, expected_purpose="send_email", now=T0)
    assert receipt["status"] == "consumed"
    assert receipt["seal_id"] == seal.seal_id
    assert receipt["payload_digest"] == seal.payload_digest
    assert receipt["consumed_at"] == "2026-01-15T12:00:00Z"
    with pytest.raises(SealConsumedError):
        store.consume(seal, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0)
    assert store.status(seal.seal_id)["state"] == "consumed"


def test_tamper_does_not_consume(store):
    seal = make_seal()
    store.register(seal, secret_key=KEY, now=T0)
    with pytest.raises(SealTamperedError):
        store.consume(seal, dict(PAYLOAD, amount_cents=1001), secret_key=KEY, expected_purpose=PURPOSE, now=T0)
    assert store.status(seal.seal_id)["state"] == "unconsumed"
    store.consume(seal, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0)


@pytest.mark.parametrize(
    "kwargs,error",
    [
        ({"secret_key": OTHER_KEY}, SealInvalidMacError),
        ({"expected_purpose": "pay_vendor"}, SealPurposeMismatchError),
        ({"now": T0 + timedelta(hours=1)}, SealExpiredError),
    ],
)
def test_failed_checks_do_not_consume(store, kwargs, error):
    seal = make_seal()
    store.register(seal, secret_key=KEY, now=T0)
    args = {"secret_key": KEY, "expected_purpose": PURPOSE, "now": T0}
    args.update(kwargs)
    with pytest.raises(error):
        store.consume(seal, PAYLOAD, **args)
    assert store.status(seal.seal_id)["state"] == "unconsumed"


def test_consume_requires_registration(store):
    with pytest.raises(SealNotRegisteredError):
        store.consume(make_seal(), PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0)


def test_register_duplicate_rejected(store):
    seal = make_seal()
    store.register(seal, secret_key=KEY, now=T0)
    with pytest.raises(SealDuplicateError):
        store.register(seal, secret_key=KEY, now=T0)


def test_register_rejects_bad_mac_and_expired(store):
    seal = make_seal()
    with pytest.raises(SealInvalidMacError):
        store.register(seal, secret_key=OTHER_KEY, now=T0)
    with pytest.raises(SealExpiredError):
        store.register(seal, secret_key=KEY, now=T0 + timedelta(days=1))
    assert store.status(seal.seal_id) is None


def test_substituted_seal_with_same_id_is_refused(store):
    """A different validly signed seal reusing a registered seal_id cannot consume it."""
    original = make_seal(seal_id="fixed-id")
    store.register(original, secret_key=KEY, now=T0)
    other_payload = dict(PAYLOAD, to="someone-else@example.com")
    substitute = make_seal(seal_id="fixed-id", payload=other_payload)
    with pytest.raises(SealTamperedError):
        store.consume(substitute, other_payload, secret_key=KEY, expected_purpose=PURPOSE, now=T0)
    assert store.status("fixed-id")["state"] == "unconsumed"


def test_revoke_blocks_consume(store):
    seal = make_seal()
    store.register(seal, secret_key=KEY, now=T0)
    assert store.revoke(seal.seal_id, reason="customer asked to hold", now=T0) is True
    assert store.revoke(seal.seal_id, now=T0) is False
    with pytest.raises(SealRevokedError):
        store.consume(seal, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0)
    status = store.status(seal.seal_id)
    assert status["state"] == "revoked"
    assert status["revoke_reason"] == "customer asked to hold"
    assert status["consumed_at"] is None


def test_revoke_after_consume_and_missing(store):
    seal = make_seal()
    store.register(seal, secret_key=KEY, now=T0)
    store.consume(seal, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0)
    assert store.revoke(seal.seal_id, now=T0) is False
    assert store.revoke("missing", now=T0) is False


def test_status_unknown_seal(store):
    assert store.status("nope") is None


def test_sqlite_store_is_durable_across_instances(tmp_path):
    path = tmp_path / "seals.db"
    seal = make_seal()
    with SQLiteSealStore(path) as first:
        first.register(seal, secret_key=KEY, now=T0)
        first.consume(seal, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0)
    with SQLiteSealStore(path) as second:
        with pytest.raises(SealConsumedError):
            second.consume(seal, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0)


def test_sqlite_store_detects_edited_row(tmp_path):
    path = tmp_path / "seals.db"
    seal = make_seal()
    with SQLiteSealStore(path) as s:
        s.register(seal, secret_key=KEY, now=T0)
    raw = sqlite3.connect(path)
    raw.execute("UPDATE seals SET approver_id = 'mallory' WHERE seal_id = ?", (seal.seal_id,))
    raw.commit()
    raw.close()
    with SQLiteSealStore(path) as s:
        with pytest.raises(SealTamperedError):
            s.consume(seal, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0)


def test_sqlite_closed_store_raises(tmp_path):
    s = SQLiteSealStore(tmp_path / "seals.db")
    s.close()
    s.close()
    with pytest.raises(SealError):
        s.status("x")


def test_sqlite_concurrent_consume_exactly_once(tmp_path):
    path = tmp_path / "seals.db"
    seal = make_seal()
    with SQLiteSealStore(path) as s:
        s.register(seal, secret_key=KEY, now=T0)

    workers = 12
    barrier = threading.Barrier(workers)
    results: list[str] = []
    lock = threading.Lock()

    def worker() -> None:
        with SQLiteSealStore(path) as own:
            barrier.wait()
            try:
                own.consume(seal, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0)
                outcome = "ok"
            except SealConsumedError:
                outcome = "consumed"
            except Exception as exc:  # pragma: no cover - surfaced by the assert
                outcome = f"error:{type(exc).__name__}:{exc}"
        with lock:
            results.append(outcome)

    threads = [threading.Thread(target=worker) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert results.count("ok") == 1, results
    assert results.count("consumed") == workers - 1, results


def test_shared_store_instance_concurrent_consume_exactly_once(store):
    seal = make_seal()
    store.register(seal, secret_key=KEY, now=T0)
    workers = 8
    barrier = threading.Barrier(workers)
    results: list[str] = []
    lock = threading.Lock()

    def worker() -> None:
        barrier.wait()
        try:
            store.consume(seal, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0)
            outcome = "ok"
        except SealConsumedError:
            outcome = "consumed"
        with lock:
            results.append(outcome)

    threads = [threading.Thread(target=worker) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(results) == ["consumed"] * (workers - 1) + ["ok"]


# -- expected_purpose is required --------------------------------------------
def test_verify_requires_expected_purpose():
    with pytest.raises(TypeError):
        verify_seal(make_seal(), PAYLOAD, secret_key=KEY, now=T0)  # type: ignore[call-arg]


@pytest.mark.parametrize("bad", [None, "", "   ", 5, "\ud800", b"send_email"])
def test_verify_rejects_blank_expected_purpose(bad):
    with pytest.raises(SealValidationError):
        verify_seal(make_seal(), PAYLOAD, secret_key=KEY, expected_purpose=bad, now=T0)


def test_consume_requires_expected_purpose(store):
    seal = make_seal()
    store.register(seal, secret_key=KEY, now=T0)
    with pytest.raises(TypeError):
        store.consume(seal, PAYLOAD, secret_key=KEY, now=T0)  # type: ignore[call-arg]
    for bad in (None, "", "  ", "\ud800"):
        with pytest.raises(SealValidationError):
            store.consume(seal, PAYLOAD, secret_key=KEY, expected_purpose=bad, now=T0)
    assert store.status(seal.seal_id)["state"] == "unconsumed"


def test_consume_refuses_seal_minted_for_other_purpose(store):
    refund_seal = make_seal(purpose="issue_refund")
    store.register(refund_seal, secret_key=KEY, now=T0)
    with pytest.raises(SealPurposeMismatchError):
        store.consume(refund_seal, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0)
    assert store.status(refund_seal.seal_id)["state"] == "unconsumed"


# -- verified snapshot --------------------------------------------------------
def test_receipt_carries_verified_canonical_payload(store):
    seal = make_seal()
    store.register(seal, secret_key=KEY, now=T0)
    original = json.loads(json.dumps(PAYLOAD))
    receipt = store.consume(seal, original, secret_key=KEY, expected_purpose=PURPOSE, now=T0)
    assert receipt["canonical_payload"] == canonical_json(PAYLOAD)
    assert isinstance(receipt["canonical_payload"], str)
    # Mutating the caller's dict after consume cannot change what was verified.
    original["to"] = "attacker@example.com"
    original["meta"]["retry"] = True
    assert json.loads(receipt["canonical_payload"]) == PAYLOAD
    digest = "sha256:" + hashlib.sha256(
        (CANONICAL_VERSION + "\n" + receipt["canonical_payload"]).encode("utf-8")
    ).hexdigest()
    assert digest == receipt["payload_digest"] == seal.payload_digest


# -- all signed claims compared ---------------------------------------------
def test_reminted_seal_differing_only_in_issued_at_is_refused(store):
    original = make_seal(seal_id="same-id", now=T0, ttl_seconds=900)
    remint = make_seal(seal_id="same-id", now=T0 + timedelta(seconds=60), ttl_seconds=840)
    # Only issued_at (and therefore the MAC) differ; both MACs are valid.
    assert original.issued_at != remint.issued_at
    for name in ("seal_id", "version", "purpose", "approver_id", "payload_digest", "expires_at"):
        assert getattr(original, name) == getattr(remint, name)
    verify_seal(remint, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0 + timedelta(seconds=60))
    store.register(original, secret_key=KEY, now=T0)
    with pytest.raises(SealTamperedError):
        store.consume(
            remint, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0 + timedelta(seconds=60)
        )
    assert store.status("same-id")["state"] == "unconsumed"
    store.consume(original, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0 + timedelta(seconds=60))


def test_sqlite_store_detects_edited_mac_or_issued_at(tmp_path):
    path = tmp_path / "seals.db"
    seal = make_seal()
    with SQLiteSealStore(path) as s:
        s.register(seal, secret_key=KEY, now=T0)
        assert "mac" not in s.status(seal.seal_id)
    check = sqlite3.connect(path)
    assert check.execute("SELECT mac FROM seals").fetchone()[0] == seal.mac
    check.close()
    for column, value in (("issued_at", "2026-01-15T11:59:00Z"), ("mac", "0" * 64)):
        raw = sqlite3.connect(path)
        original = raw.execute(f"SELECT {column} FROM seals").fetchone()[0]
        raw.execute(f"UPDATE seals SET {column} = ?", (value,))
        raw.commit()
        with SQLiteSealStore(path) as s:
            with pytest.raises(SealTamperedError):
                s.consume(seal, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0)
        raw.execute(f"UPDATE seals SET {column} = ?", (original,))
        raw.commit()
        raw.close()
    with SQLiteSealStore(path) as s:
        s.consume(seal, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0)


# -- expiry is checked after the write lock and claim checks ------------------
def test_seal_expiring_while_waiting_for_lock_is_refused(tmp_path, monkeypatch):
    import totum_controls.seal as seal_mod

    path = tmp_path / "seals.db"
    clock = [T0]
    monkeypatch.setattr(seal_mod, "_utcnow", lambda: clock[0])

    seal = mint_seal(
        PAYLOAD, secret_key=KEY, purpose=PURPOSE, approver_id="alice", ttl_seconds=60, now=T0
    )
    with SQLiteSealStore(path) as s:
        s.register(seal, secret_key=KEY, now=T0)

    entering_begin = threading.Event()
    real_connect = sqlite3.connect

    class _SignalingConnection(sqlite3.Connection):
        def execute(self, sql, *args, **kwargs):
            if isinstance(sql, str) and sql.strip().upper() == "BEGIN IMMEDIATE":
                entering_begin.set()
            return super().execute(sql, *args, **kwargs)

    def signaling_connect(*args, **kwargs):
        kwargs["factory"] = _SignalingConnection
        return real_connect(*args, **kwargs)

    holder = real_connect(path, isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    outcome: dict[str, object] = {}

    monkeypatch.setattr(seal_mod.sqlite3, "connect", signaling_connect)

    def consumer() -> None:
        with SQLiteSealStore(path, timeout=30) as own:
            outcome["clock_at_call"] = clock[0]
            try:
                own.consume(seal, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE)
                outcome["result"] = "consumed"
            except SealError as exc:
                outcome["result"] = type(exc).__name__

    thread = threading.Thread(target=consumer)
    thread.start()
    try:
        assert entering_begin.wait(5), "worker never reached BEGIN IMMEDIATE"
        # Give SQLite a brief moment to block on the active write lock, then advance clock past expiry.
        time.sleep(0.05)
        assert thread.is_alive(), "consume() did not block on the write lock"
        clock[0] = T0 + timedelta(seconds=61)
    finally:
        holder.execute("ROLLBACK")
        holder.close()
        thread.join(10)

    assert outcome["clock_at_call"] == T0
    assert outcome["result"] == "SealExpiredError"
    with SQLiteSealStore(path) as s:
        row = s.status(seal.seal_id)
    assert row["state"] == "unconsumed"
    assert row["consumed_at"] is None


def test_seal_expiring_during_claim_check_is_refused(tmp_path, monkeypatch):
    import totum_controls.seal as seal_mod

    path = tmp_path / "seals.db"
    clock = [T0]
    monkeypatch.setattr(seal_mod, "_utcnow", lambda: clock[0])

    seal = mint_seal(
        PAYLOAD, secret_key=KEY, purpose=PURPOSE, approver_id="alice", ttl_seconds=60, now=T0
    )

    real_claims_match = seal_mod._claims_match

    def slow_claims_match(record, presented):
        matched = real_claims_match(record, presented)
        # Advance the clock past expiry during the stored-claim comparison.
        clock[0] = T0 + timedelta(seconds=60)
        return matched

    monkeypatch.setattr(seal_mod, "_claims_match", slow_claims_match)

    # SQLite store
    with SQLiteSealStore(path) as s:
        s.register(seal, secret_key=KEY, now=T0)
        clock[0] = T0
        with pytest.raises(SealExpiredError):
            s.consume(seal, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE)
        assert s.status(seal.seal_id)["state"] == "unconsumed"

    # Memory store
    with MemorySealStore() as m:
        m.register(seal, secret_key=KEY, now=T0)
        clock[0] = T0
        with pytest.raises(SealExpiredError):
            m.consume(seal, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE)
        assert m.status(seal.seal_id)["state"] == "unconsumed"


def test_consumed_at_matches_post_lock_clock(tmp_path):
    seal = mint_seal(PAYLOAD, secret_key=KEY, purpose=PURPOSE, approver_id="alice")
    with SQLiteSealStore(tmp_path / "seals.db") as s:
        s.register(seal, secret_key=KEY)
        before = datetime.now(timezone.utc).replace(microsecond=0)
        receipt = s.consume(seal, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE)
        after = datetime.now(timezone.utc)
        stored = s.status(seal.seal_id)["consumed_at"]
    assert receipt["consumed_at"] == stored
    consumed = datetime.strptime(stored, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    assert before <= consumed <= after


# -- storage errors ----------------------------------------------------------
def test_lock_timeout_raises_seal_storage_error(tmp_path):
    path = tmp_path / "seals.db"
    seal = make_seal()
    with SQLiteSealStore(path) as s:
        s.register(seal, secret_key=KEY, now=T0)
    holder = sqlite3.connect(path, isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    try:
        with SQLiteSealStore(path, timeout=0.05) as s:
            with pytest.raises(SealStorageError) as info:
                s.consume(seal, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0)
            assert isinstance(info.value, SealError)
            assert isinstance(info.value.__cause__, sqlite3.OperationalError)
            other = make_seal()
            with pytest.raises(SealStorageError) as info2:
                s.register(other, secret_key=KEY, now=T0)
            assert isinstance(info2.value.__cause__, sqlite3.OperationalError)
            with pytest.raises(SealStorageError):
                s.revoke(seal.seal_id, now=T0)
            # The store still works once the lock is released.
            holder.execute("ROLLBACK")
            assert s.status(seal.seal_id)["state"] == "unconsumed"
            s.consume(seal, PAYLOAD, secret_key=KEY, expected_purpose=PURPOSE, now=T0)
    finally:
        if holder.in_transaction:
            holder.execute("ROLLBACK")
        holder.close()


class _TrackingConnection(sqlite3.Connection):
    closed_count = 0

    def close(self) -> None:
        type(self).closed_count += 1
        super().close()


def test_schema_init_failure_closes_connection(tmp_path, monkeypatch):
    path = tmp_path / "not-a-db.db"
    path.write_bytes(b"this is not an sqlite database" * 100)
    real_connect = sqlite3.connect

    def tracking_connect(*args, **kwargs):
        return real_connect(*args, factory=_TrackingConnection, **kwargs)

    _TrackingConnection.closed_count = 0
    monkeypatch.setattr("totum_controls.seal.sqlite3.connect", tracking_connect)
    with pytest.raises(SealStorageError) as info:
        SQLiteSealStore(path)
    assert isinstance(info.value.__cause__, sqlite3.DatabaseError)
    assert _TrackingConnection.closed_count == 1


def test_incompatible_schema_is_refused_and_closed(tmp_path, monkeypatch):
    path = tmp_path / "old.db"
    raw = sqlite3.connect(path)
    raw.execute("CREATE TABLE seals (seal_id TEXT PRIMARY KEY)")
    raw.commit()
    raw.close()
    real_connect = sqlite3.connect

    def tracking_connect(*args, **kwargs):
        return real_connect(*args, factory=_TrackingConnection, **kwargs)

    _TrackingConnection.closed_count = 0
    monkeypatch.setattr("totum_controls.seal.sqlite3.connect", tracking_connect)
    with pytest.raises(SealStorageError, match="incompatible schema"):
        SQLiteSealStore(path)
    assert _TrackingConnection.closed_count == 1


def test_unopenable_path_raises_seal_storage_error(tmp_path):
    with pytest.raises(SealStorageError) as info:
        SQLiteSealStore(tmp_path / "missing-dir" / "seals.db")
    assert isinstance(info.value.__cause__, sqlite3.Error)


def test_status_does_not_expose_mac(store):
    seal = make_seal()
    store.register(seal, secret_key=KEY, now=T0)
    record = store.status(seal.seal_id)
    assert "mac" not in record
    assert record["issued_at"] == seal.issued_at


@pytest.mark.parametrize("bad_ttl", [10**18, 10**12])
def test_mint_seal_rejects_overflow_ttl(bad_ttl):
    with pytest.raises(SealValidationError, match="timestamp range"):
        mint_seal(
            PAYLOAD,
            secret_key=KEY,
            purpose=PURPOSE,
            approver_id="alice",
            ttl_seconds=bad_ttl,
            now=T0,
        )
