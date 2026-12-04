"""Keyed, content-bound, single-use approval seals.

Problem
-------
An AI agent drafts an outbound action (an email, an invoice, a transfer, a
webhook call). A human approves it. Two things must then hold at the moment the
action executes:

1. The content being executed is the content the human approved: its
   ``totum-seal.v1`` canonical JSON form (see below) is identical.
2. The approval really came from the human-approval side, for this purpose,
   and it is used once.

Trust model
-----------
* A bare SHA-256 digest proves content equality only when it is compared with
  a reference digest that you already trust. It does not prove origin.
  Anything that can compute a hash, including the agent, can produce a
  "matching approval" for content it wrote itself.
* Seals are therefore signed with **HMAC-SHA256** under a ``secret_key``. A
  keyed MAC proves the claims came from a holder of the key, that is, the
  approval authority. The human-facing approval service uses the key to mint
  seals, and the action-execution boundary uses it to verify them. The agent
  never sees the key and holds neither role.
* The action-execution boundary (the code that actually sends the email or
  moves the money) verifies the seal against the payload it is about to
  execute, for an explicit ``expected_purpose``, then **atomically consumes**
  it in a seal store. A consumed or revoked seal can never authorize a second
  execution.
* ``consume`` returns a receipt whose ``canonical_payload`` is the exact
  canonical JSON string that was verified. Dispatch from that verified
  snapshot (for example ``json.loads(receipt["canonical_payload"])``), not
  from a caller-owned dict that could be mutated after verification. When the
  exact wire bytes matter (for example a rendered MIME message or a signed
  HTTP body), include those final serialized bytes, or their digest, in the
  approved payload itself.
* The SQLite seal store must live outside the agent's write reach (a path the
  agent's process and tools cannot write). If the agent can edit the store, it
  can reset ``consumed_at`` and replay an approval.

MACs and digests are compared with :func:`hmac.compare_digest`. Verification
fails closed: any doubt (bad MAC, wrong purpose, changed payload, expired,
unregistered, consumed, revoked, storage failure) raises a :class:`SealError`
subclass. During ``consume`` the expiry check uses a clock reading taken
after the store's write lock is held, and that same timestamp is recorded as
``consumed_at``.

Canonical form (``totum-seal.v1``)
----------------------------------
Payloads are serialized deterministically with :func:`canonical_json`:
``json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False,
allow_nan=False)`` over a strict value domain:

* objects: :class:`~collections.abc.Mapping` with ``str`` keys;
* arrays: ``list`` only (tuples, sets and other iterables are rejected so the
  caller decides the order explicitly);
* ``str`` (must be encodable as UTF-8, so lone surrogates are rejected);
* ``int`` within the IEEE-754 safe-integer range ``±(2**53 - 1)``;
* ``bool`` and ``None``.

``float`` values are rejected outright. Represent money as integer cents or as
a decimal string. Keys are sorted by Unicode code point (Python's default
string ordering). Nesting deeper than ``MAX_DEPTH`` is rejected.

The payload digest is
``"sha256:" + sha256(b"totum-seal.v1\\n" + canonical_json(payload).encode("utf-8"))``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

__all__ = [
    "CANONICAL_VERSION",
    "MAX_DEPTH",
    "MIN_SECRET_KEY_BYTES",
    "ApprovalSeal",
    "MemorySealStore",
    "SQLiteSealStore",
    "SealConsumedError",
    "SealDuplicateError",
    "SealError",
    "SealExpiredError",
    "SealInvalidMacError",
    "SealNotRegisteredError",
    "SealPurposeMismatchError",
    "SealRevokedError",
    "SealStorageError",
    "SealTamperedError",
    "SealValidationError",
    "canonical_json",
    "mint_seal",
    "payload_digest",
    "verify_seal",
]

CANONICAL_VERSION = "totum-seal.v1"
MIN_SECRET_KEY_BYTES = 16
MAX_DEPTH = 64
_MAX_SAFE_INT = 2**53 - 1
_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
_TIME_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
_SEAL_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,128}")


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------
class SealError(Exception):
    """Base class for every seal failure. Catch this to fail closed."""


class SealValidationError(SealError, ValueError):
    """Malformed input: bad payload, bad key, bad seal fields, wrong version."""


class SealInvalidMacError(SealError):
    """The seal's MAC does not verify under the given key."""


class SealTamperedError(SealError):
    """The payload (or stored claims) differ from what was approved."""


class SealExpiredError(SealError):
    """The seal's ``expires_at`` is at or before ``now``."""


class SealPurposeMismatchError(SealError):
    """The seal was minted for a different purpose."""


class SealNotRegisteredError(SealError):
    """The seal is not present in the store."""


class SealConsumedError(SealError):
    """The seal has already been used once."""


class SealRevokedError(SealError):
    """The seal was revoked before use."""


class SealDuplicateError(SealError):
    """A seal with this ``seal_id`` is already registered."""


class SealStorageError(SealError):
    """The seal store failed (for example a lock timeout or an unreadable file).

    The original :class:`sqlite3.Error` is kept as ``__cause__``. Nothing was
    consumed or changed.
    """


# ---------------------------------------------------------------------------
# Canonical JSON and digest
# ---------------------------------------------------------------------------
def _normalize(value: Any, path: str, depth: int) -> Any:
    if depth > MAX_DEPTH:
        raise SealValidationError(f"payload nesting exceeds {MAX_DEPTH} levels at {path}")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if not -_MAX_SAFE_INT <= value <= _MAX_SAFE_INT:
            raise SealValidationError(
                f"integer at {path} is outside ±(2**53 - 1); encode it as a string"
            )
        return int(value)
    if isinstance(value, float):
        raise SealValidationError(
            f"float at {path} is not allowed; use integer cents or a decimal string"
        )
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise SealValidationError(f"string at {path} is not valid UTF-8") from exc
        return value
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise SealValidationError(
                    f"object key at {path} must be str, got {type(key).__name__}"
                )
            out[_normalize(key, f"{path}.<key>", depth + 1)] = _normalize(
                item, f"{path}.{key}", depth + 1
            )
        return out
    if isinstance(value, list):
        return [_normalize(item, f"{path}[{i}]", depth + 1) for i, item in enumerate(value)]
    raise SealValidationError(
        f"value at {path} has unsupported type {type(value).__name__}"
    )


def canonical_json(payload: Mapping[str, Any]) -> str:
    """Serialize ``payload`` in the ``totum-seal.v1`` canonical form."""
    if not isinstance(payload, Mapping):
        raise SealValidationError(
            f"payload must be a Mapping, got {type(payload).__name__}"
        )
    normalized = _normalize(payload, "$", 0)
    try:
        return json.dumps(
            normalized,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:  # pragma: no cover - _normalize guards this
        raise SealValidationError(str(exc)) from exc


def payload_digest(payload: Mapping[str, Any]) -> str:
    """Return ``"sha256:<hex>"`` over the versioned canonical payload."""
    data = f"{CANONICAL_VERSION}\n{canonical_json(payload)}".encode("utf-8")
    return "sha256:" + hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Time helpers (explicit format: works the same on Python 3.10+)
# ---------------------------------------------------------------------------
def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _resolve_now(now: datetime | None) -> datetime:
    if now is None:
        return _utcnow()
    if not isinstance(now, datetime):
        raise SealValidationError("now must be a datetime")
    if now.tzinfo is None or now.utcoffset() is None:
        raise SealValidationError("now must be timezone-aware")
    return now.astimezone(timezone.utc)


def _format_time(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime(_TIME_FORMAT)


def _parse_time(text: Any, field: str) -> datetime:
    if not isinstance(text, str) or _TIME_RE.fullmatch(text) is None:
        raise SealValidationError(f"{field} must be a UTC timestamp like 2026-01-31T12:00:00Z")
    try:
        return datetime.strptime(text, _TIME_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise SealValidationError(f"{field} is not a valid timestamp") from exc


def _check_key(secret_key: Any) -> bytes:
    if not isinstance(secret_key, bytes):
        raise SealValidationError("secret_key must be bytes")
    if len(secret_key) < MIN_SECRET_KEY_BYTES:
        raise SealValidationError(
            f"secret_key must be at least {MIN_SECRET_KEY_BYTES} bytes"
        )
    return secret_key


def _check_text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SealValidationError(f"{field} must be a non-empty string")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise SealValidationError(f"{field} is not valid UTF-8") from exc
    return value


# ---------------------------------------------------------------------------
# Seal
# ---------------------------------------------------------------------------
_FIELDS = (
    "seal_id",
    "version",
    "purpose",
    "approver_id",
    "payload_digest",
    "issued_at",
    "expires_at",
    "mac",
)


@dataclass(frozen=True)
class ApprovalSeal:
    """A signed claim: ``approver_id`` approved ``payload_digest`` for ``purpose``."""

    seal_id: str
    version: str
    purpose: str
    approver_id: str
    payload_digest: str
    issued_at: str
    expires_at: str
    mac: str

    def __post_init__(self) -> None:
        if not isinstance(self.seal_id, str) or _SEAL_ID_RE.fullmatch(self.seal_id) is None:
            raise SealValidationError(
                "seal_id must be 1-128 characters of [A-Za-z0-9_.:-]"
            )
        if not isinstance(self.version, str) or not self.version:
            raise SealValidationError("version must be a non-empty string")
        _check_text(self.purpose, "purpose")
        _check_text(self.approver_id, "approver_id")
        if (
            not isinstance(self.payload_digest, str)
            or _DIGEST_RE.fullmatch(self.payload_digest) is None
        ):
            raise SealValidationError("payload_digest must be 'sha256:' + 64 lowercase hex")
        issued = _parse_time(self.issued_at, "issued_at")
        expires = _parse_time(self.expires_at, "expires_at")
        if expires <= issued:
            raise SealValidationError("expires_at must be after issued_at")
        if not isinstance(self.mac, str) or _HEX64_RE.fullmatch(self.mac) is None:
            raise SealValidationError("mac must be 64 lowercase hex characters")

    def claims(self) -> dict[str, str]:
        """The signed fields (everything except ``mac``)."""
        return {name: getattr(self, name) for name in _FIELDS if name != "mac"}

    def to_dict(self) -> dict[str, str]:
        return {name: getattr(self, name) for name in _FIELDS}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ApprovalSeal":
        if not isinstance(data, Mapping):
            raise SealValidationError("seal data must be a mapping")
        keys = set(data.keys())
        expected = set(_FIELDS)
        if keys != expected:
            missing = sorted(expected - keys)
            extra = sorted(str(k) for k in keys - expected)
            raise SealValidationError(
                f"seal fields mismatch; missing={missing} unexpected={extra}"
            )
        for name in _FIELDS:
            if not isinstance(data[name], str):
                raise SealValidationError(f"seal field {name} must be a string")
        return cls(**{name: data[name] for name in _FIELDS})


def _compute_mac(secret_key: bytes, claims: Mapping[str, str]) -> str:
    message = canonical_json(claims).encode("utf-8")
    return hmac.new(secret_key, message, hashlib.sha256).hexdigest()


def mint_seal(
    payload: Mapping[str, Any],
    *,
    secret_key: bytes,
    purpose: str,
    approver_id: str,
    ttl_seconds: int = 900,
    now: datetime | None = None,
    seal_id: str | None = None,
) -> ApprovalSeal:
    """Mint a seal approving exactly ``payload``. Run this on the approval side."""
    _check_key(secret_key)
    _check_text(purpose, "purpose")
    _check_text(approver_id, "approver_id")
    if isinstance(ttl_seconds, bool) or type(ttl_seconds) is not int or ttl_seconds <= 0:
        raise SealValidationError("ttl_seconds must be a positive int")
    issued = _resolve_now(now).replace(microsecond=0)
    try:
        expires = issued + timedelta(seconds=ttl_seconds)
    except (OverflowError, ValueError) as exc:
        raise SealValidationError("ttl_seconds exceeds supported timestamp range") from exc
    claims = {
        "version": CANONICAL_VERSION,
        "seal_id": secrets.token_hex(16) if seal_id is None else seal_id,
        "purpose": purpose,
        "approver_id": approver_id,
        "payload_digest": payload_digest(payload),
        "issued_at": _format_time(issued),
        "expires_at": _format_time(expires),
    }
    if not isinstance(claims["seal_id"], str) or _SEAL_ID_RE.fullmatch(claims["seal_id"]) is None:
        raise SealValidationError("seal_id must be 1-128 characters of [A-Za-z0-9_.:-]")
    return ApprovalSeal(mac=_compute_mac(secret_key, claims), **claims)


def _check_expected_purpose(expected_purpose: Any) -> str:
    return _check_text(expected_purpose, "expected_purpose")


def _check_signed_claims(seal: ApprovalSeal, secret_key: bytes) -> None:
    """Key, type, version and MAC. Pure CPU checks; no clock, no store."""
    _check_key(secret_key)
    if not isinstance(seal, ApprovalSeal):
        raise SealValidationError("seal must be an ApprovalSeal")
    if seal.version != CANONICAL_VERSION:
        raise SealValidationError(
            f"unsupported seal version {seal.version!r}; expected {CANONICAL_VERSION!r}"
        )
    expected_mac = _compute_mac(secret_key, seal.claims())
    if not hmac.compare_digest(expected_mac.encode("ascii"), seal.mac.encode("ascii")):
        raise SealInvalidMacError("seal MAC does not verify")


def _check_content(
    seal: ApprovalSeal,
    payload: Mapping[str, Any],
    *,
    secret_key: bytes,
    expected_purpose: Any,
) -> str:
    """Every clock-free check. Returns the verified canonical JSON string.

    The payload is canonicalized exactly once; the digest and the returned
    snapshot both come from that one string.
    """
    purpose = _check_expected_purpose(expected_purpose)
    _check_signed_claims(seal, secret_key)
    if not hmac.compare_digest(seal.purpose.encode("utf-8"), purpose.encode("utf-8")):
        raise SealPurposeMismatchError(
            f"seal purpose {seal.purpose!r} does not match {purpose!r}"
        )
    canonical = canonical_json(payload)
    data = f"{CANONICAL_VERSION}\n{canonical}".encode("utf-8")
    actual = "sha256:" + hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(actual.encode("ascii"), seal.payload_digest.encode("ascii")):
        raise SealTamperedError("payload does not match the approved content")
    return canonical


def _check_expiry(seal: ApprovalSeal, current: datetime) -> None:
    if current >= _parse_time(seal.expires_at, "expires_at"):
        raise SealExpiredError(f"seal expired at {seal.expires_at}")


def verify_seal(
    seal: ApprovalSeal,
    payload: Mapping[str, Any],
    *,
    secret_key: bytes,
    expected_purpose: str,
    now: datetime | None = None,
) -> None:
    """Raise a :class:`SealError` unless ``seal`` approves exactly ``payload``.

    ``expected_purpose`` is required: the executor must state which action it
    is about to perform, so an approval minted for another purpose under the
    same key is refused.

    Order: expected purpose given, key and version, MAC, purpose, payload
    digest, expiry. This checks the cryptography only; use a store's
    ``consume`` to also enforce single use.
    """
    explicit = None if now is None else _resolve_now(now)
    _check_content(seal, payload, secret_key=secret_key, expected_purpose=expected_purpose)
    _check_expiry(seal, explicit if explicit is not None else _utcnow())


def _receipt(seal: ApprovalSeal, consumed_at: str, canonical_payload: str) -> dict[str, Any]:
    return {
        "status": "consumed",
        "seal_id": seal.seal_id,
        "version": seal.version,
        "purpose": seal.purpose,
        "approver_id": seal.approver_id,
        "payload_digest": seal.payload_digest,
        "issued_at": seal.issued_at,
        "expires_at": seal.expires_at,
        "consumed_at": consumed_at,
        "canonical_payload": canonical_payload,
    }


def _state(consumed_at: Any, revoked_at: Any) -> str:
    if revoked_at is not None:
        return "revoked"
    if consumed_at is not None:
        return "consumed"
    return "unconsumed"


# Every field the MAC covers, plus the MAC itself. The stores compare all of
# them, so a different seal that reuses a registered ``seal_id`` is refused
# even when it differs only in ``issued_at``.
_STORED_SEAL_FIELDS = _FIELDS


def _claims_match(stored: Mapping[str, Any], seal: ApprovalSeal) -> bool:
    ok = True
    for name in _STORED_SEAL_FIELDS:
        value = stored[name]
        if not isinstance(value, str):
            return False
        # Evaluate every field so the comparison does not stop early.
        ok &= hmac.compare_digest(value.encode("utf-8"), getattr(seal, name).encode("utf-8"))
    return ok


# ---------------------------------------------------------------------------
# SQLite store (durable)
# ---------------------------------------------------------------------------
_SCHEMA = """
CREATE TABLE IF NOT EXISTS seals (
    seal_id        TEXT PRIMARY KEY,
    version        TEXT NOT NULL,
    purpose        TEXT NOT NULL,
    approver_id    TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    issued_at      TEXT NOT NULL,
    expires_at     TEXT NOT NULL,
    mac            TEXT NOT NULL,
    registered_at  TEXT NOT NULL,
    consumed_at    TEXT,
    revoked_at     TEXT,
    revoke_reason  TEXT
)
"""

_ROW_COLUMNS = _STORED_SEAL_FIELDS + (
    "registered_at",
    "consumed_at",
    "revoked_at",
    "revoke_reason",
)
# ``status()`` reports everything except the MAC, so a status record is not a
# ready-made copy of a presentable seal.
_STATUS_COLUMNS = tuple(name for name in _ROW_COLUMNS if name != "mac")


def _rollback_if_open(db: sqlite3.Connection) -> None:
    """Roll back only an open transaction, and never mask the original error."""
    if db.in_transaction:
        try:
            db.execute("ROLLBACK")
        except sqlite3.Error:
            pass


class SQLiteSealStore:
    """Durable single-use seal registry backed by SQLite.

    Put ``db_path`` somewhere the agent cannot write. Each consume runs inside
    ``BEGIN IMMEDIATE``, reads the clock only once that write lock is held,
    and finishes with a conditional ``UPDATE`` whose row count must be exactly
    1, so two processes racing on one seal cannot both succeed and a seal that
    expires while waiting for the lock is refused.

    SQLite failures (for example a lock timeout) raise :class:`SealStorageError`
    with the original :class:`sqlite3.Error` as ``__cause__``.
    """

    def __init__(self, db_path: str | Path, *, timeout: float = 30.0) -> None:
        self._path = str(db_path)
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(
                self._path, timeout=timeout, isolation_level=None, check_same_thread=False
            )
        except sqlite3.Error as exc:
            raise SealStorageError(f"cannot open seal store at {self._path}: {exc}") from exc
        try:
            conn.execute(_SCHEMA)
            columns = {row[1] for row in conn.execute("PRAGMA table_info(seals)")}
        except sqlite3.Error as exc:
            conn.close()
            raise SealStorageError(f"cannot initialize seal store at {self._path}: {exc}") from exc
        missing = sorted(set(_ROW_COLUMNS) - columns)
        if missing:
            conn.close()
            raise SealStorageError(
                f"seal store at {self._path} has an incompatible schema; missing {missing}"
            )
        self._conn = conn

    # -- lifecycle --------------------------------------------------------
    def _db(self) -> sqlite3.Connection:
        if self._conn is None:
            raise SealStorageError("seal store is closed")
        return self._conn

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self) -> "SQLiteSealStore":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    # -- operations -------------------------------------------------------
    def register(
        self, seal: ApprovalSeal, *, secret_key: bytes, now: datetime | None = None
    ) -> None:
        """Record a freshly minted seal so it can be consumed once."""
        _check_signed_claims(seal, secret_key)
        current = _resolve_now(now)
        _check_expiry(seal, current)
        with self._lock:
            db = self._db()
            try:
                db.execute(
                    f"INSERT INTO seals ({', '.join(_STORED_SEAL_FIELDS)}, registered_at)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    tuple(getattr(seal, name) for name in _STORED_SEAL_FIELDS)
                    + (_format_time(current),),
                )
            except sqlite3.IntegrityError as exc:
                raise SealDuplicateError(f"seal {seal.seal_id} is already registered") from exc
            except sqlite3.Error as exc:
                _rollback_if_open(db)
                raise SealStorageError(f"could not register seal {seal.seal_id}: {exc}") from exc

    def consume(
        self,
        seal: ApprovalSeal,
        payload: Mapping[str, Any],
        *,
        secret_key: bytes,
        expected_purpose: str,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Verify ``seal`` against ``payload`` and mark it used, exactly once.

        Returns a receipt. ``receipt["canonical_payload"]`` is the verified
        canonical JSON string; dispatch from it, not from ``payload``.
        """
        explicit = None if now is None else _resolve_now(now)
        canonical = _check_content(
            seal, payload, secret_key=secret_key, expected_purpose=expected_purpose
        )
        with self._lock:
            db = self._db()
            try:
                db.execute("BEGIN IMMEDIATE")
                row = db.execute(
                    f"SELECT {', '.join(_ROW_COLUMNS)} FROM seals WHERE seal_id = ?",
                    (seal.seal_id,),
                ).fetchone()
                if row is None:
                    raise SealNotRegisteredError(f"seal {seal.seal_id} is not registered")
                record = dict(zip(_ROW_COLUMNS, row))
                if not _claims_match(record, seal):
                    raise SealTamperedError("stored seal claims do not match the presented seal")
                if record["revoked_at"] is not None:
                    raise SealRevokedError(
                        f"seal {seal.seal_id} was revoked at {record['revoked_at']}"
                    )
                if record["consumed_at"] is not None:
                    raise SealConsumedError(
                        f"seal {seal.seal_id} was consumed at {record['consumed_at']}"
                    )
                # Read the clock after all lock waits, reads, and claim checks,
                # immediately before verifying expiry and marking consumed.
                current = explicit if explicit is not None else _utcnow()
                _check_expiry(seal, current)
                consumed_at = _format_time(current)
                cursor = db.execute(
                    "UPDATE seals SET consumed_at = ? WHERE seal_id = ?"
                    " AND consumed_at IS NULL AND revoked_at IS NULL",
                    (consumed_at, seal.seal_id),
                )
                if cursor.rowcount != 1:
                    raise SealConsumedError(f"seal {seal.seal_id} could not be consumed")
                db.execute("COMMIT")
            except sqlite3.Error as exc:
                _rollback_if_open(db)
                raise SealStorageError(f"could not consume seal {seal.seal_id}: {exc}") from exc
            except BaseException:
                _rollback_if_open(db)
                raise
        return _receipt(seal, consumed_at, canonical)

    def revoke(self, seal_id: str, *, reason: str = "", now: datetime | None = None) -> bool:
        """Revoke an unconsumed seal. Returns ``False`` if absent, used, or already revoked."""
        if not isinstance(reason, str):
            raise SealValidationError("reason must be a string")
        revoked_at = _format_time(_resolve_now(now))
        with self._lock:
            db = self._db()
            try:
                cursor = db.execute(
                    "UPDATE seals SET revoked_at = ?, revoke_reason = ? WHERE seal_id = ?"
                    " AND revoked_at IS NULL AND consumed_at IS NULL",
                    (revoked_at, reason, seal_id),
                )
            except sqlite3.Error as exc:
                _rollback_if_open(db)
                raise SealStorageError(f"could not revoke seal {seal_id}: {exc}") from exc
            return cursor.rowcount == 1

    def status(self, seal_id: str) -> dict[str, Any] | None:
        """Return the stored row plus a derived ``state``, or ``None``."""
        with self._lock:
            db = self._db()
            try:
                row = db.execute(
                    f"SELECT {', '.join(_STATUS_COLUMNS)} FROM seals WHERE seal_id = ?",
                    (seal_id,),
                ).fetchone()
            except sqlite3.Error as exc:
                raise SealStorageError(f"could not read seal {seal_id}: {exc}") from exc
        if row is None:
            return None
        record = dict(zip(_STATUS_COLUMNS, row))
        record["state"] = _state(record["consumed_at"], record["revoked_at"])
        return record


# ---------------------------------------------------------------------------
# In-memory store (tests only)
# ---------------------------------------------------------------------------
class MemorySealStore:
    """Same interface as :class:`SQLiteSealStore`, held in a dict.

    For unit tests only. It is not durable across crashes, restarts, or
    processes, so it cannot enforce single use in a real deployment.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._rows: dict[str, dict[str, Any]] = {}

    def close(self) -> None:
        pass

    def __enter__(self) -> "MemorySealStore":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()

    def register(
        self, seal: ApprovalSeal, *, secret_key: bytes, now: datetime | None = None
    ) -> None:
        _check_signed_claims(seal, secret_key)
        current = _resolve_now(now)
        _check_expiry(seal, current)
        with self._lock:
            if seal.seal_id in self._rows:
                raise SealDuplicateError(f"seal {seal.seal_id} is already registered")
            row: dict[str, Any] = {name: getattr(seal, name) for name in _STORED_SEAL_FIELDS}
            row.update(
                registered_at=_format_time(current),
                consumed_at=None,
                revoked_at=None,
                revoke_reason=None,
            )
            self._rows[seal.seal_id] = row

    def consume(
        self,
        seal: ApprovalSeal,
        payload: Mapping[str, Any],
        *,
        secret_key: bytes,
        expected_purpose: str,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        explicit = None if now is None else _resolve_now(now)
        canonical = _check_content(
            seal, payload, secret_key=secret_key, expected_purpose=expected_purpose
        )
        with self._lock:
            row = self._rows.get(seal.seal_id)
            if row is None:
                raise SealNotRegisteredError(f"seal {seal.seal_id} is not registered")
            if not _claims_match(row, seal):
                raise SealTamperedError("stored seal claims do not match the presented seal")
            if row["revoked_at"] is not None:
                raise SealRevokedError(f"seal {seal.seal_id} was revoked at {row['revoked_at']}")
            if row["consumed_at"] is not None:
                raise SealConsumedError(
                    f"seal {seal.seal_id} was consumed at {row['consumed_at']}"
                )
            current = explicit if explicit is not None else _utcnow()
            _check_expiry(seal, current)
            consumed_at = _format_time(current)
            row["consumed_at"] = consumed_at
        return _receipt(seal, consumed_at, canonical)

    def revoke(self, seal_id: str, *, reason: str = "", now: datetime | None = None) -> bool:
        if not isinstance(reason, str):
            raise SealValidationError("reason must be a string")
        revoked_at = _format_time(_resolve_now(now))
        with self._lock:
            row = self._rows.get(seal_id)
            if row is None or row["revoked_at"] is not None or row["consumed_at"] is not None:
                return False
            row["revoked_at"] = revoked_at
            row["revoke_reason"] = reason
            return True

    def status(self, seal_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._rows.get(seal_id)
            if row is None:
                return None
            record = {name: row[name] for name in _STATUS_COLUMNS}
        record["state"] = _state(record["consumed_at"], record["revoked_at"])
        return record
