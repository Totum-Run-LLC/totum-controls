# totum-controls

Small, dependency-free Python controls for systems where AI agents prepare
real-world actions and handle money:

- **`totum_controls.seal`**: keyed, content-bound, single-use approval seals.
  A human approves one exact payload. The execution boundary checks that the
  payload is unchanged, that the approval really came from the approval side,
  and that it has not been used before.
- **`totum_controls.money`** and **`totum_controls.unknown`**: exact integer-cent
  money, plus a first-class `Unknown` so that missing records never become a
  fake `$0.00`.

Python 3.10+, standard library only, MIT licensed.

> **About this project.** `totum-controls` is a standalone open-source
> implementation of two internal-control patterns described in Totum's public
> engineering notes, *"Why We Took the Calculator Away From the AI"* and
> *"Zero Is a Lie"*; it shares no code with the Totum platform. Totum:
> <https://totum.run> · machine-readable overview:
> <https://totum.run/llms.txt>.

## Install

Not on PyPI; install only from this repository:

```bash
pip install "git+https://github.com/Totum-Run-LLC/totum-controls.git"
```

For development:

```bash
git clone https://github.com/Totum-Run-LLC/totum-controls.git
cd totum-controls
pip install -e ".[dev]"
pytest -v
```

## 1. Approval seals

### The problem

An agent drafts an invoice email. A human clicks "approve". Between that click
and the send, the body can change: a retry regenerates the text, a template
re-renders, or the agent edits it. The approval must cover exactly the content
that goes out, for one stated purpose, and it must only be usable once.

"Exactly the content" here means the `totum-seal.v1` canonical JSON of the
payload (see below). If you need the final wire bytes to match too (a rendered
MIME message, a signed HTTP body), put those serialized bytes, or their
digest, inside the approved payload.

### Why a plain hash is not enough

A bare `sha256(payload)` digest proves content equality only when you compare
it with a reference digest you already trust (for example, one stored
server-side outside the agent's reach, as in a managed platform). It does not
prove origin on its own: anything that can compute a hash can produce one,
including the agent. If an execution boundary only compares hashes supplied
alongside an untrusted request, an agent can "approve" its own work. A keyed
HMAC proves the approval came from a holder of the key, that is, the approval
authority.

### The trust boundary

```
 approval service (holds secret_key)        execution boundary (holds secret_key)
 ----------------------------------        -------------------------------------
 human reviews exact payload               receives payload + seal from agent
 mint_seal(payload, secret_key=...,  --->  receipt = store.consume(seal, payload,
           purpose="send_invoice_email")       secret_key=...,
 store.register(seal, ...)                     expected_purpose="send_invoice_email")
                                             1. HMAC valid?        (else SealInvalidMacError)
          agent: never sees secret_key       2. purpose matches?   (else SealPurposeMismatchError)
          agent: cannot write the store      3. payload digest ok? (else SealTamperedError)
                                             4. take the store's write lock, then read the clock
                                             5. stored claims match, not revoked, not consumed
                                             6. not expired?       (else SealExpiredError)
                                             7. atomically mark consumed
                                           only then: send / pay / call, using
                                           json.loads(receipt["canonical_payload"])
```

- Seals are signed with **HMAC-SHA256** (`hmac.new(key, msg, hashlib.sha256)`)
  and compared with `hmac.compare_digest`.
- Only the human-facing approval service and the execution boundary hold
  `secret_key`. The agent process must not be able to read it.
- The **SQLite seal store must live outside the agent's write reach**. An agent
  that can edit the database can clear `consumed_at` and replay an approval.
- `expected_purpose` is **required** on `verify_seal` and on both stores'
  `consume`. The executor must say which action it is about to perform, so an
  approval minted for another purpose under the same key is refused. A blank
  value raises `SealValidationError`.
- The expiry check in `consume` reads the clock only after the store's write
  lock is held. A seal that expires while waiting for the lock is refused, and
  the same timestamp is recorded as `consumed_at` and returned in the receipt.
- The store compares every signed field it registered (`version`, `seal_id`,
  `purpose`, `approver_id`, `payload_digest`, `issued_at`, `expires_at`) and
  the `mac`. A different seal that reuses a registered `seal_id` is refused.
- Verification fails closed. Every failure raises a subclass of `SealError`.
  SQLite failures such as a lock timeout raise `SealStorageError`, with the
  original `sqlite3.Error` as `__cause__`. A failed check (tampered, wrong
  purpose, expired, bad MAC, storage error) never consumes the seal, so the
  real approved payload can still go through.
- `consume` returns a receipt whose `canonical_payload` is the exact verified
  canonical JSON string. Dispatch from that snapshot, not from the dict you
  passed in, so a later change to that dict cannot reach the send.

### Quickstart

```python
import json
import secrets
from totum_controls.seal import SQLiteSealStore, SealError, mint_seal

secret_key = secrets.token_bytes(32)  # keep this in the approval service, not the agent
payload = {
    "action": "send_invoice_email",
    "to": "billing@example.com",
    "subject": "Invoice 1042",
    "body_text": "Amount due: $1,250.00",
    "amount_cents": 125000,
}

# Approval side: the human approved exactly this payload.
seal = mint_seal(payload, secret_key=secret_key, purpose="send_invoice_email",
                 approver_id="reviewer-1", ttl_seconds=900)

with SQLiteSealStore("/srv/approvals/seals.db") as store:  # not agent-writable
    store.register(seal, secret_key=secret_key)

    # Execution boundary: right before sending.
    try:
        receipt = store.consume(seal, payload, secret_key=secret_key,
                                expected_purpose="send_invoice_email")
    except SealError as exc:
        raise SystemExit(f"blocked: {type(exc).__name__}: {exc}")
    outbound = json.loads(receipt["canonical_payload"])  # the verified snapshot
    audit_entry = {
        "seal_id": receipt["seal_id"],
        "payload_digest": receipt["payload_digest"],
        "consumed_at": receipt["consumed_at"],
    }
    # ... send `outbound` (not `payload`); log `audit_entry`, not `canonical_payload` ...
```

Seals serialize with `seal.to_dict()` and `ApprovalSeal.from_dict(data)`.
`store.revoke(seal_id, reason=...)` cancels an unused seal, and
`store.status(seal_id)` shows its state (`unconsumed`, `consumed` or `revoked`).

`MemorySealStore` has the same interface **for unit tests only**. It is not
durable across crashes, restarts or processes, so it cannot enforce single use
in a real deployment.

### Canonical form: `totum-seal.v1`

Payloads are hashed as
`"sha256:" + sha256("totum-seal.v1\n" + canonical_json(payload))`, where
`canonical_json` is `json.dumps(sort_keys=True, separators=(",", ":"),
ensure_ascii=False, allow_nan=False)` over a strict value domain:

| Allowed | Rejected (`SealValidationError`) |
| --- | --- |
| mappings with `str` keys | non-`str` keys |
| `list` | `tuple`, `set`, other iterables |
| `str` (valid UTF-8) | lone surrogates, `bytes` |
| `int` within ±(2**53 − 1) | larger integers (encode them as strings) |
| `bool`, `None` | **all `float` values**, including NaN and Infinity |

Floats are refused so that money is always sent as integer cents or a decimal
string. Keys are sorted by Unicode code point. `totum-seal.v1` is this
project's own deterministic format. Other JSON canonicalization schemes may
produce different bytes for the same data.

## 2. Integer-cent money and `Unknown`

### The problem

- `0.1 + 0.2 != 0.3` in binary floating point.
- `True` is an `int` in Python, so `Money(True)` would quietly mean one cent.
- `round()` hides input errors. `"10.005"` is a typo or a unit mistake, not
  `$10.01`.
- Summing the bank statements you *have* gives a number that looks like a
  balance but is not one. A missing statement is not `$0.00`.
- `if balance:` treats "unknown" and "zero" the same way.

### The rules

- `Money` stores an exact `int` of minor units (cents), assuming **2 decimal
  places for all currencies**. Zero-decimal currencies (such as `JPY`) and
  three-decimal currencies (such as `KWD`) are outside its scope:
  `Money.parse("100", "JPY").format()` produces `JPY 100.00`. `float` and
  `bool` raise `TypeError`.
- `Money.parse` accepts only strings: an optional sign, an optional `$` (USD
  only), digits with well-formed comma grouping, and 0 to 2 decimal places.
  Exponents, `NaN`, `Infinity`, more than 2 decimals, and input over 64
  characters raise `ValueError`. It never rounds.
  Digits are converted with plain integer arithmetic, so results are exact at
  any length and do not depend on the `decimal` module's context precision.
- Adding or subtracting different currencies raises `CurrencyMismatchError`.
  Adding a raw number raises `TypeError`.
- Equality and ordering behave differently across currencies. `==` and `!=`
  never raise: `Money(1, "USD") == Money(1, "EUR")` is `False`. `<`, `<=`, `>`
  and `>=` raise `CurrencyMismatchError`.
- `Money.parse_or_unknown` turns `None` or a blank string into `Unknown`. It
  still validates `currency` first, raises `TypeError` for non-strings, and
  raises `ValueError` for input over 64 characters, even all-whitespace input.
- `Unknown` raises `TypeError` when used as a boolean, is never equal to `0` or
  `None`, and serializes as `{"status": "unknown", ...}`. It propagates
  through binary `+`, `-`, `*` and `/` (on either side) and unary `+` and `-`.
  Other operators are not implemented and raise `TypeError`.
- `sum_with_coverage` returns a total **only** when every expected source
  reported a known amount. Otherwise it returns `Unknown` naming the gaps. It
  reads `entries` once into a snapshot and type- and currency-checks every
  entry, including extra ones, even when `expected_sources` is empty.

### Quickstart

```python
from totum_controls import Money, Unknown, is_unknown, sum_with_coverage

entries = {
    "checking": Money.parse("12,450.10"),
    "savings": Money.parse("3,000.00"),
    "payroll": Money.parse_or_unknown("", source="payroll"),  # not reported yet
}
total = sum_with_coverage(entries, expected_sources=["checking", "savings", "payroll"])

if is_unknown(total):
    print("Balance unknown; missing:", total.missing_sources)  # ('payroll',)
else:
    print("Balance:", total.format())

Money.parse("10.005")   # ValueError: more than 2 decimal places; refusing to round
Money.parse(10.5)       # TypeError: Money.parse requires a str
bool(Unknown("no statement"))  # TypeError: check is_unknown(value) explicitly
```

When all expected accounts report `$0.00`, the result is a real, confirmed
`Money(0)`. Zero is a valid answer only when every source confirmed it.

## Demo

```bash
python -m totum_controls.demo    # or: totum-controls-demo
```

The demo mints a seal in a temporary SQLite store and shows the following:

- A one-character edit is refused and the seal stays unused.
- The approval for the unchanged payload is consumed once, and the receipt
  carries the verified canonical payload.
- A replay is refused.

It then totals three bank accounts. With one account missing the result is
`Unknown`. With all three reported it is an exact total. The demo prints JSON,
then a short summary, and exits 0.

## Security notes

- Generate `secret_key` with `secrets.token_bytes(32)` or a key manager.
  Keys shorter than 16 bytes are rejected.
- Rotate keys by minting new seals. Seals signed with an old key fail with
  `SealInvalidMacError`.
- Expiry is checked against the clock of the verifying host. Keep clocks
  synced. A seal is expired at `now >= expires_at`. In `consume`, `now` is
  read after the store's write lock is acquired.
- Report security issues to Totum Run LLC <security@totum.run>.

## License

MIT. See [LICENSE](LICENSE).
