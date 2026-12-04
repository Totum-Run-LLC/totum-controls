# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project uses [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-03

### Added

- `totum_controls.seal`: keyed (HMAC-SHA256), content-bound, single-use approval
  seals with the `totum-seal.v1` deterministic canonical JSON format,
  `mint_seal`, `verify_seal` (with a required `expected_purpose`), a durable
  `SQLiteSealStore` with atomic consume/revoke, and a test-only
  `MemorySealStore`. `consume` checks expiry after acquiring the store's write
  lock, compares every signed claim and the MAC against the registered seal,
  and returns the verified `canonical_payload` in its receipt. SQLite failures
  raise `SealStorageError`.
- `totum_controls.unknown`: `Unknown`, a first-class "we do not know" value that
  refuses boolean evaluation and propagates through arithmetic.
- `totum_controls.money`: integer-cent `Money` with strict string parsing (no
  floats, no exponents, no silent rounding), currency-safe arithmetic, and
  `sum_with_coverage`, which returns `Unknown` instead of a fake total when any
  expected source is missing.
- `totum-controls-demo` / `python -m totum_controls.demo`: a self-contained
  walkthrough of tamper, replay, and coverage behaviour.
