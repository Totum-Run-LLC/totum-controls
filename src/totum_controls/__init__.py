"""totum-controls: small, dependency-free internal controls for agent systems.

* :mod:`totum_controls.seal` - keyed, content-bound, single-use approval seals.
* :mod:`totum_controls.money` - integer-cent money and coverage-aware totals.
* :mod:`totum_controls.unknown` - a first-class ``Unknown`` that is never ``0``.
"""

from .money import MAX_MONEY_INPUT_LEN, CurrencyMismatchError, Money, sum_with_coverage
from .seal import (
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
from .unknown import Unknown, is_unknown

__version__ = "0.1.0"

__all__ = [
    "CANONICAL_VERSION",
    "MAX_MONEY_INPUT_LEN",
    "ApprovalSeal",
    "CurrencyMismatchError",
    "MemorySealStore",
    "Money",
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
    "Unknown",
    "__version__",
    "canonical_json",
    "is_unknown",
    "mint_seal",
    "payload_digest",
    "sum_with_coverage",
    "verify_seal",
]
