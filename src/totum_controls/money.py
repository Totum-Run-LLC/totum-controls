"""Integer-cent money with strict parsing and coverage-aware totals.

Design rules:

* Amounts are stored as an exact ``int`` number of minor units (cents).
  ``float`` is never accepted, and ``bool`` (an ``int`` subclass in Python) is
  rejected explicitly.
* ``Money.parse`` accepts a small, explicit grammar and never rounds. Input with
  more than two fractional digits is an error, not a silent ``round()``. Digits
  are converted with plain ``int`` arithmetic, so the result does not depend on
  any :mod:`decimal` context precision.
* Mixed-currency arithmetic (``+``, ``-``) raises ``CurrencyMismatchError``.
* Equality and ordering differ across currencies: ``==`` and ``!=`` never
  raise (``Money(1, "USD") == Money(1, "EUR")`` is ``False``), while ``<``,
  ``<=``, ``>`` and ``>=`` raise ``CurrencyMismatchError``.
* ``sum_with_coverage`` returns :class:`~totum_controls.unknown.Unknown` when
  any expected source is missing, instead of a partial total that looks real.

All currencies are treated as having two minor-unit digits.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Any, Union

from .unknown import Unknown

__all__ = [
    "MAX_MONEY_INPUT_LEN",
    "CurrencyMismatchError",
    "Money",
    "sum_with_coverage",
]

MAX_MONEY_INPUT_LEN = 64

_CURRENCY_RE = re.compile(r"[A-Z]{3}")
# Sign, optional "$", integer part (plain digits or comma-grouped), optional
# fraction of one or two digits. ASCII digits only: \d would accept other
# scripts' digits.
_AMOUNT_RE = re.compile(
    r"(?P<sign>[+-]?)"
    r"(?P<dollar>\$?)"
    r"(?P<int>[0-9]+|[0-9]{1,3}(?:,[0-9]{3})+)"
    r"(?:\.(?P<frac>[0-9]{1,2}))?"
)
_TOO_MANY_DECIMALS_RE = re.compile(r"[+-]?\$?[0-9,]+\.[0-9]{3,}")


class CurrencyMismatchError(ValueError):
    """Raised when amounts in different currencies are combined or compared."""


def _check_cents(value: Any) -> int:
    if isinstance(value, bool) or type(value) is not int:
        raise TypeError(
            f"cents must be an int (not bool or float); got {type(value).__name__}"
        )
    return value


def _check_currency(currency: Any) -> str:
    if not isinstance(currency, str) or _CURRENCY_RE.fullmatch(currency) is None:
        raise ValueError(
            f"currency must be a 3-letter uppercase ASCII code; got {currency!r}"
        )
    return currency


@dataclass(frozen=True)
class Money:
    """An exact amount of money in integer minor units."""

    cents: int
    currency: str = "USD"

    def __post_init__(self) -> None:
        _check_cents(self.cents)
        _check_currency(self.currency)

    # -- construction -----------------------------------------------------
    @classmethod
    def from_cents(cls, cents: int, currency: str = "USD") -> "Money":
        return cls(_check_cents(cents), currency)

    @classmethod
    def parse(cls, raw: str, currency: str = "USD") -> "Money":
        """Parse a human-entered amount into exact cents.

        Accepted: optional ``+``/``-`` sign, then an optional ``$`` (USD only),
        then digits with optional well-formed comma thousands separators, then
        an optional ``.`` with one or two digits. Surrounding whitespace is
        ignored. Examples: ``"12"``, ``"1,234.56"``, ``"-$0.05"``, ``"+3.5"``.

        Rejected with ``ValueError``: empty input, exponents, ``NaN``/``Infinity``,
        more than two fractional digits, malformed commas, inputs longer than
        ``MAX_MONEY_INPUT_LEN``. Non-``str`` input raises ``TypeError``.
        """
        if not isinstance(raw, str):
            raise TypeError(
                f"Money.parse requires a str; got {type(raw).__name__}. "
                "Use Money.from_cents for integer cents; floats are never accepted."
            )
        _check_currency(currency)
        if len(raw) > MAX_MONEY_INPUT_LEN:
            raise ValueError(f"amount input exceeds {MAX_MONEY_INPUT_LEN} characters")
        text = raw.strip()
        if not text:
            raise ValueError("amount input is empty")
        match = _AMOUNT_RE.fullmatch(text)
        if match is None:
            if _TOO_MANY_DECIMALS_RE.fullmatch(text):
                raise ValueError(
                    f"amount {raw!r} has more than 2 decimal places; refusing to round"
                )
            raise ValueError(f"malformed amount {raw!r}")
        if match.group("dollar") and currency != "USD":
            raise ValueError(f"'$' is only accepted for USD amounts, not {currency}")
        # Pure integer arithmetic on ASCII digits: exact at any size and
        # independent of the caller's decimal context.
        whole_digits = match.group("int").replace(",", "")
        frac_digits = (match.group("frac") or "").ljust(2, "0")
        sign = -1 if match.group("sign") == "-" else 1
        cents = (int(whole_digits) * 100 + int(frac_digits)) * sign
        return cls(cents, currency)

    @classmethod
    def parse_or_unknown(
        cls, raw: str | None, *, currency: str = "USD", source: str = ""
    ) -> "Money | Unknown":
        """Like :meth:`parse`, but ``None`` or a blank string yields ``Unknown``.

        A blank field means "not reported", which is different from ``0``.
        Malformed non-blank input still raises, because a typo is an error to
        fix, not a gap to paper over.

        ``currency`` is validated first, even when ``raw`` is ``None``. A
        non-``str`` ``raw`` raises ``TypeError``, and input longer than
        ``MAX_MONEY_INPUT_LEN`` raises ``ValueError`` before any blank check,
        so a huge all-whitespace string is an error, not ``Unknown``.
        """
        _check_currency(currency)
        if raw is not None:
            if not isinstance(raw, str):
                raise TypeError(
                    f"Money.parse_or_unknown requires a str or None; got {type(raw).__name__}"
                )
            if len(raw) > MAX_MONEY_INPUT_LEN:
                raise ValueError(f"amount input exceeds {MAX_MONEY_INPUT_LEN} characters")
        if raw is None or not raw.strip():
            label = f" for {source}" if source else ""
            return Unknown(
                reason=f"no amount reported{label}",
                missing_sources=(source,) if source else (),
            )
        return cls.parse(raw, currency)

    # -- arithmetic -------------------------------------------------------
    def _same_currency(self, other: "Money") -> None:
        if self.currency != other.currency:
            raise CurrencyMismatchError(
                f"cannot combine {self.currency} with {other.currency}"
            )

    def __add__(self, other: Any) -> "Money | Unknown":
        if isinstance(other, Unknown):
            return other
        if isinstance(other, Money):
            self._same_currency(other)
            return Money(self.cents + other.cents, self.currency)
        raise TypeError(
            f"cannot add Money and {type(other).__name__}; convert to Money first"
        )

    def __radd__(self, other: Any) -> "Money | Unknown":
        if isinstance(other, Unknown):
            return other
        raise TypeError(
            f"cannot add {type(other).__name__} and Money; convert to Money first"
        )

    def __sub__(self, other: Any) -> "Money | Unknown":
        if isinstance(other, Unknown):
            return other
        if isinstance(other, Money):
            self._same_currency(other)
            return Money(self.cents - other.cents, self.currency)
        raise TypeError(
            f"cannot subtract {type(other).__name__} from Money; convert to Money first"
        )

    def __rsub__(self, other: Any) -> "Money | Unknown":
        if isinstance(other, Unknown):
            return other
        raise TypeError(
            f"cannot subtract Money from {type(other).__name__}; convert to Money first"
        )

    def __neg__(self) -> "Money":
        return Money(-self.cents, self.currency)

    def __pos__(self) -> "Money":
        return self

    def __abs__(self) -> "Money":
        return Money(abs(self.cents), self.currency)

    # -- comparison -------------------------------------------------------
    # Equality never raises: amounts in different currencies are simply not
    # equal. Ordering across currencies has no answer, so it raises
    # CurrencyMismatchError.
    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Money):
            return False
        return self.cents == other.cents and self.currency == other.currency

    def __ne__(self, other: object) -> bool:
        return not self.__eq__(other)

    def __hash__(self) -> int:
        return hash((Money, self.cents, self.currency))

    def __lt__(self, other: Any) -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        self._same_currency(other)
        return self.cents < other.cents

    def __le__(self, other: Any) -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        self._same_currency(other)
        return self.cents <= other.cents

    def __gt__(self, other: Any) -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        self._same_currency(other)
        return self.cents > other.cents

    def __ge__(self, other: Any) -> bool:
        if not isinstance(other, Money):
            return NotImplemented
        self._same_currency(other)
        return self.cents >= other.cents

    # -- output -----------------------------------------------------------
    def _parts(self) -> tuple[str, int, int]:
        sign = "-" if self.cents < 0 else ""
        whole, frac = divmod(abs(self.cents), 100)
        return sign, whole, frac

    def to_decimal_str(self) -> str:
        sign, whole, frac = self._parts()
        return f"{sign}{whole}.{frac:02d}"

    def format(self) -> str:
        sign, whole, frac = self._parts()
        body = f"{whole:,}.{frac:02d}"
        if self.currency == "USD":
            return f"{sign}${body}"
        return f"{sign}{self.currency} {body}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": "known",
            "cents": self.cents,
            "currency": self.currency,
            "decimal": self.to_decimal_str(),
        }

    def __str__(self) -> str:
        return self.format()


def sum_with_coverage(
    entries: Mapping[str, Union[Money, Unknown, None]],
    *,
    expected_sources: Collection[str],
    currency: str = "USD",
) -> Money | Unknown:
    """Total ``entries`` only if every expected source reported a known amount.

    * No expected sources declared: ``Unknown`` (an empty checklist proves nothing).
    * Any expected source missing, ``None``, or ``Unknown``: ``Unknown`` naming
      every gap. Never a partial total.
    * Every included ``Money`` must be in ``currency`` (``CurrencyMismatchError``),
      and raw numbers are refused (``TypeError``).
    * Otherwise: the exact integer-cent total, which may legitimately be
      ``$0.00`` when every source confirmed zero.

    ``entries`` is read exactly once, into a snapshot. Every entry in that
    snapshot is type- and currency-checked, including entries for sources that
    are not in ``expected_sources`` (they are checked but not added) and even
    when ``expected_sources`` is empty.
    """
    _check_currency(currency)
    if isinstance(expected_sources, (str, bytes)):
        raise TypeError("expected_sources must be a collection of source names, not a str")
    if not isinstance(entries, Mapping):
        raise TypeError(f"entries must be a Mapping; got {type(entries).__name__}")
    expected = list(dict.fromkeys(expected_sources))
    snapshot: dict[str, Any] = dict(entries)

    for key, value in snapshot.items():
        if value is None or isinstance(value, Unknown):
            continue
        if not isinstance(value, Money):
            raise TypeError(
                f"entry {key!r} must be Money, Unknown, or None; got {type(value).__name__}"
            )
        if value.currency != currency:
            raise CurrencyMismatchError(
                f"entry {key!r} is {value.currency}, expected {currency}"
            )

    if len(expected) == 0:
        return Unknown(reason="no expected sources declared")

    gap: Unknown | None = None
    total = 0
    for source in expected:
        if source not in snapshot:
            found: Unknown = Unknown(
                reason="expected source not reported", missing_sources=(source,)
            )
        else:
            value = snapshot[source]
            if value is None:
                found = Unknown(reason="source reported no value", missing_sources=(source,))
            elif isinstance(value, Unknown):
                found = Unknown(
                    reason=value.reason,
                    missing_sources=value.missing_sources + (source,),
                )
            else:
                total += value.cents
                continue
        gap = found if gap is None else gap.merge(found)

    if gap is not None:
        return gap
    return Money(total, currency)
