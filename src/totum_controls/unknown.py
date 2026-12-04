"""A first-class ``Unknown`` value for business numbers.

When a figure depends on records that are missing, late, or unreadable, the
honest answer is "we do not know yet", not ``0`` and not ``None``. ``0`` is a
claim ("we checked and there is nothing"); ``None`` is silently coerced to
``0`` or ``False`` by too much downstream code.

``Unknown`` is designed so that it cannot be mistaken for either:

* ``bool(Unknown(...))`` raises ``TypeError``. ``if balance:`` fails loudly
  instead of quietly taking the "zero" branch.
* Arithmetic with ``Unknown`` on either side yields ``Unknown``. The
  implemented operations are binary ``+``, ``-``, ``*`` and ``/`` (with
  ``Unknown`` on the left or the right) and unary ``+`` and ``-``. Reasons and
  missing sources are carried along, de-duplicated, in first-seen order.
  Other operators (``//``, ``%``, ``**``, ``abs()``) are not implemented and
  raise ``TypeError``.
* ``Unknown(...) == 0`` and ``Unknown(...) == None`` are ``False``.
* ``to_dict()`` serializes as ``{"status": "unknown", ...}``, never ``null``
  or ``0``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

__all__ = ["Unknown", "is_unknown"]

_BOOL_ERROR = (
    "Unknown cannot be evaluated as a boolean; check is_unknown(value) explicitly"
)
_REASON_SEPARATOR = "; "


def _dedupe(items: tuple[str, ...]) -> tuple[str, ...]:
    seen: dict[str, None] = {}
    for item in items:
        if item not in seen:
            seen[item] = None
    return tuple(seen)


def _split_reasons(reason: str) -> tuple[str, ...]:
    return tuple(part for part in reason.split(_REASON_SEPARATOR) if part)


@dataclass(frozen=True)
class Unknown:
    """A value that is not known, with the reason and the sources that are missing."""

    reason: str
    missing_sources: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.reason, str):
            raise TypeError("Unknown.reason must be a str")
        sources = self.missing_sources
        if isinstance(sources, (str, bytes)) or not isinstance(sources, (tuple, list)):
            raise TypeError("Unknown.missing_sources must be a tuple of str")
        if not all(isinstance(s, str) for s in sources):
            raise TypeError("Unknown.missing_sources must contain only str")
        object.__setattr__(self, "missing_sources", _dedupe(tuple(sources)))

    # -- truthiness -------------------------------------------------------
    def __bool__(self) -> bool:
        raise TypeError(_BOOL_ERROR)

    # -- combination ------------------------------------------------------
    def merge(self, other: Any) -> "Unknown":
        """Combine with another value. Non-``Unknown`` values add nothing."""
        if not isinstance(other, Unknown):
            return self
        reasons = _dedupe(_split_reasons(self.reason) + _split_reasons(other.reason))
        return Unknown(
            reason=_REASON_SEPARATOR.join(reasons),
            missing_sources=self.missing_sources + other.missing_sources,
        )

    def _propagate(self, other: Any) -> "Unknown":
        return self.merge(other)

    __add__ = _propagate
    __radd__ = _propagate
    __sub__ = _propagate
    __rsub__ = _propagate
    __mul__ = _propagate
    __rmul__ = _propagate
    __truediv__ = _propagate
    __rtruediv__ = _propagate

    def __neg__(self) -> "Unknown":
        return self

    def __pos__(self) -> "Unknown":
        return self

    # -- equality ---------------------------------------------------------
    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Unknown):
            return False
        return (self.reason, self.missing_sources) == (other.reason, other.missing_sources)

    def __ne__(self, other: object) -> bool:
        return not self.__eq__(other)

    def __hash__(self) -> int:
        return hash((Unknown, self.reason, self.missing_sources))

    # -- serialization ----------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return {
            "status": "unknown",
            "reason": self.reason,
            "missing_sources": list(self.missing_sources),
        }

    def __str__(self) -> str:
        if self.missing_sources:
            return f"UNKNOWN ({self.reason}; missing: {', '.join(self.missing_sources)})"
        return f"UNKNOWN ({self.reason})"


def is_unknown(value: Any) -> bool:
    """Return ``True`` when ``value`` is an :class:`Unknown`."""
    return isinstance(value, Unknown)
