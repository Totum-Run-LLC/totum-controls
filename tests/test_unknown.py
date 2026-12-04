from __future__ import annotations

import json

import pytest

from totum_controls import Money, Unknown, is_unknown


def test_bool_raises():
    u = Unknown("statement not received")
    with pytest.raises(TypeError, match="is_unknown"):
        bool(u)
    with pytest.raises(TypeError):
        if u:  # noqa: SIM108 - the point is that this raises
            pass


def test_not_equal_to_zero_or_none():
    u = Unknown("x")
    assert (u == 0) is False
    assert (u == None) is False  # noqa: E711
    assert (u != 0) is True
    assert u == Unknown("x")
    assert u != Unknown("y")


@pytest.mark.parametrize(
    "expr",
    [
        lambda u: u + 1,
        lambda u: 1 + u,
        lambda u: u - 1,
        lambda u: 1 - u,
        lambda u: u * 3,
        lambda u: 3 * u,
        lambda u: u / 2,
        lambda u: 2 / u,
        lambda u: -u,
        lambda u: +u,
        lambda u: u + Money.from_cents(5),
        lambda u: Money.from_cents(5) + u,
        lambda u: Money.from_cents(5) - u,
        lambda u: u - Money.from_cents(5),
    ],
)
def test_arithmetic_propagates(expr):
    result = expr(Unknown("missing", ("bank",)))
    assert is_unknown(result)
    assert result.missing_sources == ("bank",)


def test_merge_dedupes_sources_and_combines_reasons():
    a = Unknown("statement missing", ("bank-a", "bank-b"))
    b = Unknown("feed offline", ("bank-b", "bank-c"))
    c = Unknown("statement missing", ("bank-a",))
    result = a + b + c
    assert result.missing_sources == ("bank-a", "bank-b", "bank-c")
    assert result.reason == "statement missing; feed offline"


def test_sources_deduped_on_construction():
    assert Unknown("r", ("a", "a", "b")).missing_sources == ("a", "b")


def test_to_dict_is_explicit():
    d = Unknown("no data", ("ledger",)).to_dict()
    assert d == {"status": "unknown", "reason": "no data", "missing_sources": ["ledger"]}
    assert json.loads(json.dumps(d))["status"] == "unknown"


def test_is_unknown():
    assert is_unknown(Unknown("x"))
    assert not is_unknown(0)
    assert not is_unknown(None)
    assert not is_unknown(Money.from_cents(0))


def test_validation():
    with pytest.raises(TypeError):
        Unknown(5)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        Unknown("x", "abc")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        Unknown("x", (1,))  # type: ignore[arg-type]


def test_hashable_and_frozen():
    u = Unknown("x", ("a",))
    assert {u: 1}[Unknown("x", ("a",))] == 1
    with pytest.raises(AttributeError):
        u.reason = "y"  # type: ignore[misc]


def test_str():
    assert "missing: a" in str(Unknown("x", ("a",)))


def test_documented_operators_propagate_and_others_raise():
    u = Unknown("x", ("a",))
    for result in (u + 1, 1 + u, u - 1, 1 - u, u * 2, 2 * u, u / 2, 2 / u, -u, +u):
        assert is_unknown(result)
    for op in (lambda: u // 2, lambda: u % 2, lambda: u ** 2, lambda: abs(u)):
        with pytest.raises(TypeError):
            op()
