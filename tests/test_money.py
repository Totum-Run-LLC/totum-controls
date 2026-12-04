from __future__ import annotations

import decimal
from collections.abc import Mapping

import pytest

from totum_controls import (
    MAX_MONEY_INPUT_LEN,
    CurrencyMismatchError,
    Money,
    Unknown,
    is_unknown,
    sum_with_coverage,
)


# -- construction -----------------------------------------------------------
def test_from_cents():
    assert Money.from_cents(123).cents == 123
    assert Money.from_cents(5, "EUR").currency == "EUR"


@pytest.mark.parametrize("bad", [True, False, 1.0, 0.1, "5", None])
def test_from_cents_rejects_non_int(bad):
    with pytest.raises(TypeError):
        Money.from_cents(bad)
    with pytest.raises(TypeError):
        Money(bad)


@pytest.mark.parametrize("bad", ["usd", "US", "USDX", "", "U1D", "USD\n", "ÜSD", 840])
def test_currency_validation(bad):
    with pytest.raises(ValueError):
        Money(1, bad)


# -- parsing ----------------------------------------------------------------
@pytest.mark.parametrize(
    "raw,cents",
    [
        ("0", 0),
        ("12", 1200),
        ("12.3", 1230),
        ("12.34", 1234),
        ("1,234.56", 123456),
        ("1,234,567", 123456700),
        ("$1,234.56", 123456),
        ("-$0.05", -5),
        ("-0.05", -5),
        ("+3.5", 350),
        ("  42.00  ", 4200),
        ("0.10", 10),
        ("-0", 0),
    ],
)
def test_parse_valid(raw, cents):
    assert Money.parse(raw).cents == cents


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "1e2",
        "1E2",
        "NaN",
        "nan",
        "Infinity",
        "-Infinity",
        "inf",
        "10.005",
        "0.001",
        "1,23.45",
        "1,2345",
        ",123",
        "123,",
        "1,,234",
        "12.",
        ".5",
        "$-5",
        "--5",
        "5-",
        "1 234",
        "1_000",
        "0x10",
        "١٢٣",
        "１２",
        "12.3\n4",
        "USD 12",
    ],
)
def test_parse_rejects(raw):
    with pytest.raises(ValueError):
        Money.parse(raw)


def test_parse_too_many_decimals_never_rounds():
    with pytest.raises(ValueError, match="more than 2 decimal places"):
        Money.parse("10.005")
    with pytest.raises(ValueError, match="more than 2 decimal places"):
        Money.parse("$1,000.999")


@pytest.mark.parametrize("bad", [1.5, 10, True, None, b"1.00", Money.from_cents(1)])
def test_parse_requires_str(bad):
    with pytest.raises(TypeError):
        Money.parse(bad)  # type: ignore[arg-type]


def test_parse_is_exact_for_long_amounts():
    raw = "123456789012345678901234567.89"
    m = Money.parse(raw)
    assert m.cents == 12345678901234567890123456789
    assert m.to_decimal_str() == raw
    assert Money.parse(m.to_decimal_str()) == m
    assert Money.parse("-" + raw).cents == -12345678901234567890123456789
    grouped = "123,456,789,012,345,678,901,234,567.89"
    assert Money.parse(grouped) == m


def test_parse_ignores_decimal_context_precision():
    with decimal.localcontext() as ctx:
        ctx.prec = 4
        assert Money.parse("123.45").cents == 12345
        assert Money.parse("123456789012345678901234567.89").cents == (
            12345678901234567890123456789
        )
    with decimal.localcontext() as ctx:
        ctx.prec = 1
        ctx.rounding = decimal.ROUND_UP
        assert Money.parse("9,999.99").cents == 999999


def test_parse_length_cap():
    ok = "1" * MAX_MONEY_INPUT_LEN
    Money.parse(ok)
    with pytest.raises(ValueError, match="exceeds"):
        Money.parse("1" * (MAX_MONEY_INPUT_LEN + 1))


def test_dollar_sign_only_for_usd():
    assert Money.parse("5.00", "EUR") == Money(500, "EUR")
    with pytest.raises(ValueError):
        Money.parse("$5.00", "EUR")


def test_parse_rejects_bad_currency():
    with pytest.raises(ValueError):
        Money.parse("5", "usd")


@pytest.mark.parametrize("cents", [0, 5, -5, 100, -100, 123456789, -123456789, 99])
def test_format_round_trip(cents):
    m = Money.from_cents(cents)
    assert Money.parse(m.format()) == m
    assert Money.parse(m.to_decimal_str()) == m


def test_parse_or_unknown():
    u = Money.parse_or_unknown(None, source="bank")
    assert is_unknown(u) and u.missing_sources == ("bank",)
    assert is_unknown(Money.parse_or_unknown("   "))
    assert Money.parse_or_unknown("1.00") == Money(100)
    assert Money.parse_or_unknown("1.00", currency="EUR") == Money(100, "EUR")
    with pytest.raises(ValueError):
        Money.parse_or_unknown("abc", source="bank")
    with pytest.raises(TypeError):
        Money.parse_or_unknown(1.0)  # type: ignore[arg-type]


def test_parse_or_unknown_validates_currency_even_when_blank():
    for blank in (None, "", "   "):
        with pytest.raises(ValueError):
            Money.parse_or_unknown(blank, currency="INVALID")
        with pytest.raises(ValueError):
            Money.parse_or_unknown(blank, currency="usd")


def test_parse_or_unknown_length_cap_applies_before_blank_check():
    with pytest.raises(ValueError, match="exceeds"):
        Money.parse_or_unknown(" " * 100)
    with pytest.raises(ValueError, match="exceeds"):
        Money.parse_or_unknown(" " * (MAX_MONEY_INPUT_LEN + 1))
    assert is_unknown(Money.parse_or_unknown(" " * MAX_MONEY_INPUT_LEN))


@pytest.mark.parametrize("bad", [b"", b"  ", 0, 1.0, [], False])
def test_parse_or_unknown_rejects_non_str(bad):
    with pytest.raises(TypeError):
        Money.parse_or_unknown(bad)  # type: ignore[arg-type]


def test_equality_vs_ordering_across_currencies():
    usd, eur = Money(1, "USD"), Money(1, "EUR")
    assert (usd == eur) is False
    assert (usd != eur) is True
    for op in ("__lt__", "__le__", "__gt__", "__ge__"):
        with pytest.raises(CurrencyMismatchError):
            getattr(usd, op)(eur)


# -- arithmetic -------------------------------------------------------------
def test_add_sub_neg():
    a, b = Money.parse("10.10"), Money.parse("0.20")
    assert a + b == Money(1030)
    assert a - b == Money(990)
    assert -a == Money(-1010)
    assert +a == a
    assert abs(Money(-5)) == Money(5)


def test_float_drift_does_not_happen():
    total = Money(0)
    for _ in range(10):
        total = total + Money.parse("0.10")
    assert total == Money.parse("1.00")


def test_mixed_currency_arithmetic_raises():
    with pytest.raises(CurrencyMismatchError):
        Money(1, "USD") + Money(1, "EUR")
    with pytest.raises(CurrencyMismatchError):
        Money(1, "USD") - Money(1, "EUR")
    assert issubclass(CurrencyMismatchError, ValueError)


@pytest.mark.parametrize("other", [1, 1.0, True, None, "1"])
def test_raw_number_arithmetic_raises(other):
    with pytest.raises(TypeError):
        Money(1) + other
    with pytest.raises(TypeError):
        other + Money(1)
    with pytest.raises(TypeError):
        Money(1) - other
    with pytest.raises(TypeError):
        other - Money(1)


def test_sum_builtin_is_refused():
    # sum() starts from int 0; Money refuses to mix with raw ints.
    with pytest.raises(TypeError):
        sum([Money(1), Money(2)])


# -- comparison -------------------------------------------------------------
def test_comparisons():
    assert Money(1) < Money(2) <= Money(2) < Money(3)
    assert Money(3) > Money(2) >= Money(2)
    assert Money(1) == Money(1)
    assert Money(1, "USD") != Money(1, "EUR")
    assert Money(0) != 0
    assert Money(100) != 1.0
    assert Money(0) != None  # noqa: E711


@pytest.mark.parametrize("op", ["__lt__", "__le__", "__gt__", "__ge__"])
def test_mixed_currency_comparison_raises(op):
    with pytest.raises(CurrencyMismatchError):
        getattr(Money(1, "USD"), op)(Money(1, "EUR"))


def test_comparison_with_non_money_is_type_error():
    assert Money(1).__lt__(5) is NotImplemented
    with pytest.raises(TypeError):
        Money(1) < 5  # noqa: B015


# -- output -----------------------------------------------------------------
@pytest.mark.parametrize(
    "cents,decimal,formatted",
    [
        (123456, "1234.56", "$1,234.56"),
        (-5, "-0.05", "-$0.05"),
        (0, "0.00", "$0.00"),
        (-123456789, "-1234567.89", "-$1,234,567.89"),
    ],
)
def test_output(cents, decimal, formatted):
    m = Money(cents)
    assert m.to_decimal_str() == decimal
    assert m.format() == formatted
    assert str(m) == formatted


def test_non_usd_format_and_dict():
    m = Money(123456, "EUR")
    assert m.format() == "EUR 1,234.56"
    assert Money(-5, "EUR").format() == "-EUR 0.05"
    assert m.to_dict() == {"status": "known", "cents": 123456, "currency": "EUR", "decimal": "1234.56"}


# -- coverage ---------------------------------------------------------------
EXPECTED = ["checking", "savings", "card"]


def test_complete_coverage_sums_exactly():
    entries = {"checking": Money(1001), "savings": Money(2002), "card": Money(-3)}
    assert sum_with_coverage(entries, expected_sources=EXPECTED) == Money(3000)


def test_confirmed_zero_is_zero():
    entries = {name: Money(0) for name in EXPECTED}
    result = sum_with_coverage(entries, expected_sources=EXPECTED)
    assert result == Money(0)
    assert result.to_dict()["status"] == "known"


def test_missing_source_is_unknown_not_partial_total():
    entries = {"checking": Money(1001), "savings": Money(2002)}
    result = sum_with_coverage(entries, expected_sources=EXPECTED)
    assert is_unknown(result)
    assert result.missing_sources == ("card",)
    assert result.to_dict()["status"] == "unknown"


def test_none_and_unknown_entries_are_gaps():
    entries = {
        "checking": None,
        "savings": Unknown("feed offline", ("savings-feed",)),
        "card": Money(5),
    }
    result = sum_with_coverage(entries, expected_sources=EXPECTED)
    assert is_unknown(result)
    assert result.missing_sources == ("checking", "savings-feed", "savings")
    assert "feed offline" in result.reason


def test_all_missing_is_unknown_never_zero():
    result = sum_with_coverage({}, expected_sources=EXPECTED)
    assert is_unknown(result)
    assert result.missing_sources == tuple(EXPECTED)
    assert result != Money(0)


def test_no_expected_sources_is_unknown():
    result = sum_with_coverage({"a": Money(5)}, expected_sources=[])
    assert is_unknown(result)
    assert result.reason == "no expected sources declared"


@pytest.mark.parametrize(
    "bad,error",
    [
        (Money(5, "EUR"), CurrencyMismatchError),
        (5, TypeError),
        (5.0, TypeError),
        (True, TypeError),
        ("5.00", TypeError),
    ],
)
def test_empty_expected_sources_still_validates_entries(bad, error):
    with pytest.raises(error):
        sum_with_coverage({"a": Money(5), "extra": bad}, expected_sources=[])


class _ShiftyMapping(Mapping):
    """Returns a valid USD amount on the first read of a key, junk afterwards."""

    def __init__(self, data):
        self._data = data
        self.reads: dict[str, int] = {}

    def __getitem__(self, key):
        count = self.reads.get(key, 0)
        self.reads[key] = count + 1
        if count == 0:
            return self._data[key]
        return Money(10**9, "EUR")

    def __iter__(self):
        return iter(self._data)

    def __len__(self):
        return len(self._data)


def test_entries_are_read_once_so_second_read_cannot_bypass_validation():
    entries = _ShiftyMapping({"checking": Money(1001), "savings": Money(2002), "card": Money(-3)})
    result = sum_with_coverage(entries, expected_sources=EXPECTED)
    assert result == Money(3000)
    assert entries.reads == {"checking": 1, "savings": 1, "card": 1}


def test_entries_must_be_a_mapping():
    with pytest.raises(TypeError):
        sum_with_coverage([("checking", Money(1))], expected_sources=["checking"])  # type: ignore[arg-type]


def test_expected_sources_string_rejected():
    with pytest.raises(TypeError):
        sum_with_coverage({"a": Money(1)}, expected_sources="a")


def test_currency_mismatch_in_coverage():
    entries = {"checking": Money(1, "EUR"), "savings": Money(1), "card": Money(1)}
    with pytest.raises(CurrencyMismatchError):
        sum_with_coverage(entries, expected_sources=EXPECTED)
    eur = {name: Money(1, "EUR") for name in EXPECTED}
    assert sum_with_coverage(eur, expected_sources=EXPECTED, currency="EUR") == Money(3, "EUR")


@pytest.mark.parametrize("raw", [5, 5.0, True, "5.00"])
def test_raw_values_rejected_in_coverage(raw):
    entries = {"checking": raw, "savings": Money(1), "card": Money(1)}
    with pytest.raises(TypeError):
        sum_with_coverage(entries, expected_sources=EXPECTED)


def test_extra_entries_not_counted_but_checked():
    entries = {"checking": Money(1), "savings": Money(1), "card": Money(1), "other": Money(1000)}
    assert sum_with_coverage(entries, expected_sources=EXPECTED) == Money(3)
    entries["other"] = Money(1, "GBP")
    with pytest.raises(CurrencyMismatchError):
        sum_with_coverage(entries, expected_sources=EXPECTED)


def test_duplicate_expected_sources_counted_once():
    entries = {"a": Money(5)}
    assert sum_with_coverage(entries, expected_sources=["a", "a"]) == Money(5)
