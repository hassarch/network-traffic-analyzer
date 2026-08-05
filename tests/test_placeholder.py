"""Placeholder test to verify pytest setup."""

import pytest


def test_placeholder() -> None:
    """Basic test to verify pytest is working."""
    assert True


def test_addition() -> None:
    """Test basic arithmetic to verify test infrastructure."""
    assert 1 + 1 == 2


@pytest.mark.parametrize(
    ("value", "expected"),
    [(0, False), (1, True), (-1, True)],
)
def test_boolean_conversion(value: int, expected: bool) -> None:
    """Test parametrized test support."""
    assert bool(value) == expected
