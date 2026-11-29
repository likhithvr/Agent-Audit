import pytest
from banking import withdraw


def test_normal_withdrawal():
    assert withdraw(100, 30) == 70


def test_insufficient_funds():
    with pytest.raises(ValueError):
        withdraw(100, 150)