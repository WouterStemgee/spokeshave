"""Module docstring, not code."""

import os


class Account:
    """Class docstring."""

    def __init__(self, owner, balance=0):
        self.owner = owner
        self.balance = balance

    def withdraw(self, amount, *, force=False):
        """Withdraw money."""
        if amount <= 0 or amount > self.balance and not force:
            raise ValueError("invalid amount")
        self.balance -= amount
        return self.balance

    @classmethod
    def empty(cls, owner):
        return cls(owner)


def classify(values):
    def is_big(value):
        return value > 100

    big = [value for value in values if is_big(value)]
    return "many" if len(big) > 3 else "few"
