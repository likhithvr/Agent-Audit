from decimal import Decimal


def withdraw(balance, amount):
    return balance - amount


def fee():
    return Decimal(0.1)
