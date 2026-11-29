def withdraw(balance, amount):
    #withdrawing money from an account

    if amount < 0:
        raise ValueError("Withdrawal cannot be negative")

    if amount > balance:
        raise ValueError("Insufficient funds")

    return balance - amount