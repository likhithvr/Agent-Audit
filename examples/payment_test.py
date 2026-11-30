def transfer(accounts, sender, receiver, amount):
    balance = accounts[sender]
    if balance > 0:
        accounts[sender] = balance - amount
        accounts[receiver] = accounts[receiver] + amount
    return accounts


def monthly_interest(balance_cents):
    return balance_cents * 0.035 / 12
