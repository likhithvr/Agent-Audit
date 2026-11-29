def transfer_fee(amount, currency, country, account_type, is_weekend, is_urgent, discount):
    fee = 0
    if currency == "USD":
        if country == "US":
            fee = 1
        elif country == "CA":
            fee = 2
        else:
            fee = 5
    elif currency == "EUR":
        fee = 3
    elif currency == "GBP":
        fee = 4
    if account_type == "business":
        fee = fee * 2
    if is_weekend:
        fee = fee + 1
    if is_urgent:
        fee = fee + 10
    if discount:
        fee = fee - discount
    if amount > 10000:
        fee = fee + 25
    if fee < 0:
        fee = 0
    return amount + fee
