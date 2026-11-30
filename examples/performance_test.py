def settle_payments(cursor, connection, payments):
    for payment in payments:
        cursor.execute("SELECT balance FROM accounts WHERE id = ?", (payment.account,))
        balance = cursor.fetchone()[0]
        cursor.execute(
            "UPDATE accounts SET balance = ? WHERE id = ?",
            (balance - payment.amount, payment.account))
        connection.commit()


def large_payments(payments):
    large = []
    for payment in payments:
        if payment.amount > 1000:
            large.append(payment)
    return large
