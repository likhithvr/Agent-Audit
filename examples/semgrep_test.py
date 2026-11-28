def find_account_balance(cursor, account_id):
    query = f"SELECT balance FROM accounts WHERE id = {account_id}"
    cursor.execute(query)
    return cursor.fetchone()
