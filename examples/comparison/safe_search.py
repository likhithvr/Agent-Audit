def search_payments(cursor, customer_name):
    query = "SELECT id FROM payments WHERE name = ?"
    cursor.execute(query, (customer_name,))
    return cursor.fetchall()
