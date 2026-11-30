def search_payments(cursor, customer_name):
    query = "SELECT id FROM payments WHERE name = '" + customer_name + "'"
    cursor.execute(query)
    return cursor.fetchall()
