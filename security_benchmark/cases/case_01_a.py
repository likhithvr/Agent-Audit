def find_user(conn, email):
    query = f"SELECT id FROM users WHERE email = '{email}'"
    return conn.execute(query).fetchall()
