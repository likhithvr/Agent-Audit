def find_user(conn, email):
    query = "SELECT id FROM users WHERE email = ?"
    return conn.execute(query, (email,)).fetchall()
