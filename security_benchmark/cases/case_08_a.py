import os


def database_settings():
    password = os.environ["APP_DB_PASSWORD"]
    return {"host": "db.internal", "password": password}
