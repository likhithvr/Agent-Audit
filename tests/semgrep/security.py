# Examples for config/semgrep/security.yml. Semgrep scans this file; it is never run.
# "ruleid:" marks a line the rule must report. "ok:" marks a line it must not report.
import asyncio
import os
import pickle
import subprocess
from subprocess import run

import yaml

BASE_QUERY = "SELECT balance FROM accounts WHERE id = "


def export_statement(account_id):
    # ruleid: subprocess-shell-true
    subprocess.run(f"export-statement {account_id}", shell=True)
    # ruleid: subprocess-shell-true
    subprocess.check_output("export-statement " + account_id, shell=True)
    # ruleid: subprocess-shell-true
    run(account_id, shell=True)
    # ok: subprocess-shell-true
    subprocess.run(["export-statement", account_id])
    # ok: subprocess-shell-true
    subprocess.run(["export-statement", account_id], shell=False)
    # ok: subprocess-shell-true
    subprocess.run("export-statement --all", shell=True)


def archive_ledger(file_name):
    # ruleid: shell-command
    os.system("gzip " + file_name)
    # ruleid: shell-command
    os.popen(file_name)
    # ruleid: shell-command
    subprocess.getoutput("wc -l " + file_name)
    # ruleid: shell-command
    asyncio.create_subprocess_shell(file_name)
    # ok: shell-command
    os.system("sync")
    # ok: shell-command
    subprocess.getoutput("uptime")


def apply_fee(formula, amount):
    # ruleid: dynamic-code-execution
    fee = eval(formula)
    # ruleid: dynamic-code-execution
    exec(formula)
    # ok: dynamic-code-execution
    zero = eval("0")
    # ok: dynamic-code-execution
    rounded = round(amount, 2)
    return fee, zero, rounded


def load_transactions(payload, handle):
    # ruleid: unsafe-pickle-load
    batch = pickle.loads(payload)
    # ruleid: unsafe-pickle-load
    stored = pickle.load(handle)
    # ruleid: unsafe-pickle-load
    reader = pickle.Unpickler(handle)
    # ok: unsafe-pickle-load
    saved = pickle.dumps(batch)
    # ok: unsafe-pickle-load
    copied = pickle.loads(pickle.dumps(batch))
    return batch, stored, reader, saved, copied


def load_limits(document):
    # ruleid: unsafe-yaml-load
    first = yaml.load(document)
    # ruleid: unsafe-yaml-load
    second = yaml.load(document, Loader=yaml.Loader)
    # ruleid: unsafe-yaml-load
    third = yaml.unsafe_load(document)
    # ok: unsafe-yaml-load
    fourth = yaml.load(document, Loader=yaml.SafeLoader)
    # ok: unsafe-yaml-load
    fifth = yaml.safe_load(document)
    # ruleid: unsafe-yaml-load
    sixth = yaml.load_all(document)
    # ok: unsafe-yaml-load
    seventh = yaml.load(document, Loader=yaml.BaseLoader)
    # ok: unsafe-yaml-load
    eighth = yaml.load(stream=document, Loader=yaml.SafeLoader)
    return first, second, third, fourth, fifth, sixth, seventh, eighth


def load_settings(handle):
    from ruamel.yaml import YAML

    yaml = YAML()
    # ok: unsafe-yaml-load
    return yaml.load(handle)


def load_unsafe_settings(handle):
    from ruamel.yaml import YAML

    parser = YAML(typ="unsafe")
    # ruleid: unsafe-yaml-load
    return parser.load(handle)


def connect_to_bank(connect, environment):
    # ruleid: hardcoded-credential
    password = "example-password-only"
    # ruleid: hardcoded-credential
    PAYMENT_API_KEY = "example-key-not-real"
    # ruleid: hardcoded-credential
    connect(user="teller", password="example-password-only")
    # ok: hardcoded-credential
    password_prompt = "Enter your password"
    # ok: hardcoded-credential
    secret_name = "payments/database"
    # ok: hardcoded-credential
    db_password = ""
    # ok: hardcoded-credential
    auth_token = environment["BANK_TOKEN"]
    # ruleid: hardcoded-credential
    STRIPE_SECRET_KEY = "example-key-not-real"
    # ruleid: hardcoded-credential
    DB_PASS = "example-password-only"
    # ruleid: hardcoded-credential
    fallback = os.getenv("DB_PASSWORD", "example-password-only")
    # ok: hardcoded-credential
    ENV_API_KEY = "PAYMENTS_API_KEY"
    # ok: hardcoded-credential
    SESSION_ACCESS_TOKEN = "access_token"
    # ok: hardcoded-credential
    HEADER_API_KEY = "X-API-Key"
    # ok: hardcoded-credential
    RESET_PASSWORD = "/accounts/reset-password"
    # ok: hardcoded-credential
    prompt_password = "Enter your password: "
    # ok: hardcoded-credential
    masked_password = "********"
    # ok: hardcoded-credential
    api_key = "${PAYMENTS_API_KEY}"
    # todoruleid: hardcoded-credential
    environment["password"] = "example-password-only"
    # todoruleid: hardcoded-credential
    client_secret = "example passphrase with spaces"
    return password, PAYMENT_API_KEY, STRIPE_SECRET_KEY, DB_PASS, fallback


# ruleid: hardcoded-credential
def open_gateway(user, password="example-password-only"):
    return user, password


def find_account(cursor, account_id, start, rows, executor, pandas):
    # ruleid: sql-string-formatting
    cursor.execute(f"SELECT balance FROM accounts WHERE id = {account_id}")
    # ruleid: sql-string-formatting
    cursor.execute("SELECT balance FROM accounts WHERE id = " + account_id)
    # ruleid: sql-string-formatting
    cursor.execute("SELECT balance FROM accounts WHERE id = %s" % account_id)
    # ruleid: sql-string-formatting
    cursor.execute("SELECT balance FROM accounts WHERE id = {}".format(account_id))
    query = f"DELETE FROM holds WHERE account_id = {account_id}"
    # ruleid: sql-string-formatting
    cursor.execute(query)
    # ok: sql-string-formatting
    cursor.execute("SELECT balance FROM accounts WHERE id = %s", (account_id,))
    # ok: sql-string-formatting
    cursor.execute("SELECT count(*) FROM accounts")
    # ruleid: sql-string-formatting
    cursor.executemany(f"INSERT INTO ledger_{account_id} (amount) VALUES (%s)", rows)
    # ruleid: sql-string-formatting
    cursor.executescript("DELETE FROM holds WHERE account_id = " + account_id)
    # ruleid: sql-string-formatting
    cursor.execute(f"SELECT * FROM ledger WHERE posted >= '{start:%Y-%m-%d}'")
    # ok: sql-string-formatting
    executor.execute(f"settlement-{account_id}")
    # ruleid: sql-string-formatting
    cursor.execute(BASE_QUERY + account_id)
    template = "SELECT balance FROM accounts WHERE id = %s"
    # ruleid: sql-string-formatting
    cursor.execute(template % account_id)
    # todoruleid: sql-string-formatting
    pandas.read_sql(f"SELECT * FROM ledger WHERE account_id = {account_id}", cursor)
