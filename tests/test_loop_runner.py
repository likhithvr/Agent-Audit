import pytest

from agentaudit.loop_runner import run_loop_check

DATABASE = "database-call-in-loop"
NETWORK = "network-call-in-loop"
COMMIT = "commit-in-loop"


def scan(tmp_path, code, name="payments.py"):
    file = tmp_path / name
    file.write_text(code, encoding="utf-8")
    return [(item["rule"], item["line"], item["call"]) for item in run_loop_check(str(file))]


@pytest.mark.parametrize("code, expected", [
    ("for p in payments:\n    cursor.execute(q, p)\n", (DATABASE, 2, "cursor.execute")),
    ("while queue:\n    self.cursor.executescript(queue.pop())\n", (DATABASE, 2, "self.cursor.executescript")),
    ("for p in payments:\n    connection.cursor().execute(q)\n", (DATABASE, 2, "connection.cursor().execute")),
    ("while session.get(Job, 1):\n    work()\n", (DATABASE, 1, "session.get")),
    ("for i in ids:\n    db.query(Account).filter_by(id=i).first()\n", (DATABASE, 2, "db.query")),
    ("for i in ids:\n    Account.objects.filter(id=i).count()\n", (DATABASE, 2, "Account.objects.filter")),
    ("rows = [session.get(Account, i) for i in ids]\n", (DATABASE, 1, "session.get")),
    ("rows = {i: cursor.execute(q, i) for i in ids}\n", (DATABASE, 1, "cursor.execute")),
    ("rows = [r for i in ids for r in session.query(Account)]\n", (DATABASE, 1, "session.query")),
    ("for a in ids:\n    for row in cursor.execute(q, a):\n        use(row)\n", (DATABASE, 2, "cursor.execute")),
    ("async def f():\n    async for i in ids:\n        await db.scalar(q)\n", (DATABASE, 3, "db.scalar")),
    ("for p in payments:\n    requests.post(url, json=p)\n", (NETWORK, 2, "requests.post")),
    ("for i in ids:\n    httpx.get(url).json()\n", (NETWORK, 2, "httpx.get")),
    ("for url in urls:\n    urllib.request.urlopen(url)\n", (NETWORK, 2, "urllib.request.urlopen")),
    ("for p in payments:\n    save(p)\n    connection.commit()\n", (COMMIT, 3, "connection.commit")),
])
def test_repeated_calls_are_reported(tmp_path, code, expected):
    assert scan(tmp_path, code) == [expected]


@pytest.mark.parametrize("code", [
    "cursor.execute(q)\nrequests.get(url)\nconnection.commit()\n",
    #the query that a loop walks over runs only once
    "for row in cursor.execute(q):\n    use(row)\n",
    "names = [row.name for row in session.query(Account)]\n",
    #else runs once, after the loop
    "for i in ids:\n    pass\nelse:\n    connection.commit()\n",
    "while more():\n    pass\nelse:\n    connection.commit()\n",
    #a function made inside a loop does not run there
    "for i in ids:\n    def later():\n        cursor.execute(q)\n",
    "for i in ids:\n    action = lambda: requests.get(i)\n",
    #the recommended way to write many rows
    "for batch in batches:\n    cursor.executemany(q, batch)\n",
    "for job in jobs:\n    executor.execute(job)\n    task.execute()\n",
    #a method of the same object is more often a command than a database
    "for job in jobs:\n    self.execute(job)\n",
    #a dictionary is not a database
    "for i in ids:\n    db.get(i)\n    settings.get(i)\n    repo.commit()\n",
    "for line in lines:\n    total += parse(line)\n",
])
def test_other_code_is_not_reported(tmp_path, code):
    assert scan(tmp_path, code) == []


def test_each_report_names_the_loop_and_the_full_lines(tmp_path):
    file = tmp_path / "payments.py"
    file.write_text("x = 1\nfor p in payments:\n    cursor.execute(\n        q, p)\n", encoding="utf-8")

    item, = run_loop_check(str(file))

    assert (item["loop_line"], item["line"], item["end_line"]) == (2, 3, 4)


def test_reports_are_in_line_order(tmp_path):
    code = "for p in payments:\n    if p:\n        connection.commit()\n    requests.get(p)\n"

    assert [line for _, line, _ in scan(tmp_path, code)] == [3, 4]


@pytest.mark.parametrize("name, code, message", [
    ("broken.py", "def broken(:\n", "not valid Python"),
    ("notes.md", "for p in x:\n    cursor.execute(p)\n", "not a Python file"),
])
def test_a_file_that_cannot_be_checked_is_an_error(tmp_path, name, code, message):
    with pytest.raises(RuntimeError, match=message):
        scan(tmp_path, code, name)


def test_a_missing_file_or_folder_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        run_loop_check(str(tmp_path / "missing.py"))

    with pytest.raises(ValueError):
        run_loop_check(str(tmp_path))
