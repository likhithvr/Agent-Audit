#keeps secrets written in code out of saved results
import ast
import re
import tokenize

HIDDEN = "[hidden]"
REDACTED = "[REDACTED]"

# names that are normally given a secret value
SECRET_NAME = re.compile(
    r"(?i)(pas+wo?r?d|passwd|db_?pass|(^|_)pass(_|$)|pwd|secrete?|token|api_?key"
    r"|access_?key|private_?key|credential)")
# the password part of an address such as postgres://user:password@host
URL_PASSWORD = re.compile(r"(://[^/\s:@'\"]*:)(?!\[hidden\])[^/\s@'\"]+(@)")
# name = "value" inside text that cannot be read as code, such as an error message
WRITTEN_VALUE = re.compile(
    r"(?i)((?:pas+wo?r?d|passwd|pwd|secrete?|token|api_?key|access_?key|private_?key|credential)"
    r"\w*['\"]?\s*[:=]\s*)(['\"])(?:(?!\2).)+\2")
# bandit repeats the value in its message
BANDIT_VALUE = re.compile(r"(hardcoded password: )'(.*)'", re.DOTALL)

# the next patterns work on text that cannot be read as code, such as test output,
# error messages, comments and everything that is saved
# a whole word that contains the name of a secret. "tokens" and token limits are counts.
# the word is taken in one step (++), so long output cannot stall the filter
NAME = (
    r"\b(?=[A-Za-z0-9_-]*(?:pas+wo?r?d|passwd|pwd|db_?pass|_pass(?![A-Za-z])|secrete?"
    r"|token(?!s|_limit|_count)|api[_-]?key|access[_-]?key|private[_-]?key|credential))"
    r"[A-Za-z0-9_-]++")
# name = "value", name: "value" or name == "value", with an optional type in between
QUOTED_VALUE = re.compile(
    r"(?is)(" + NAME + r"""['"]?\]?[ \t]*+(?::[ \t]*+[A-Za-z_][\w\[\]., |]{0,80}?)?"""
    r"""(?:==|!=|=|:)[ \t]*+)"""
    r"""((?:[rbuf]{1,2})?(?:\"\"\".*?\"\"\"|'''.*?'''|"(?:\\.|[^"\\\r\n])*+"|'(?:\\.|[^'\\\r\n])*+'))""")
# name=value or name: value, as settings files and logs write it
UNQUOTED_VALUE = re.compile(
    r"(?i)(" + NAME + r"""['"]?\]?([ \t]*+)(?:=(?!=)|:)([ \t]*+))"""
    r"""([^\s,;()\[\]{}'"=<>]+)(?![\w(\[.])""")
DOTTED_NAME = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+")
BEARER_PATTERN = re.compile(r"(?i)(\bBearer\s+)[A-Za-z0-9._~+/\-=]+")
# a key cut off before its last line is hidden to the end of the text
PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY-----|.*)",
    re.DOTALL)

# these fields of a tool's output name files and checks, and never hold code
UNTOUCHED = {"filename", "path", "check_id", "test_id", "test_name", "more_info"}
# the kinds of code that can name a secret in a comparison
VARIABLES = (ast.Name, ast.Attribute, ast.Subscript)


def hide_unquoted(found):
    start, spaced, value = found.group(1), found.group(2) or found.group(3), found.group(4)

    if value in ("None", "True", "False") or (value.isdigit() and len(value) < 6):
        return found.group(0)
    #with spaces around it, as in code, a plain word or dotted name is a variable
    if spaced and (value.replace("_", "a").isalpha() or DOTTED_NAME.fullmatch(value)):
        return found.group(0)

    return start + REDACTED


def redact_secrets(text):
    #replaces recognizable passwords and secrets in any text with placeholders
    if text is None:
        return None

    text = PRIVATE_KEY_PATTERN.sub("[REDACTED PRIVATE KEY]", str(text))
    text = QUOTED_VALUE.sub(lambda found: found.group(1) + REDACTED, text)
    text = BEARER_PATTERN.sub(lambda found: found.group(1) + REDACTED, text)
    text = UNQUOTED_VALUE.sub(hide_unquoted, text)
    return URL_PASSWORD.sub(rf"\1{REDACTED}\2", text)


def names_a_secret(node):
    if isinstance(node, ast.Name):
        return bool(SECRET_NAME.search(node.id))
    if isinstance(node, ast.Attribute):
        return bool(SECRET_NAME.search(node.attr))
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str) and bool(SECRET_NAME.search(node.value))
    if isinstance(node, ast.Subscript):
        return names_a_secret(node.slice)
    if isinstance(node, (ast.Tuple, ast.List)):
        return any(names_a_secret(item) for item in node.elts)
    return False


def is_lookup_with_default(node):
    #os.getenv("NAME", "default") or settings.get("name", "default")
    return (
        isinstance(node, ast.Call) and len(node.args) > 1
        and getattr(node.func, "attr", getattr(node.func, "id", None)) in ("get", "getenv"))


def written_values(node):
    #the text typed into the code as part of this value
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)) and node.value:
        yield node
    elif isinstance(node, ast.JoinedStr):
        yield node
    elif isinstance(node, ast.BinOp):
        yield from written_values(node.left)
        yield from written_values(node.right)
    elif isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        for item in node.elts:
            yield from written_values(item)
    elif isinstance(node, ast.Dict):
        for item in node.values:
            yield from written_values(item)
    elif is_lookup_with_default(node):
        yield from written_values(node.args[1])


def assigned_values(node):
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    if node.value and any(names_a_secret(target) for target in targets):
        yield from written_values(node.value)


def keyword_values(node):
    if node.arg and SECRET_NAME.search(node.arg):
        yield from written_values(node.value)


def default_values(node):
    positional = node.posonlyargs + node.args
    defaults = list(zip(positional[len(positional) - len(node.defaults):], node.defaults))
    defaults += zip(node.kwonlyargs, node.kw_defaults)

    for argument, default in defaults:
        if default and SECRET_NAME.search(argument.arg):
            yield from written_values(default)


def dictionary_values(node):
    for key, value in zip(node.keys, node.values):
        if key and names_a_secret(key):
            yield from written_values(value)


def compared_values(node):
    sides = [node.left, *node.comparators]

    #only a variable can name a secret here, so mode == "password" is kept
    if any(names_a_secret(side) for side in sides if isinstance(side, VARIABLES)):
        for side in sides:
            yield from written_values(side)


def lookup_values(node):
    if is_lookup_with_default(node) and names_a_secret(node.args[0]):
        yield from written_values(node.args[1])


# where a secret can be written, and how to find it there
FINDERS = {
    ast.Assign: assigned_values, ast.AnnAssign: assigned_values,
    ast.AugAssign: assigned_values, ast.NamedExpr: assigned_values,
    ast.keyword: keyword_values, ast.arguments: default_values,
    ast.Dict: dictionary_values, ast.Compare: compared_values, ast.Call: lookup_values,
}


def secret_nodes(tree):
    for node in ast.walk(tree):
        finder = FINDERS.get(type(node))
        if finder:
            yield from finder(node)


def hide_in_source(path):
    #returns the code with secrets hidden, and the hidden values. lines never move.
    #parsing only reads the code and never runs it
    with tokenize.open(path) as file:
        text = file.read()

    code = text.encode("utf-8")
    #python reports positions as a line number and a number of bytes into that line
    starts = [0] + [found.end() for found in re.finditer(b"\n", code)]
    spans, values = set(), set()

    for node in secret_nodes(ast.parse(text)):
        start = starts[node.lineno - 1] + node.col_offset
        end = starts[node.end_lineno - 1] + node.end_col_offset
        spans.add((start, end, node.end_lineno - node.lineno))
        #an f-string holds its typed text in parts
        for part in ast.walk(node):
            if isinstance(part, ast.Constant) and isinstance(part.value, (str, bytes)):
                value = part.value
                if isinstance(value, bytes):
                    value = value.decode("utf-8", "replace")
                values.add(value)
                #tool output shows code one line at a time, so each line is hidden too
                values.update(line.strip() for line in value.split("\n") if len(line.strip()) >= 4)

    #a value inside another hidden value is already covered
    outer = []
    for span in sorted(spans, key=lambda item: (item[0], -item[1])):
        if not outer or span[0] >= outer[-1][1]:
            outer.append(span)

    #replacing from the end keeps the earlier positions correct
    for start, end, extra_lines in reversed(outer):
        #a value over several lines becomes a triple-quoted string, so the code stays valid
        hidden = f'"""{HIDDEN}' + "\n" * extra_lines + '"""' if extra_lines else f'"{HIDDEN}"'
        code = code[:start] + hidden.encode() + code[end:]

    return URL_PASSWORD.sub(rf"\1{HIDDEN}\2", code.decode("utf-8")), values


def hide_text(text, values):
    if not text:
        return text

    for value in sorted(values, key=len, reverse=True):
        if len(value) >= 4:
            text = text.replace(value, HIDDEN)
        elif value:
            #replacing a very short value everywhere would spoil ordinary words
            for quote in "'\"":
                text = text.replace(f"{quote}{value}{quote}", f"{quote}{HIDDEN}{quote}")

    text = BANDIT_VALUE.sub(rf"\1'{HIDDEN}'", text)
    text = WRITTEN_VALUE.sub(rf"\1\2{HIDDEN}\2", text)
    return URL_PASSWORD.sub(rf"\1{HIDDEN}\2", text)


def hide_data(data, values):
    if isinstance(data, dict):
        return {
            key: item if key in UNTOUCHED else hide_data(item, values)
            for key, item in data.items()}
    if isinstance(data, list):
        return [hide_data(item, values) for item in data]
    if isinstance(data, str):
        return hide_text(data, values)
    return data


def hide_in_findings(findings, target):
    #returns copies of one file's findings with secrets hidden everywhere
    if not findings:
        return findings

    _, values = hide_in_source(target)
    for finding in findings:
        values.update(found.group(2) for found in BANDIT_VALUE.finditer(finding.message))

    return [
        finding.model_copy(update={
            "message": hide_text(finding.message, values),
            "evidence": hide_text(finding.evidence, values),
            "raw": hide_data(finding.raw, values),
        })
        for finding in findings]

