import tempfile


def prepare_report_path():
    return tempfile.mktemp(prefix="report_")
