import tempfile


def prepare_report_path():
    with tempfile.NamedTemporaryFile(prefix="report_", delete=False) as handle:
        return handle.name
