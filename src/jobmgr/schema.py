"""Fail-closed schema validation for tracker rows.

Headers come from the live sheet. An empty or mismatched header list blocks the write.
"""


def validate_row(row: dict, live_headers: list) -> list:
    if not live_headers:
        return ["no live headers supplied; refusing to write (fail closed)"]
    errors = []
    missing = [h for h in live_headers if h not in row]
    extra = [k for k in row if k not in live_headers]
    if missing:
        errors.append(f"missing columns: {missing}")
    if extra:
        errors.append(f"unknown columns: {extra}")
    for h in live_headers:
        if h in row and row[h] is None:
            errors.append(f"null value in column: {h}")
    return errors


def assert_headers_match(sheet_headers: list, expected_headers: list) -> None:
    if sheet_headers != expected_headers:
        raise ValueError(f"header drift: sheet={sheet_headers} expected={expected_headers}")
