"""Fail-closed schema validation for tracker rows.

Headers come from the live sheet. An empty header list blocks the write.
Each record type declares its required columns; optional columns may be absent or empty.
Columns not in the live headers are always rejected.
"""


def validate_row(row: dict, live_headers: list, required: tuple = ()) -> list:
    if not live_headers:
        return ["no live headers supplied; refusing to write (fail closed)"]
    errors = []
    unknown = [k for k in row if k not in live_headers]
    if unknown:
        errors.append(f"unknown columns: {unknown}")
    for h in required:
        if h not in live_headers:
            errors.append(f"required column not in live headers: {h}")
        elif h not in row or row[h] is None or str(row[h]).strip() == "":
            errors.append(f"required column empty: {h}")
    return errors


def assert_headers_match(sheet_headers: list, expected_headers: list) -> None:
    if sheet_headers != expected_headers:
        raise ValueError(f"header drift: sheet={sheet_headers} expected={expected_headers}")
