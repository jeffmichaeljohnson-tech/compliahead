"""Read recent FTC final-rule metadata from the Federal Register API."""
from __future__ import annotations

from contextlib import closing
from datetime import date
from http.client import HTTPSConnection, HTTPException
import json
import re
from urllib.parse import urlencode


_HOST = "www.federalregister.gov"
_LIMIT = 20
_MAX_BYTES = 64 * 1024
_TIMEOUT = 10
_FIELDS = ("document_number", "publication_date", "type", "html_url")
_API_PATH = "/api/v1/documents.json?" + urlencode(
    {
        "conditions[agencies][]": "federal-trade-commission",
        "conditions[type][]": "RULE",
        "order": "newest",
        "per_page": _LIMIT,
        "fields[]": _FIELDS,
    },
    doseq=True,
)
_NUMBER = re.compile(r"[0-9]{4}-[0-9]{5}")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_DOCUMENT_URL = re.compile(
    rf"https://{re.escape(_HOST)}/documents/"
    r"(?P<date>[0-9]{4}/[0-9]{2}/[0-9]{2})/"
    r"(?P<number>[0-9]{4}-[0-9]{5})(?:/[a-z0-9-]{1,240})?"
)


def _validate_rule(row: object) -> None:
    if type(row) is not dict or row.keys() != {"number", "date", "url"}:
        raise ValueError("Invalid Federal Register rule fields")
    number, published, url = row["number"], row["date"], row["url"]
    if type(number) is not str or not _NUMBER.fullmatch(number):
        raise ValueError("Invalid Federal Register document number")
    if type(published) is not str or not _DATE.fullmatch(published):
        raise ValueError("Invalid Federal Register publication date")
    date.fromisoformat(published)
    match = _DOCUMENT_URL.fullmatch(url) if type(url) is str else None
    if not match or match["number"] != number or match["date"].replace("/", "-") != published:
        raise ValueError("Invalid Federal Register document URL")


def _validate_rows(rows: list[dict[str, str]]) -> None:
    if type(rows) is not list or not 1 <= len(rows) <= _LIMIT:
        raise ValueError("Invalid Federal Register rule count")
    numbers = set()
    for row in rows:
        _validate_rule(row)
        if row["number"] in numbers:
            raise ValueError("Repeated Federal Register document number")
        numbers.add(row["number"])


def validate_rules(rows: list[dict[str, str]]) -> None:
    """Validate a nonempty list of recent normalized rules in newest-first order."""
    _validate_rows(rows)
    if any(previous["date"] < current["date"] for previous, current in zip(rows, rows[1:])):
        raise ValueError("Federal Register rules are out of order")


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("Repeated field in Federal Register API response")
    return fields


def _invalid_constant(_value: str) -> None:
    raise ValueError("Invalid JSON constant in Federal Register API response")


def _read_api() -> bytes:
    try:
        with closing(HTTPSConnection(_HOST, timeout=_TIMEOUT)) as connection:
            connection.request("GET", _API_PATH, headers={"Accept": "application/json"})
            with connection.getresponse() as response:
                if response.status != 200:
                    raise OSError(f"Federal Register API returned HTTP {response.status}")
                if response.headers.get_content_type() != "application/json":
                    raise ValueError("Federal Register API returned an unexpected content type")
                body = response.read(_MAX_BYTES + 1)
    except HTTPException as error:
        raise OSError("Unable to read Federal Register API response") from error
    if len(body) > _MAX_BYTES:
        raise ValueError("Federal Register API response exceeded the size limit")
    return body


def fetch_ftc_rules() -> list[dict[str, str]]:
    """Fetch and validate up to twenty recent FTC final-rule records."""
    body = _read_api()
    try:
        payload = json.loads(body.decode("utf-8"), object_pairs_hook=_unique_fields,
                             parse_constant=_invalid_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("Federal Register API returned invalid JSON") from error
    results = payload.get("results") if type(payload) is dict else None
    if type(results) is not list or not 1 <= len(results) <= _LIMIT:
        raise ValueError("Invalid Federal Register API result count")
    rows = []
    for result in results:
        if type(result) is not dict or result.keys() != set(_FIELDS) or result["type"] != "Rule":
            raise ValueError("Invalid Federal Register final-rule result")
        rows.append({
            "number": result["document_number"],
            "date": result["publication_date"],
            "url": result["html_url"],
        })
    _validate_rows(rows)
    rows.sort(key=lambda row: (row["date"], row["number"]), reverse=True)
    return rows
