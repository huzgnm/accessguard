"""Attack patterns in a request target. The gateway compiles the same JSON file.

Only the resulting tag is stored. The query string itself never reaches the database.
"""

import json, re
from functools import lru_cache
from pathlib import Path
from urllib.parse import unquote_plus

PATTERNS = {
    tag: re.compile("|".join(f"(?:{p})" for p in patterns), re.I)
    for tag, patterns in json.loads(
        Path(__file__).with_name("signatures.json").read_text()
    ).items()
}
# Attack modules of the gateway, described in one file for both sides.
CATALOG = json.loads(Path(__file__).with_name("attacks.json").read_text())
LABELS = {
    "sqli": "SQL Injection",
    "xss": "XSS",
    "traversal": "Path traversal",
    "probe": "Dò tệp nhạy cảm",
}


@lru_cache(maxsize=8192)
def inspect(target):
    # Decode twice, %2527 is a common way around a single decoding pass.
    text = unquote_plus(unquote_plus(target[:4096]))
    path = text.split("?", 1)[0]
    for tag, pattern in PATTERNS.items():
        if pattern.search(path if tag == "probe" else text):
            return tag
    return ""
