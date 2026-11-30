"""Small text helpers shared by dashboard tables."""
from __future__ import annotations


def cve_title(cve: str | None, title: str | None, width: int = 90) -> str:
    """ "CVE-2021-44228 Apache Log4j..." once, even when the scanner already put the id at the front of its title."""
    t = (title or "")[:width]
    if not cve or cve.lower() in t[:len(cve) + 12].lower():
        return t or (cve or "")
    return f"{cve} {t}".rstrip()
