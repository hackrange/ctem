"""A time window the analyst names in a Hunt question ("12/1 from 11:00 PM to 11:56 PM Eastern"), so every search covers
exactly that span instead of the range picker's. The AI only reads the words; the server checks the dates, the zone and
the span before anything runs, and the answer shows the window in the named zone and in UTC so a misreading is visible."""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

log = logging.getLogger("open-ctem.hunt")

MAX_SPAN = timedelta(days=31)
MAX_AGE = timedelta(days=3650)
_FORMATS = ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M")
_ZONE = re.compile(r"^(UTC|[A-Za-z]+(?:/[A-Za-z0-9_+\-]+){1,2})$")
# Words that suggest a specific time: dates, clock times, month names, relative days
_TIMED = re.compile(
    r"\b\d{1,2}/\d{1,2}(/\d{2,4})?\b|\b\d{4}-\d{2}-\d{2}\b|\b\d{1,2}:\d{2}\b|\b\d{1,2}\s?(am|pm)\b|"
    r"\b(jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\.?\s+\d{1,2}\b|\b(yesterday|today|tonight|last night)\b",
    re.I)


@dataclass(frozen=True)
class Window:
    start: int   # epoch seconds, UTC
    end: int
    label: str


def within(value, window: tuple[int, int]) -> bool:
    """An alert's ISO time inside (start, end) epoch seconds; a time without an offset is UTC."""
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return False
    t = t if t.tzinfo else t.replace(tzinfo=timezone.utc)
    return window[0] <= t.timestamp() <= window[1]


def looks_timed(question: str) -> bool:
    return bool(_TIMED.search(question or ""))


def _zone(name) -> ZoneInfo | None:
    name = str(name or "UTC").strip()
    if not _ZONE.match(name):
        return None
    try:
        return ZoneInfo(name)
    except Exception:  # noqa: BLE001 -- an unknown zone is simply not used
        return None


def _parse(value, tz: ZoneInfo) -> datetime | None:
    s = str(value or "").strip()[:19]
    for fmt in _FORMATS:
        try:
            return datetime.strptime(s, fmt).replace(tzinfo=tz)
        except ValueError:
            continue
    return None


def resolve(raw, now: datetime | None = None) -> Window | None:
    """The AI's {"start", "end", "timezone"} checked and turned into a UTC window, or None."""
    if not isinstance(raw, dict) or not raw.get("start") or not raw.get("end"):
        return None
    now = now or datetime.now(timezone.utc)
    tz = _zone(raw.get("timezone"))
    if tz is None:
        return None
    a, b = _parse(raw.get("start"), tz), _parse(raw.get("end"), tz)
    if a is None or b is None or b <= a or a >= now or b - a > MAX_SPAN or now - a > MAX_AGE:
        return None
    b = min(b, now)
    ua, ub = a.astimezone(timezone.utc), b.astimezone(timezone.utc)

    def fmt(x: datetime, y: datetime) -> str:
        end = y.strftime("%I:%M %p") if x.date() == y.date() else y.strftime("%b %d %I:%M %p")
        return f"{x:%b %d, %Y %I:%M %p} to {end}"

    local = fmt(a, b) + f" {a.tzname() or 'UTC'}"
    label = local if str(tz.key) == "UTC" else f"{local} ({fmt(ua, ub)} UTC)"
    return Window(int(ua.timestamp()), int(ub.timestamp()), label)


async def find(ai, question: str, now: datetime | None = None) -> Window | None:
    """Ask the AI for the window the question names; None when it names none or the answer doesn't check out."""
    from api.core.untrusted import fence
    from api.hunt.ai import ask_json
    now = now or datetime.now(timezone.utc)
    prompt = (
        f"Now: {now:%Y-%m-%d %H:%M} UTC.\nQuestion from the analyst:\n{fence(question[:2000])}\n\n"
        "Does the question name a specific time window to search? If it does, return "
        '{"start": "YYYY-MM-DD HH:MM", "end": "YYYY-MM-DD HH:MM", "timezone": "<IANA zone name>"} with the times '
        "exactly as the analyst wrote them, in the zone they named (Eastern is America/New_York, Central America/Chicago, "
        "Mountain America/Denver, Pacific America/Los_Angeles; UTC when they named no zone). Use 24-hour times. A single "
        "moment becomes 30 minutes before to 30 minutes after it; a whole day runs 00:00 to 23:59. If the question names "
        "no specific time (\"recently\", \"this week\"), return {}."
    )
    try:
        out = await ask_json(ai, prompt, max_tokens=200, purpose="hunt")
    except Exception:  # noqa: BLE001 -- no window means the range picker's
        log.warning("hunt time window not read", exc_info=True)
        return None
    return resolve(out, now)
