"""The email check behind an RFI attestation, and emailing a link: a 6-digit code sent to the address the person is
attesting with, so the record shows they control it. Only the code's hash is kept (bound to the link and the address),
it lasts 10 minutes and allows 5 tries, and a link can send at most 5 codes an hour. When email isn't set up, the
attestation goes ahead without it and the record says so."""
from __future__ import annotations

import hashlib
import re
import hmac
import secrets
from datetime import datetime, timedelta, timezone

CODE_MINUTES, TRIES, SENDS_PER_HOUR = 10, 5, 5


def _line(v, top: int = 200) -> str:
    """One line for a mail header: scanner text (a title) never carries a line break into the headers."""
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(v or ""))[:top].strip()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(d):
    return d.replace(tzinfo=timezone.utc) if d is not None and d.tzinfo is None else d


def _hash(link_id: str, email: str, code: str) -> str:
    from api.core.config import get_settings
    k = hmac.new(get_settings().secret_key.encode(), b"open-ctem rfi code v1", hashlib.sha256).digest()
    return hmac.new(k, f"{link_id}|{email.lower()}|{code}".encode(), hashlib.sha256).hexdigest()


async def available() -> bool:
    from api.core.email import configured
    try:
        return await configured()
    except Exception:
        return False


async def send_code(x, email: str, form: dict) -> None:
    """A new code to that address (any earlier code stops working). ValueError when it can't be sent now."""
    from api.core.email import get_email_client
    t = _now()
    if not x.verify_window_at or _aware(x.verify_window_at) < t - timedelta(hours=1):
        x.verify_window_at, x.verify_sends = t, 0
    if (x.verify_sends or 0) >= SENDS_PER_HOUR:
        raise ValueError("Too many codes were sent for this request. Wait an hour and try again.")
    code = f"{secrets.randbelow(10 ** 6):06d}"
    x.verify_email, x.verify_code_hash = email, _hash(x.id, email, code)
    x.verify_expires_at, x.verify_attempts, x.verify_sends = t + timedelta(minutes=CODE_MINUTES), 0, (x.verify_sends or 0) + 1
    who = form.get("org") or form.get("app") or "the security team"
    ok = await get_email_client().send(
        to=email, subject=f"Your verification code: {code}",
        body_text=(f"Your code is {code}. It works for {CODE_MINUTES} minutes.\n\n"
                   f"It confirms this address for an attestation on request for information {form.get('ref')} from {who}.\n"
                   "If you didn't ask for it, ignore this email: nothing is submitted without the code."))
    if not ok:
        raise ValueError("The code couldn't be sent. Check the address, or try again in a minute.")


def check_code(x, email: str, code: str) -> None:
    """ValueError unless the code is the one last sent to this address, in time, within the tries (each miss counts)."""
    if not x.verify_code_hash or not x.verify_email:
        raise ValueError("Send a code to your email address first.")
    if (x.verify_attempts or 0) >= TRIES:
        raise ValueError("Too many wrong codes. Send a new one.")
    if _aware(x.verify_expires_at) <= _now():
        raise ValueError("That code has expired. Send a new one.")
    if x.verify_email.lower() != email.lower():
        raise ValueError("The code was sent to a different address. Send one to this address.")
    x.verify_attempts = (x.verify_attempts or 0) + 1
    if not secrets.compare_digest(_hash(x.id, email, (code or "").strip()), x.verify_code_hash):
        raise ValueError("That code isn't right.")
    x.verify_code_hash = None   # used once


async def email_link(to: str, url: str, form: dict, expires: datetime, sender: str) -> bool:
    """The link itself, to the owner (best effort; the caller says whether it went)."""
    from api.core.email import get_email_client
    who = form.get("org") or form.get("app") or "the security team"
    return await get_email_client().send(
        to=to, subject=_line(f"Request for information {form.get('ref')}: {_line(form.get('title'), 120)}"),
        body_text=(f"{sender} from {who} is asking for information about a security finding on resources you own:\n\n"
                   f"  {str(form.get('title'))[:200]}\n  {form.get('total')} resource(s) affected\n\n"
                   f"Please answer here (no account needed):\n{url}\n\n"
                   f"Answers save as you type, so you can come back or pass this link to a colleague. When you're done, you'll "
                   f"confirm your email and attest to the answers. The link works until {expires:%Y-%m-%d}.\n\n"
                   "Treat this link like a password: anyone who has it can see and answer the request."))
