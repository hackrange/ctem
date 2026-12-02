"""The request-for-information form shared by the PDF (api/core/vuln_report_pdf.py) and the link form
(api/routes/rfi_public.py): the numbered questions, which fields exist and what each accepts, the attestation, and the
seal over a submitted response.

What a link shows is fixed here and kept deliberately small: the check, the plain-language text, the questions, and each
resource's name, type, environment and region. Never account numbers, public addresses, scores, people or hosts' IPs."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import datetime

from api.core.vuln_report_bank import DATA_CLASSES, RFI_SECTIONS

MAX_RESOURCES = 300
HELD = ("Not answered", "Yes", "No", "Unsure")
PROPOSALS = ("", "fix", "exception", "controls")
LIMITS = {"q": 4000, "where": 1000, "notes": 4000}
_FIELD = re.compile(r"^(q\d{1,2}|data\d{1,2}_(held|where)|notes|proposal|proposal_date)$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
EMAIL = re.compile(r"^[^@\s<>]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
STATEMENT_VERSION = "1"
STATEMENT = ("I attest that the answers in this response are true, accurate and complete to the best of my knowledge; "
             "that I am authorized to answer for the resources listed; and that I understand these answers will be used "
             "to decide whether these findings are fixed or their risk is accepted, and may be audited.")


def questions(text: dict) -> list[dict]:
    """The questions in section order, numbered q1, q2... the same way in the PDF and the link form."""
    out, n = [], 0
    for sec in RFI_SECTIONS:
        for q in text.get("questions") or []:
            if q.get("section") == sec:
                n += 1
                out.append({"id": f"q{n}", "n": n, "section": sec, "question": q.get("question") or "", "why": q.get("why") or ""})
    return out


def form(s: dict, text: dict, meta: dict) -> dict:
    """What the link shows: no account numbers, addresses, scores or people beyond who asked."""
    v = s["vuln"]
    secs = []
    for q in questions(text):
        if not secs or secs[-1]["title"] != q["section"]:
            secs.append({"title": q["section"], "questions": []})
        secs[-1]["questions"].append({"id": q["id"], "n": q["n"], "question": q["question"], "why": q["why"]})
    return {
        "title": v.get("title") or "Vulnerability", "tool": v.get("source_label") or v.get("source") or "",
        "cvss": v.get("cvss_base"), "ref": meta["ref"], "requested_by": meta["requested_by"], "recipient": meta.get("recipient") or "",
        "org": meta.get("org_name") or "", "app": meta.get("app_title") or "", "accent": meta.get("accent_color") or "#f5a623",
        "purpose": text.get("purpose") or "", "analogy": text.get("analogy") or "",
        "data_classes": [{"id": f"data{i}", "label": a, "meaning": b, "example": c} for i, (a, b, c) in enumerate(DATA_CLASSES, start=1)],
        "sections": secs, "challenges": text.get("challenges") or [], "exception_bar": text.get("exception_bar") or "",
        "resources": [{"name": r["name"], "type": r["type"], "env": r["env"], "region": r.get("region") or ""}
                      for r in s["resources"][:MAX_RESOURCES]],
        "total": s["total"],
    }


def fields(f: dict) -> set[str]:
    ids = {q["id"] for sec in f["sections"] for q in sec["questions"]}
    for d in f["data_classes"]:
        ids |= {f"{d['id']}_held", f"{d['id']}_where"}
    return ids | {"notes", "proposal", "proposal_date"}


def clean_value(name: str, value) -> str:
    """One answer, checked: ValueError when it isn't one this field takes."""
    if not isinstance(value, str):
        raise ValueError("answers are text")
    value = _CTRL.sub("", value.replace("\r\n", "\n")).strip()
    if name.endswith("_held"):
        if value not in HELD:
            raise ValueError("pick Yes, No or Unsure")
    elif name == "proposal":
        if value not in PROPOSALS:
            raise ValueError("unknown decision")
    elif name == "proposal_date":
        if value and not _DATE.match(value):
            raise ValueError("dates are YYYY-MM-DD")
    else:
        top = LIMITS["where"] if name.endswith("_where") else LIMITS["notes"] if name == "notes" else LIMITS["q"]
        if len(value) > top:
            raise ValueError(f"at most {top} characters")
    return value


def clean_changes(f: dict, changes: dict) -> dict:
    """Only this form's fields, each checked."""
    allowed = fields(f)
    out = {}
    for k, v in (changes or {}).items():
        if not isinstance(k, str) or not _FIELD.match(k) or k not in allowed:
            raise ValueError("unknown field")
        out[k] = clean_value(k, v)
    return out


def missing(f: dict, answers: dict) -> list[str]:
    """Fields that still need an answer before it can be submitted."""
    need = [q["id"] for sec in f["sections"] for q in sec["questions"] if len((answers.get(q["id"]) or "").strip()) < 2]
    need += [f"{d['id']}_held" for d in f["data_classes"] if (answers.get(f"{d['id']}_held") or "Not answered") == "Not answered"]
    if answers.get("proposal") in ("fix", "exception") and not answers.get("proposal_date"):
        need.append("proposal_date")
    return need


def clean_attestation(a: dict) -> dict:
    """Typed name, title and email, both statements agreed, and the typed signature matching the name."""
    def txt(k, lo, hi):
        v = _CTRL.sub("", str(a.get(k) or "")).strip()
        if not lo <= len(v) <= hi or re.search(r"[<>]", v):
            raise ValueError(f"{k.replace('_', ' ')} is required ({lo}-{hi} characters, no < or >)")
        return v
    name, title = txt("full_name", 2, 120), txt("job_title", 2, 120)
    team = txt("team", 0, 120)
    email = str(a.get("email") or "").strip()
    if not EMAIL.match(email):
        raise ValueError("a valid email address is required")
    sig = txt("signature", 2, 120)
    if " ".join(sig.lower().split()) != " ".join(name.lower().split()):
        raise ValueError("type your full name exactly as above to sign")
    if a.get("agree_accurate") is not True or a.get("agree_authorized") is not True:
        raise ValueError("both statements must be agreed to")
    return {"full_name": name, "job_title": title, "team": team, "email": email, "signature": sig,
            "statement": STATEMENT, "statement_version": STATEMENT_VERSION}


def _key() -> bytes:
    from api.core.config import get_settings
    return hmac.new(get_settings().secret_key.encode(), b"open-ctem rfi seal v1", hashlib.sha256).digest()


def seal(link_id: str, vuln_id: str, f: dict, answers: dict, attestation: dict, submitted_at: datetime) -> str:
    """HMAC over the whole response (the form as shown, every answer, the attestation and when): changing any of them
    afterwards breaks it, and it can't be recomputed without the server's secret."""
    body = json.dumps({"link": link_id, "vuln": vuln_id, "form": f, "answers": answers, "attestation": attestation,
                       "at": submitted_at.isoformat()}, sort_keys=True, separators=(",", ":"), default=str)
    return hmac.new(_key(), body.encode(), hashlib.sha256).hexdigest()
