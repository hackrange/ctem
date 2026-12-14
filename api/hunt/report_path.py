"""The attack path page of a finding's PDF report (api/hunt/finding_report.py), drawn across a landscape page: where it
came from, what it reached, each step in order, and the outcome, as one chain of cards read left to right (a second
row continues the chain when there are many steps). The accounts involved sit under the systems they belong to.
ReportLab drawing only; every label is plain canvas text, wrapped to its card."""
from __future__ import annotations

from reportlab.graphics.shapes import Drawing, Line, Polygon, Rect, String
from reportlab.lib.colors import HexColor, white
from reportlab.pdfbase.pdfmetrics import stringWidth
from reportlab.lib.utils import simpleSplit

PER_ROW = 6
MAX_STEPS = 12
GAP = 16
INK, MUTED, LINE, SOFT = HexColor("#1d2330"), HexColor("#5f6b7a"), HexColor("#d5dbe5"), HexColor("#f6f8fb")
KIND = {"source": ("#e8711a", "SOURCE"), "target": ("#3a8ee8", "TARGETS"),
        "step": ("#4a5568", "STEP"), "outcome": ("#c62828", "OUTCOME"), "accounts": ("#8e5bd0", "ACCOUNTS INVOLVED")}
SEV = {"critical": "#c62828", "high": "#e8711a", "medium": "#d6a100", "low": "#2e7d32"}


def facts(text: str | None) -> list[tuple[str, str]]:
    """'Label: text' lines of a finding's description (What, When, Who, Where, How, Outcome...), in order."""
    out = []
    for line in str(text or "").split("\n"):
        head, sep, rest = line.partition(":")
        if sep and 0 < len(head) <= 24 and head.strip()[:1].isupper() and len(head.split()) <= 3 and rest.strip():
            out.append((head.strip(), rest.strip()))
        elif line.strip() and out:
            out[-1] = (out[-1][0], out[-1][1] + " " + line.strip())
    return out


def _list(items: list, more_word: str, n: int = 6) -> str:
    items = [str(x) for x in items if x]
    return "\n".join(items[:n]) + (f"\nand {len(items) - n} more {more_word}" if len(items) > n else "")


def chain(issue: dict) -> tuple[list[dict], dict | None]:
    """The cards in order, and the accounts card (or None)."""
    who = issue.get("involved") or {}
    f = dict(facts(issue.get("what_happened")))
    cards = []
    if who.get("ips"):
        cards.append({"kind": "source", "text": _list(who["ips"], "addresses")})
    if who.get("hosts"):
        cards.append({"kind": "target", "text": _list(who["hosts"], "systems")})
    steps = [t for t in issue.get("timeline") or [] if isinstance(t, dict)]
    for n, t in enumerate(steps[:MAX_STEPS], 1):
        cards.append({"kind": "step", "n": n, "head": f"STEP {n}", "sub": " ".join(x for x in (str(t.get("time") or ""), str(t.get("source") or "")) if x),
                      "text": str(t.get("what") or "")})
    if len(steps) > MAX_STEPS:
        cards[-1]["sub"] = (cards[-1].get("sub") or "") + f" (and {len(steps) - MAX_STEPS} more steps in the timeline)"
    outcome = f.get("Outcome") or f.get("Impact")
    if outcome:
        cards.append({"kind": "outcome", "text": outcome})
    acc = {"kind": "accounts", "text": _list(who["users"], "accounts")} if who.get("users") else None
    return cards, acc


def drawing(issue: dict, width: float, height: float, font: str, bold: str) -> Drawing:
    cards, acc = chain(issue)
    d = Drawing(width, height)
    if not cards:
        d.add(String(0, height - 14, "No steps were recorded for this finding.", fontName=font, fontSize=10, fillColor=MUTED))
        return d
    sev = SEV.get((issue.get("severity") or "").lower(), "#c62828")
    nrows = -(-len(cards) // PER_ROW)
    per = -(-len(cards) // nrows)   # rows as even as they can be
    rows = [cards[i:i + per] for i in range(0, len(cards), per)]
    cw = (width - (per - 1) * GAP) / per
    acc_h = 0
    if acc:
        acc_h = 22 + 11 * len(_wrap(acc["text"], font, 8.5, width / 3 - 16)) + 10
    room = height - acc_h - (GAP + 8 if acc else 0) - (len(rows) - 1) * (GAP + 10)
    most = room / len(rows)
    for c in cards:   # each card its own largest size where its words stay whole and its text fits
        c["fs"] = next((f for f in (12, 11, 10, 9) if _need(c, cw, f, font, bold) <= most and _words_fit(c, cw, f, font, bold)), 8)
    same = min(c["fs"] for c in cards)   # one size for the whole chain, so it reads evenly
    for c in cards:
        c["fs"] = same
    ch = min(most, max(max(_need(c, cw, same, font, bold) for c in cards) + 14, most * 0.55))
    used = len(rows) * ch + (len(rows) - 1) * (GAP + 10) + (acc_h + GAP + 8 if acc else 0)
    y = height - max(0.0, (height - used) / 3)   # a little air above when the chain is short
    top_y = y
    for ri, row in enumerate(rows):
        top = y
        for ci, c in enumerate(row):
            x = ci * (cw + GAP)
            _card(d, c, x, top - ch, cw, ch, font, bold, c["fs"], sev)
            if ci < len(row) - 1:
                _arrow(d, x + cw + 3, top - ch / 2, x + cw + GAP - 3, top - ch / 2, HexColor("#c0392b"))
        if ri < len(rows) - 1:   # the chain continues on the next row: down from the last card, back to the left
            xe = (len(row) - 1) * (cw + GAP) + cw / 2
            yb, yn = top - ch - 3, top - ch - GAP - 10 + 3
            mid = (yb + yn) / 2
            red = HexColor("#c0392b")
            for a, b in (((xe, yb), (xe, mid)), ((xe, mid), (cw / 2, mid))):
                d.add(Line(*a, *b, strokeColor=red, strokeWidth=1.6))
            _arrow(d, cw / 2, mid, cw / 2, yn, red)
        y = top - ch - GAP - 10
    if acc:
        tgt = next((i for i, c in enumerate(cards) if c["kind"] == "target"), None)
        aw = max(cw, width / 3)
        ax = 0 if tgt is None else min(tgt * (cw + GAP), width - aw)
        ay = max(y + 2 - acc_h, 0)
        _card(d, acc, ax, ay, aw, acc_h, font, bold, 8.5, sev)
        if tgt is not None and len(rows) == 1:   # tied to the targets card above it
            x0 = tgt * (cw + GAP) + cw / 2
            yy = ay + acc_h + 2
            while yy < top_y - ch - 4:
                d.add(Line(x0, yy, x0, min(yy + 4, top_y - ch - 4), strokeColor=HexColor("#8e5bd0"), strokeWidth=1))
                yy += 8
    return d


def _wrap(text: str, font: str, size: float, w: float) -> list[str]:
    """Lines that fit `w`; a word too long for a line (a policy name, a path) is broken across lines."""
    out = []
    for para in str(text or "").split("\n"):
        for line in simpleSplit(para, font, size, w) or [""]:
            while stringWidth(line, font, size) > w and len(line) > 1:
                cut = len(line)
                while cut > 1 and stringWidth(line[:cut], font, size) > w:
                    cut -= 1
                out.append(line[:cut])
                line = line[cut:]
            out.append(line)
    return out


def _words_fit(c: dict, w: float, fs: float, font: str, bold: str) -> bool:
    """Every word fits on a line at this size (an address or name is never split)."""
    f = bold if c["kind"] == "outcome" else font
    return all(stringWidth(word, f, fs) <= w - 16 for word in str(c["text"]).split() if len(word) <= 20)   # only a very long name may break


def _need(c: dict, w: float, fs: float, font: str, bold: str) -> float:
    """Height a card needs at font size fs."""
    sub = len(_wrap(c.get("sub") or "", font, 7.5, w - 16)[:2]) * 10 + (3 if c.get("sub") else 0)
    return 32 + sub + len(_wrap(c["text"], bold if c["kind"] == "outcome" else font, fs, w - 16)) * (fs + 2.5)


def _card(d, c: dict, x: float, y: float, w: float, h: float, font: str, bold: str, fs: float, sev: str) -> None:
    color, label = KIND[c["kind"]]
    if c["kind"] == "outcome":
        color = sev
    col = HexColor(color)
    d.add(Rect(x, y, w, h, rx=5, ry=5, fillColor=SOFT if c["kind"] != "outcome" else HexColor("#fff4f2"), strokeColor=LINE, strokeWidth=0.8))
    d.add(Rect(x, y + h - 20, w, 20, rx=5, ry=5, fillColor=col, strokeColor=col))
    d.add(Rect(x, y + h - 20, w, 8, fillColor=col, strokeColor=col))   # square off the band's lower corners
    head = c.get("head") or label
    d.add(String(x + 8, y + h - 14, _fit(head, bold, 8.5, w - 16), fontName=bold, fontSize=8.5, fillColor=white))
    ty = y + h - 32
    if c.get("sub"):
        for line in _wrap(c["sub"], font, 7.5, w - 16)[:2]:
            d.add(String(x + 8, ty, line, fontName=font, fontSize=7.5, fillColor=MUTED))
            ty -= 10
        ty -= 3
    lead = fs + 2.5
    lines = _wrap(c["text"], bold if c["kind"] == "outcome" else font, fs, w - 16)
    fit = max(int((ty - y - 6) / lead) + 1, 1)
    if len(lines) > fit:
        lines = lines[:fit]
        lines[-1] = _fit(lines[-1] + " ...", font, fs, w - 16)
    for line in lines:
        d.add(String(x + 8, ty, line, fontName=bold if c["kind"] == "outcome" else font, fontSize=fs, fillColor=INK))
        ty -= lead


def _fit(s: str, font: str, size: float, w: float) -> str:
    while s and stringWidth(s, font, size) > w:
        s = s[:-4] + "..." if len(s) > 4 else ""
    return s


def _arrow(d, x1: float, y1: float, x2: float, y2: float, color) -> None:
    d.add(Line(x1, y1, x2 - (6 if x2 > x1 else 0), y2 + (6 if y2 < y1 and x1 == x2 else 0), strokeColor=color, strokeWidth=1.6))
    if x1 == x2:   # pointing down
        d.add(Polygon([x2, y2, x2 - 4, y2 + 7, x2 + 4, y2 + 7], fillColor=color, strokeColor=color))
    else:
        d.add(Polygon([x2, y2, x2 - 7, y2 + 4, x2 - 7, y2 - 4], fillColor=color, strokeColor=color))
