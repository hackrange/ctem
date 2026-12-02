"""Fillable PDF form fields as platypus flowables, so a report can be answered and saved in any PDF reader (Acrobat,
Edge, Chrome, Preview) and still prints with what was typed. Field names are fixed ASCII built by the caller;
nothing from the data is used as a name, and labels never go inside a field."""
from __future__ import annotations

import re

from reportlab.lib import colors
from reportlab.platypus import Flowable

BORDER = colors.HexColor("#9aa4b2")
FILL = colors.HexColor("#f7f9fc")
FONT = "Helvetica"   # form fields need one of the PDF standard fonts
_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_.]{0,60}$")


class Field(Flowable):
    """kind: 'text' (one line), 'area' (several lines, scrolls), 'check' or 'choice' (a dropdown of options)."""

    def __init__(self, kind: str, name: str, width: float, height: float = 16, tooltip: str = "", options=None, value: str = ""):
        super().__init__()
        if not _NAME.match(name):
            raise ValueError("bad field name")
        self.kind, self.name, self.w, self.h = kind, name, width, height
        self.tooltip, self.options, self.value = str(tooltip or "")[:200], list(options or []), str(value or "")[:200]

    def wrap(self, aw, ah):
        return self.w, self.h

    def draw(self):
        form = self.canv.acroForm
        common = {"name": self.name, "tooltip": self.tooltip or None, "x": 0, "y": 0, "relative": True,
                  "borderColor": BORDER, "fillColor": FILL, "borderWidth": 0.6}
        if self.kind == "check":
            form.checkbox(checked=False, buttonStyle="check", size=self.h, fieldFlags="", **common)
        elif self.kind == "choice":   # reportlab needs a starting value that is one of the options
            if self.value not in self.options:
                raise ValueError("choice value must be an option")
            form.choice(value=self.value, options=self.options, width=self.w, height=self.h, fieldFlags="combo",
                        fontName=FONT, fontSize=9, **common)
        else:
            area = self.kind == "area"
            form.textfield(value=self.value, width=self.w, height=self.h, fieldFlags="multiline" if area else "",
                           maxlen=4000 if area else 200, fontName=FONT, fontSize=9 if area else 10, **common)
