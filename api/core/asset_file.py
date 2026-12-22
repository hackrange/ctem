"""Read an inventory file (CSV or XLSX) into a header row and value rows, with hard limits so a hostile file can't
eat the server: size, rows, columns, cell length, and a stop after a long run of blank rows (spreadsheets often
carry a million formatted but empty ones). XLSX is read with defusedxml straight from the zip, no macros, no
formulas evaluated: a formula cell gives its cached value or nothing."""
from __future__ import annotations

import csv
import io
import re
import zipfile
from datetime import date, datetime, timedelta

from defusedxml.ElementTree import iterparse

MAX_BYTES = 64 * 1024 * 1024
MAX_ROWS = 200_000
MAX_COLS = 80
MAX_CELL = 1024
MAX_XML = 1024 * 1024 * 1024     # uncompressed sheet, at most (streamed; a long blank run or MAX_ROWS ends it early)
MAX_PARTS_XML = 128 * 1024 * 1024   # every other part (strings, styles, workbook) is read whole, so smaller
MAX_RATIO = 200                  # zip bomb: uncompressed / compressed
MAX_ROW_XML = 8 * 1024 * 1024    # one row of the sheet, at most (80 cells of 1,024 characters fit many times over)
BLANK_RUN = 2000                 # this many empty rows in a row means the data is over
_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
_REL = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"
_PKG = "{http://schemas.openxmlformats.org/package/2006/relationships}"
_COL = re.compile(r"^([A-Z]{1,3})")


class FileError(ValueError):
    pass


def _clean(v) -> str:
    s = "" if v is None else str(v)
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", s).strip()
    if s[:1] == "'" and s[1:2] in ("=", "+", "-", "@"):   # our own export's formula guard, read back
        s = s[1:]
    return s[:MAX_CELL]


def read(name: str, data: bytes) -> tuple[list[str], list[list[str]]]:
    if len(data) > MAX_BYTES:
        raise FileError("The file is over 64 MB.")
    if data[:4] == b"PK\x03\x04":
        rows = _xlsx(data)
    elif (name or "").lower().endswith((".xlsx", ".xlsm")):
        raise FileError("That isn't a readable XLSX file.")
    else:
        rows = _csv(data)
    rows = [r for r in rows if any(r)]
    if not rows:
        raise FileError("The file has no rows.")
    header, body = rows[0], rows[1:]
    if len(body) > MAX_ROWS:
        raise FileError(f"The file has more than {MAX_ROWS:,} rows.")
    return header, body


def _csv(data: bytes) -> list[list[str]]:
    for enc in ("utf-8-sig", "cp1252"):
        try:
            text = data.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        raise FileError("The file isn't text CSV.")
    if "\x00" in text[:4096]:
        raise FileError("The file isn't text CSV.")
    out = []
    try:
        for i, r in enumerate(csv.reader(io.StringIO(text, newline=""))):
            if i > MAX_ROWS + 1:
                raise FileError(f"The file has more than {MAX_ROWS:,} rows.")
            out.append([_clean(v) for v in r[:MAX_COLS]])
    except csv.Error as e:
        raise FileError("The CSV couldn't be read.") from e
    return out


def _col_index(ref: str) -> int:
    m = _COL.match(ref or "")
    if not m:
        return -1
    n = 0
    for ch in m.group(1):
        n = n * 26 + ord(ch) - 64
    return n - 1


def _member(z: zipfile.ZipFile, path: str, limit: int = MAX_PARTS_XML) -> zipfile.ZipInfo:
    try:
        info = z.getinfo(path)
    except KeyError as e:
        raise FileError("That isn't a readable XLSX file.") from e
    if info.file_size > limit or info.file_size > max(info.compress_size, 1) * MAX_RATIO:
        raise FileError("The XLSX file is too large once unpacked.")
    return info


def _first_sheet(z: zipfile.ZipFile) -> str:
    """The workbook's first sheet, through its relationship, never a path from the file used as is."""
    names = set(z.namelist())
    rid = None
    with z.open(_member(z, "xl/workbook.xml")) as f:
        for el in _each(f, _NS + "sheet"):
            rid = el.get(_REL)
            break
    target = None
    if rid and "xl/_rels/workbook.xml.rels" in names:
        with z.open(_member(z, "xl/_rels/workbook.xml.rels")) as f:
            for el in _each(f, _PKG + "Relationship"):
                if el.get("Id") == rid:
                    target = el.get("Target")
                    break
    path = "xl/" + target.lstrip("/").removeprefix("xl/") if target else "xl/worksheets/sheet1.xml"
    if not re.fullmatch(r"xl/worksheets/[A-Za-z0-9_]{1,40}\.xml", path) or path not in names:
        raise FileError("That isn't a readable XLSX file.")
    return path


def _shared(z: zipfile.ZipFile) -> list[str]:
    if "xl/sharedStrings.xml" not in z.namelist():
        return []
    out = []
    with z.open(_member(z, "xl/sharedStrings.xml")) as f:
        for el in _each(f, _NS + "si"):
            out.append(_clean("".join(t.text or "" for t in el.iter(_NS + "t"))))
            if len(out) > 2_000_000:
                raise FileError("The XLSX file has too many strings.")
    return out


def _date_styles(z: zipfile.ZipFile) -> set[int]:
    """Cell style indexes that show a number as a date, so warranty dates come out as dates."""
    if "xl/styles.xml" not in z.namelist():
        return set()
    builtin = {14, 15, 16, 17, 18, 19, 20, 21, 22, 45, 46, 47}
    custom, xfs = set(), []
    with z.open(_member(z, "xl/styles.xml")) as f:
        for el in _each(f, _NS + "numFmt"):
            code = (el.get("formatCode") or "").lower()
            if re.search(r"[dmy]", re.sub(r'"[^"]*"|\[[^]]*]', "", code)):
                custom.add(int(el.get("numFmtId") or -1))
    with z.open(_member(z, "xl/styles.xml")) as f:
        xfs = [int(el.get("numFmtId") or 0) for el in _each(f, _NS + "xf", within=_NS + "cellXfs")]
    return {i for i, fmt in enumerate(xfs) if fmt in builtin or fmt in custom}


def excel_date(serial: float) -> date | None:
    if not 1 <= serial < 2958466:
        return None
    return (datetime(1899, 12, 30) + timedelta(days=serial)).date()


def _xlsx(data: bytes) -> list[list[str]]:
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as e:
        raise FileError("That isn't a readable XLSX file.") from e
    with z:
        if any(i.flag_bits & 0x1 for i in z.infolist()):
            raise FileError("Encrypted workbooks can't be read; save it without a password.")
        out, blank = [], 0
        try:
            sheet, strings, dates = _first_sheet(z), _shared(z), _date_styles(z)
            with z.open(_member(z, sheet, MAX_XML)) as f:
                for el in _each(f, _NS + "row"):
                    row = _row(el, strings, dates)
                    if any(row):
                        out.append(row)
                        blank = 0
                        if len(out) > MAX_ROWS + 1:
                            raise FileError(f"The file has more than {MAX_ROWS:,} rows.")
                    else:
                        blank += 1
                        if out and blank >= BLANK_RUN:
                            break
        except FileError:
            raise
        except Exception as e:  # noqa: BLE001 -- defusedxml refusals and broken XML read as one answer
            raise FileError("That isn't a readable XLSX file.") from e
    return out


MAX_DEPTH = 32          # a sheet nests five deep
MAX_OPEN = 60_000       # elements begun since the last thing finished (a row of 16,384 cells and their values)


class _Metered:
    """A part as the parser reads it, refusing to go more than MAX_ROW_XML past the last thing finished. Checked
    on the read, since one endless cell value gives the parser nothing to hand back in between."""

    def __init__(self, f):
        self.f, self.pos, self.mark = f, 0, 0

    def read(self, n: int = -1) -> bytes:
        data = self.f.read(min(n, 65536) if n and n > 0 else 65536)
        self.pos += len(data)
        if self.pos - self.mark > MAX_ROW_XML:
            raise FileError("The XLSX file has a row or entry too large to read.")
        return data


def _each(f, tag: str, within: str | None = None):
    """Each finished <tag> of a part, with nothing else kept: whatever is done is dropped from the tree at once, and
    nothing unfinished may run past MAX_ROW_XML, MAX_OPEN elements or MAX_DEPTH levels. So the tree in memory stays
    small however the part is shaped (one row of millions of cells, tags nested without end, endless empty rows).
    within: only those somewhere under that tag."""
    src, stack, inside, begun = _Metered(f), [], 0, 0
    for ev, el in iterparse(src, events=("start", "end")):
        hit = el.tag == tag
        if ev == "start":
            stack.append(el)
            inside += hit
            begun += 1
            if len(stack) > MAX_DEPTH or begun > MAX_OPEN:
                raise FileError("The XLSX file has a row or entry too large to read.")
            continue
        stack.pop()
        if hit:
            inside -= 1
        if inside:
            continue   # part of one being read: it is handed over whole when it ends
        if hit and (within is None or any(e.tag == within for e in stack)):
            yield el
        el.clear()
        if stack:
            stack[-1].clear()   # the parent forgets its finished children
        src.mark, begun = src.pos, 0


def _row(el, strings: list[str], dates: set[int]) -> list[str]:
    cells: dict[int, str] = {}
    for c in el.iter(_NS + "c"):
        i = _col_index(c.get("r") or "")
        if i < 0:
            i = len(cells)
        if i >= MAX_COLS:
            continue
        t, v = c.get("t"), c.find(_NS + "v")
        raw = v.text if v is not None else None
        if t == "s":
            try:
                val = strings[int(raw)]
            except (TypeError, ValueError, IndexError):
                val = ""
        elif t == "inlineStr":
            val = "".join(x.text or "" for x in c.iter(_NS + "t"))
        elif t == "b":
            val = "TRUE" if raw == "1" else "FALSE"
        elif raw is not None and int(c.get("s") or 0) in dates:
            try:
                d = excel_date(float(raw))
                val = d.isoformat() if d else raw
            except ValueError:
                val = raw
        else:
            val = raw or ""
        cells[i] = _clean(val)
    if not cells:
        return []
    return [cells.get(i, "") for i in range(max(cells) + 1)]
