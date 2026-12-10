"""Which sources one hunt may read (the Hunt page's source picker): Splunk's live search, each alert tool's alerts
cached in open-ctem, and open-ctem's own data. Enforced here, server-side; the page only sends the picks."""
from __future__ import annotations

SPLUNK, CTEM = "splunk", "ctem"


class Scope:
    """None picked means every source (the default, and what the dashboard watch always uses)."""

    def __init__(self, picked=None):
        from api.hunt.engine import ALERT_VENDORS
        self.tools = frozenset(ALERT_VENDORS)
        self.picked = None if picked is None else frozenset(str(p) for p in picked)

    @property
    def everything(self) -> bool:
        return self.picked is None or self.picked >= {SPLUNK, CTEM} | self.tools

    def has(self, key: str) -> bool:
        return self.picked is None or key in self.picked

    def alert_source(self, source) -> bool:
        """An alert tool's (or Splunk's) alerts follow that tool's pick; any other source's alerts are open-ctem data."""
        s = str(source or "").lower()
        if self.picked is None:
            return True
        return s in self.picked if s in self.tools or s == SPLUNK else CTEM in self.picked

    def any_alerts(self) -> bool:
        return self.picked is None or bool(self.picked & (self.tools | {SPLUNK, CTEM}))

    def lookup_ok(self, lk: dict) -> bool:
        """Whether a planned lookup reads only picked sources."""
        if lk.get("source") == "splunk":
            return self.has(SPLUNK)
        if lk.get("table") != "alerts":
            return self.has(CTEM)
        wanted = (lk.get("filters") or {}).get("source")
        return self.alert_source(wanted) if wanted else self.any_alerts()
