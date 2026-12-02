"""What a shipper's Rapid7 console source may send: assets, the vuln catalog, software and, from 1.9.0, findings."""
from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from pydantic import Field, StringConstraints

from api.collector.schemas import MAX_BATCH, R7Software, Short, _Batch, _Lax

VulnId = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256, pattern=r"^[A-Za-z0-9._:+-]+$")]
Host = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=253, pattern=r"^[^\x00-\x1f<>]+$")]
Severity = Literal["Critical", "Severe", "Moderate"]


class R7Os(_Lax):
    name: Short | None = None


class R7Tag(_Lax):
    type: Literal["custom", "location", "owner", "criticality"] = "custom"
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=256)]


class R7Asset(_Lax):
    hostName: Annotated[str, StringConstraints(strip_whitespace=True, max_length=253)] | None = None
    ip: Annotated[str, StringConstraints(strip_whitespace=True, max_length=45)] | None = None
    os: Short | R7Os | None = None
    tags: list[R7Tag] | None = Field(None, max_length=100)  # None: an older shipper, keep existing tags


class R7Score(_Lax):
    score: float | None = Field(None, ge=0, le=10)


class R7Cvss(_Lax):
    v2: R7Score | None = None
    v3: R7Score | None = None


class R7Desc(_Lax):
    text: Annotated[str, StringConstraints(max_length=20000)] | None = None


class R7Vuln(_Lax):
    id: Annotated[str, StringConstraints(max_length=256)] | None = None
    title: Annotated[str, StringConstraints(max_length=512)] | None = None
    cves: list[Annotated[str, StringConstraints(pattern=r"^CVE-\d{4}-\d{4,}$")]] = Field(default_factory=list, max_length=200)
    cvss: R7Cvss | None = None
    description: Annotated[str, StringConstraints(max_length=20000)] | R7Desc | None = None
    severity: Severity | None = None   # shipper 1.9.0+


class R7Finding(_Lax):
    """One vulnerability the console lists on a host now."""
    id: VulnId
    since: datetime | None = None                      # first found
    ports: list[int] = Field(default_factory=list, max_length=64)


class R7HostFindings(_Lax):
    """Everything the console lists on one host as of its latest scan (the whole list, so what's missing is fixed)."""
    asset_id: int = Field(ge=0, le=2**53)
    host: Host
    scanned_at: datetime | None = None                 # that scan; None: unknown, so nothing is closed for it
    findings: list[R7Finding] = Field(default_factory=list, max_length=5000)


class Rapid7Batch(_Batch):
    kind: Literal["rapid7_console"]
    assets: list[R7Asset] = Field(default_factory=list, max_length=MAX_BATCH)
    vulnerabilities: list[R7Vuln] = Field(default_factory=list, max_length=MAX_BATCH)
    software: list[R7Software] = Field(default_factory=list, max_length=MAX_BATCH)   # newer shippers
    host_findings: list[R7HostFindings] = Field(default_factory=list, max_length=200)   # 1.9.0+
    # 1.9.0+: this run's software covers only some hosts (those scanned since the last pass), listed here as they're
    # done, so CTEM drops uninstalled software on those hosts alone instead of everything the run didn't mention
    software_partial: bool = False
    software_hosts: list[Host] = Field(default_factory=list, max_length=MAX_BATCH)
