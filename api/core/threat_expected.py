"""Built-in verdicts for alerts that are routine on their own, so they leave Needs attention without anyone writing a
rule. They err toward a person: what can't be checked, or doesn't check out, stays in front of one.

  install    a shadow copy deletion (Inhibit System Recovery) that looks like software being installed or updated (the
             Windows Update or shadow copy service, an installer bundle, a driver installer: shape()) is judged on
             evidence (judge()). It needs no warning sign at all and two confirmations from different sources:
               Falcon        this exact file is common worldwide and in the fleet (its prevalence)
               CTEM          the same file raised this detection on other computers (a rollout)
               proxy logs    downloads from software update services in that window (the alert's investigation)
               Tanium        a patch was installed on the computer that day
             Warning signs: a shell, script host or shadow copy tool in the chain; a file Falcon rates rare; another
             kind of detection on the host that day; a destination in that window the proxy can't vouch for (unknown,
             uncategorized, risky or with a threat name); a Run key pointing at a user folder, a temp folder, a script
             host or a web address; a shell started from Explorer or a browser, or a file in the Startup folder. The
             window's downloads and endpoint events must have been checked (the investigation, run once in the
             background by api/core/tasks_expected.py); until they are, the alert stays.
  lone_scan  a low or medium port scan of a host, with no other kind of detection on that host that day from any tool;
             never one the host itself is doing (a scanner, or lateral movement).

Alert rules people write (api/core/alert_allow.py) and Threat Curated Rules still win over these."""
from __future__ import annotations

import re

VSS_TITLES = ("volumeshadowsnapshotdeleted",)
VSS_TECH = "T1490"
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe", "wmic.exe", "vssadmin.exe", "wbadmin.exe",
          "bcdedit.exe", "diskshadow.exe", "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe",
          "certutil.exe", "bitsadmin.exe", "msbuild.exe", "installutil.exe"}
# System tools that run other code: a copy renamed to look like an installer is still one (checked by the file's hash)
TOOLS = SHELLS | {"cmd.exe", "powershell.exe", "pwsh.exe", "msiexec.exe", "odbcconf.exe", "pcalua.exe", "mavinject.exe",
                  "regasm.exe", "regsvcs.exe", "cmstp.exe", "forfiles.exe", "conhost.exe", "hh.exe", "msdt.exe",
                  "presentationhost.exe", "infdefaultinstall.exe", "scriptrunner.exe", "curl.exe", "schtasks.exe",
                  "psexec.exe", "psexesvc.exe", "python.exe", "pythonw.exe", "node.exe", "wsl.exe", "bash.exe"}
# PowerShell's switches, which it accepts by any unique prefix and with -, / or a dash character: -e, -ec, -enc...,
# -nop..., -w(indowstyle) h(idden), -ex(ecutionpolicy), -ep, -command, -file
_SHELLISH = re.compile(r"(^|\s)[-/\u2013\u2014](e|ec|en[a-z]*|nop[a-z]*|windowsty[a-z]*|w\s+h[a-z]*|ex|exec[a-z]*|ep|"
                       r"command|file)(\s|$)|"
                       r"[\u2013\u2014]|\biex\b|"
                       r"frombase64|downloadstring|downloadfile|invoke-|\bjavascript:|vbscript:|\bhttps?://", re.I)
SHADOW_WORDS = ("vssadmin", "shadowcopy", "shadows", "shadowstorage", "win32_shadowcopy", "recoveryenabled")
SYSTEM_SID = "S-1-5-18"
SERVICES = r"c:\windows\system32\services.exe"
_UPDATE_SVC = re.compile(r"\s-s\s+(wuauserv|usosvc|bits|trustedinstaller)\s*$", re.I)
_GUID = r"\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}"
# Windows servicing: each image path anchored, the update service named on the command line, started by the service
# manager itself (its exact path), running as SYSTEM
_SVCHOST = re.compile(r"^c:\\windows\\(system32\\svchost\.exe|winsxs\\(amd64|x86|wow64)_microsoft-windows-services-svchost_"
                      r"31bf3856ad364e35_[0-9.]+_none_[0-9a-f]+\\svchost\.exe)$")
_VSSVC = re.compile(r"^c:\\windows\\(system32\\vssvc\.exe|winsxs\\temp\\pendingdeletes\\\$\$deletemevssvc\.exe[0-9a-f]*)$")
_TRUSTED_INSTALLER = re.compile(r"^c:\\windows\\servicing\\trustedinstaller\.exe$")
# Installers: anchored image paths. Only the driver store is out of reach of ordinary users; the others (an installer
# bundle's cache, a vendor's driver folder, the Windows temp folder) also need SYSTEM
_DEVICE_INSTALL = re.compile(r"^c:\\windows\\system32\\(drvinst|services|svchost)\.exe$")
_DRIVER_STORE = re.compile(r"^c:\\windows\\system32\\driverstore\\filerepository\\[^\\]+\\[^\\]+\.exe$")
_BUNDLE = re.compile(r"^c:\\programdata\\package cache\\" + _GUID + r"\\[^\\]+\.exe$")
_VENDOR_DRIVERS = re.compile(r"^c:\\programdata\\[^\\]+\\drivers\\[0-9a-f-]{36}\\([^\\]+\\)*[^\\]+\.exe$")
_TEMP_SETUP = re.compile(r"^c:\\windows\\temp\\" + _GUID + r"\\[^\\]*setup[^\\]*\.exe$")
_SCAN = re.compile(r"port\s?scan|portscan|recon:ec2/portprobe|port sweep|network scan", re.IGNORECASE)
_OUTBOUND = re.compile(r"outbound|is performing|is scanning|has been observed scanning|observed scanning|from this host|"
                       r"recon:ec2/portscan\b|port sweep|network scan|device scan", re.IGNORECASE)
# Only a scan the tool says is aimed at this host from elsewhere is routine; one it doesn't say the direction of stays
_INBOUND = re.compile(r"portprobe|port probe|is being (probed|scanned)|probed by|scanned by|inbound (port )?scan|"
                      r"scan(ned)? from (an? )?(external|internet|outside|remote)", re.IGNORECASE)


def _chain(detail: dict) -> list[dict]:
    return [p for p in (detail.get(k) for k in ("process", "parent", "grandparent")) if isinstance(p, dict)]


def _path(p: dict) -> str:
    """The image's real path, lower case, with the device form as a drive letter; never the command line."""
    s = str(p.get("filepath") or "").strip().strip('"').lower()
    s = re.sub(r"^\\device\\harddiskvolume\d+\\", r"c:\\", s)
    return "" if ".." in s or "/" in s else s


def _cmd(p: dict) -> str:
    return str(p.get("cmdline") or "").lower()


def _name(p: dict) -> str:
    return str(p.get("filename") or str(p.get("filepath") or "").replace("\\", "/").rsplit("/", 1)[-1]).lower()


def is_vss(alert: dict) -> bool:
    return (alert.get("title") or "").strip().lower() in VSS_TITLES or (alert.get("technique_id") or "").upper() == VSS_TECH


def shape(alert: dict, detail: dict) -> str | None:
    """What the process chain looks like, if it looks like an install or update at all; never a verdict on its own.
    Judged on each image's own path (the command line only names the update service), so arguments can't pose as
    a location."""
    if not is_vss(alert) or not detail:
        return None
    chain = _chain(detail)
    if not chain:
        return None
    if any(_name(p) in SHELLS for p in chain) or any(w in _cmd(p) for p in chain for w in SHADOW_WORDS) \
            or any(_SHELLISH.search(_cmd(p)) for p in chain):
        return None
    proc, parent = chain[0], (chain[1] if len(chain) > 1 else {})
    system = str((detail.get("user") or {}).get("sid") or "").upper() == SYSTEM_SID
    path, ppath = _path(proc), _path(parent)
    by_scm = ppath == SERVICES
    if system and by_scm and ((_SVCHOST.match(path) and _UPDATE_SVC.search(_cmd(proc))) or _VSSVC.match(path)
                              or _TRUSTED_INSTALLER.match(path)):
        return "Windows servicing (Windows Update or the shadow copy service) removing old restore points"
    paths = [_path(p) for p in chain]
    if system and any(_DRIVER_STORE.match(x) for x in paths) and any(_DEVICE_INSTALL.match(x) for x in paths):
        return "A driver's own installer removing old restore points"
    if system and (any((_BUNDLE.match(_path(p)) and "-burn." in _cmd(p)) for p in chain)
                   or any(_VENDOR_DRIVERS.match(x) for x in paths) or _TEMP_SETUP.match(path)):
        return "An installer removing old restore points"
    return None


_UPDATE_SITE = re.compile(r"(^|\.)(windowsupdate\.com|update\.microsoft\.com|delivery\.mp\.microsoft\.com|officecdn\.microsoft\.com|"
                          r"c2r\.ts\.cdn\.office\.net|officecdn-microsoft-com\.akamaized\.net|dl\.delivery\.mp\.microsoft\.com)$")
_UPDATE_CATEGORY = re.compile(r"software updates?", re.IGNORECASE)
_RISKY_CATEGORY = re.compile(r"unknown|uncategori|miscellaneous|newly (registered|observed)|suspicious|malicious|malware|phish|"
                             r"spyware|botnet|command and control|anonymi|proxy avoidance|parked|dynamic dns", re.IGNORECASE)


def _cats(row: dict) -> list[str]:
    c = row.get("category")
    return [str(x) for x in (c if isinstance(c, list) else [c]) if x]


def _prevalence(detail: dict) -> tuple[bool, str | None]:
    """(common everywhere, the warning when Falcon rates the file rare) from the alert's prevalence."""
    p = detail.get("prevalence") if isinstance(detail.get("prevalence"), dict) else {}
    g, loc = str(p.get("global") or "").lower(), str(p.get("local") or "").lower()
    if not g and not loc:
        return False, None
    if g == "common" and loc == "common":
        return True, None
    return False, f"Falcon doesn't rate this file common (worldwide: {g or 'not given'}, in your fleet: {loc or 'not given'})"


def _image_concerns(detail: dict, img: dict | None) -> list[str]:
    """What the fleet's endpoint events say about the file itself: the same file run under a system tool's name is a
    renamed tool, and a program on a drive other than the one Windows runs from isn't where installers live."""
    from api.hunt.alert_investigate import volume
    if not img or not img.get("checked"):
        return ["Not checked yet: whether this file is a renamed system tool, and which drive Windows runs from"]
    out = []
    proc = _name(detail.get("process") or {})
    tools = sorted(n for n in (img.get("tools") if "tools" in img else img.get("names")) or [] if n in TOOLS and n != proc)
    if img.get("complete") is False:
        out.append("This file ran under too many names to check them all")
    if tools:
        out.append(f"This same file also runs as {', '.join(tools[:3])}: a renamed system tool")
    sysvol = img.get("system_volume")
    vols = {volume(p.get("filepath")) for p in _chain(detail)} - {None}
    if not sysvol:
        out.append("Couldn't confirm which drive Windows runs from on this host")
    elif vols - {sysvol}:
        out.append("A program in the chain runs from a drive other than the one Windows runs from")
    return out


def judge(alert: dict, detail: dict, *, inv: dict | None = None, fleet_hosts: int = 0, patched_on=None,
          others: list[str] | None = None) -> dict:
    """{expected, reason, proofs, concerns} for an alert shape() recognizes; expected only with two confirmations from
    different sources and no concern. inv: the alert's stored investigation; fleet_hosts: other computers where the same
    file raised this detection; patched_on: the date Tanium last saw a patch installed; others: other detections on
    the host that day."""
    looks = shape(alert, detail)
    if not looks:
        return {"expected": False, "reason": None, "proofs": [], "concerns": []}
    proofs, concerns = [], []
    common, rare = _prevalence(detail)
    if common:
        proofs.append("Falcon: this exact file is common worldwide and in your fleet")
    if rare:
        concerns.append(rare)
    seen_elsewhere = fleet_hosts   # a rollout looks like this, and so does a worm: context, never a confirmation
    day = str(alert.get("detected_at") or "")[:10]
    if patched_on and day:
        from datetime import date
        try:
            if abs((date.fromisoformat(str(patched_on)[:10]) - date.fromisoformat(day)).days) <= 1:
                proofs.append("Tanium: a patch was installed on this computer that day")
        except ValueError:
            pass
    if others:
        concerns.append(f"Other detections on this host that day: {', '.join(sorted(set(others))[:3])}")
    concerns += _image_concerns(detail, (inv or {}).get("image") if inv and not inv.get("error") else None)
    if not inv or inv.get("status") == "running":
        concerns.append("Not checked yet: the downloads and endpoint events in that window")
    elif inv.get("error"):
        concerns.append("The downloads and endpoint events in that window couldn't be checked")
    else:
        if inv.get("telemetry") is None:
            concerns.append("The host's endpoint events couldn't be searched")
        for c in inv.get("checks") or []:
            if not c.get("found"):
                continue
            if c.get("key") in ("run_dialog", "browser", "startup"):
                concerns.append(c.get("label") or c["key"])
            elif c.get("key") == "run_key":   # older investigations put every Run key change here: judge each value
                from api.hunt.alert_investigate import routine_run_value
                # the value as saved; an older record only kept a cut-down line, which is never trusted as routine
                bad = [e for e in c.get("events") or [] if "value" not in e or not routine_run_value(e["value"])]
                if bad:
                    concerns.append(f"A Run key now starts something from an unusual place: {str(bad[0].get('file'))[-120:]}")
        web = [w for w in inv.get("web") or [] if isinstance(w, dict) and w.get("site")]
        unsure = [w for w in web if w.get("threat") or any(_RISKY_CATEGORY.search(c) for c in _cats(w))]
        for w in unsure[:3]:
            concerns.append(f"A destination the proxy can't vouch for in that window: {w['site']} "
                            f"({', '.join(_cats(w)) or 'no category'}, {w.get('count') or '?'} requests)")
        upd = [w["site"] for w in web if _UPDATE_SITE.search(str(w["site"]).lower()) or any(_UPDATE_CATEGORY.search(c) for c in _cats(w))]
        if upd:
            proofs.append(f"Proxy logs: downloads from software update services ({', '.join(upd[:3])})")
    sources = {p.split(":", 1)[0] for p in proofs}
    # Falcon's view of the exact file is required (an attacker's own program is rare), plus an independent witness that
    # an install really happened: the proxy saw update downloads, or Tanium saw a patch go on
    ok = not concerns and "Falcon" in sources and bool(sources & {"Proxy logs", "Tanium"})
    reason = f"{looks}, confirmed by {'; '.join(proofs)}" if ok else None
    if seen_elsewhere:
        proofs.append(f"(context) the same file raised this detection on {seen_elsewhere} other computers")
    return {"expected": ok, "reason": reason, "shape": looks, "proofs": proofs, "concerns": concerns}


def is_scan(alert: dict) -> bool:
    return bool(_SCAN.search(f"{alert.get('title') or ''} {alert.get('technique') or ''}"))


def lone_scan(alert: dict, others_that_day: list[dict]) -> str | None:
    """others_that_day: every other alert on the same host that day, from any tool."""
    if not is_scan(alert) or (alert.get("severity") or "") in ("high", "critical"):
        return None
    text = f"{alert.get('title') or ''} {alert.get('description') or ''}"
    if _OUTBOUND.search(text) or not _INBOUND.search(text):
        return None   # this host doing the scanning, or a direction the tool doesn't give: a scanner (a rule) or lateral movement
    if any(not is_scan(o) for o in others_that_day):
        return None
    return "A port scan of this host from elsewhere, with no other detection on it that day; on its own it is routine"


async def judgements(db, alerts: list[dict], every: list[dict]) -> dict:
    """{alert id: judge()} for the shadow copy alerts among alerts, with the evidence gathered once: each alert's
    detail and stored investigation, the other computers the same file hit (from every alert), Tanium's last patch
    date for the host and the other detections on it that day."""
    from api.core import alert_investigation as ai
    from api.core.device_match import host_key
    from api.models.device import Device
    from api.routes.threat import _detail
    from sqlalchemy import select
    vss = [a for a in alerts if is_vss(a) and a.get("has_detail")]
    if not vss:
        return {}
    details = {}
    for a in [x for x in every if is_vss(x) and x.get("has_detail")]:
        base = a["id"].partition("#")[0]
        if base not in details:
            details[base] = await _detail(db, base)
    by_hash: dict = {}
    for a in every:
        d = details.get(a["id"].partition("#")[0]) or {}
        h = (d.get("process") or {}).get("sha256") if is_vss(a) else None
        if h:
            by_hash.setdefault(h, set()).add((a.get("hostname") or "").strip().lower())
    keys = {host_key(a.get("hostname")) for a in vss if a.get("hostname")} - {None}
    patched = dict((await db.execute(select(Device.host_key, Device.patch_last_installed)
                                     .where(Device.host_key.in_(list(keys))))).all()) if keys else {}
    day_titles: dict = {}
    for a in every:
        k = ((a.get("hostname") or "").strip().lower(), (a.get("detected_at") or "")[:10])
        if not is_vss(a):
            day_titles.setdefault(k, []).append(a.get("title") or "another detection")
    out = {}
    for a in vss:
        d = details.get(a["id"].partition("#")[0]) or {}
        host = (a.get("hostname") or "").strip().lower()
        h = (d.get("process") or {}).get("sha256")
        out[a["id"]] = judge(a, d, inv=await ai.load(db, a["id"]), fleet_hosts=len(by_hash.get(h, set()) - {host}) if h else 0,
                             patched_on=patched.get(host_key(a.get("hostname"))),
                             others=day_titles.get((host, (a.get("detected_at") or "")[:10]), []))
    return out


async def expected_keys(db, rows: list[tuple[str, dict]], every_tool: bool = True, rated: dict | None = None) -> set[str]:
    """For callers holding stored rows ((key, raw alert)): the keys these checks settle as routine, so hunts skip them.
    every_tool: the rows hold every tool's alerts; a lone scan, and the other detections an install is checked
    against, are only judged when they do."""
    from api.core.threat_view import normalize
    alerts = [normalize(k, a) for k, a in rows if isinstance(a, dict)]
    for a in alerts:   # judged at the severity people see (a rule may have raised it); a critical one is never skipped
        a["severity"] = (rated or {}).get(a["id"]) or a.get("severity")
    on_host: dict = {}
    for a in alerts:
        on_host.setdefault(((a.get("hostname") or "").strip().lower(), (a.get("detected_at") or "")[:10]), []).append(a)
    out = set()
    from api.core import authorized_scanners as scan
    scanners = await scan.load(db)
    out |= {a["id"] for a in alerts if scanners and scan.verdict(a, scanners)[0]}   # never critical (verdict says so)
    if every_tool:
        crit = {a["id"] for a in alerts if a.get("severity") == "critical"}
        out |= {k for k, j in (await judgements(db, alerts, alerts)).items() if j["expected"] and k not in crit}
    for a in alerts:
        host, day = (a.get("hostname") or "").strip().lower(), (a.get("detected_at") or "")[:10]
        if every_tool and is_scan(a) and host and lone_scan(a, [o for o in on_host.get((host, day), []) if o["id"] != a["id"]]):
            out.add(a["id"])
    return out
