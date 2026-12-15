"""Software names, normalized: one title per product, whatever version, edition or architecture a scanner reports.

"Mozilla Firefox (x64 en-US) 128.0.3", "Firefox ESR 115" and "Mozilla Firefox 129" are all the title
"Mozilla Firefox"; the versions stay on each install. Vendors lose their company suffixes ("Microsoft Corporation"
is "Microsoft"). Each title is also classed as third-party or system (the operating system, its updates, runtimes
and distribution packages that come with it), so the inventory can show third-party software by default."""
from __future__ import annotations

import re

# Bump with every change to the rules below: the hourly maintenance job then regroups what's stored once
# (api/maintenance/renormalize_software.py), carrying review decisions and exceptions to the new titles
RULES_VERSION = 8

_SUFFIX = re.compile(r"[,\s]+(inc|incorporated|corp|corporation|co|company|llc|l\.l\.c|ltd|limited|gmbh|ag|s\.a|sa|bv|"
                     r"b\.v|plc|pty|srl|s\.r\.l|s\.r\.o|sro|spol|oy|ab|as|kk|nv|n\.v|pte|sas|spa|s\.p\.a|ltda|sl|s\.l|a\.s)\.?$", re.I)
_ALIASES = {"microsoft corporation": "Microsoft", "google llc": "Google", "google inc": "Google", "mozilla": "Mozilla",
            "the mozilla organization": "Mozilla", "adobe systems": "Adobe", "adobe systems incorporated": "Adobe",
            "oracle america": "Oracle", "oracle corporation": "Oracle", "vmware": "VMware", "vmware, inc.": "VMware",
            "apple": "Apple", "apple inc": "Apple", "cisco systems": "Cisco", "zoom video communications": "Zoom",
            "the apache software foundation": "Apache", "apache software foundation": "Apache",
            "hewlett-packard": "HP", "hewlett packard": "HP", "hewlett-packard development company": "HP",
            "hewlett packard enterprise": "HPE", "hp inc": "HP", "adobe inc": "Adobe", "citrix systems": "Citrix",
            "dell inc": "Dell", "dell technologies": "Dell", "lenovo group": "Lenovo",
            "shining light productions": "OpenSSL", "openssl win64 installer team": "OpenSSL"}   # the Windows OpenSSL builds
# Words that don't identify a vendor in a product name ("Reolink" does for "Shenzhen Reolink Technology")
_GENERIC = {"the", "software", "technology", "technologies", "systems", "solutions", "group", "international",
            "development", "computer", "corporation", "labs", "studio", "studios", "digital", "network", "networks",
            "foundation", "team", "project", "community"}
# A bracketed server name or install id some installers append ("[remotesupport.acme.example] [673DECE6]")
_BRACKET = re.compile(r"\s*\[[^\]]*(?:[a-z0-9-]+\.[a-z]{2,}|\b[0-9a-f]{8,}\b)[^\]]*\]", re.I)
_HOST = re.compile(r"\s+[a-z0-9-]+(?:\.[a-z0-9-]+){2,}\s*$", re.I)   # a server name some installers append
_ARCH = re.compile(r"\([^()]*\b(?:x64|x86|amd64|arm64|64-bit|32-bit|[a-z]{2}-[a-z]{2})\b[^()]*\)|"
                   r"\b(?:x64|x86|amd64|arm64|win64|win32|64-bit|32-bit|64 bit|32 bit)\b", re.I)
_EMPTY = re.compile(r"\(\s*\)|\[\s*\]|\s+-\s+[a-z]{2}-[a-z]{2}\s*$", re.I)
_VERSION = re.compile(r"\s*\(\s*v?\d+(?:[._]\d+)+[^()]*\)\s*$|(?:\s+|-|_)v?\d+(?:[._]\d+)+[a-z0-9.\-+_]*\s*$|(?:\s+)v?\d+\s*$|\s+(?:19|20)\d{2}\s*$", re.I)
# Editions and channels of the same product (Office Professional Plus and Office are one title)
_EDITION = re.compile(r"\s+(?:esr|lts|x64 edition|update(?: \d+)?|professional plus|professional|standard|enterprise|"
                      r"business|home and business|home and student|ultimate|community edition|community|premium|"
                      r"pro plus|stable|beta|insider|preview|release|light)\s*$", re.I)
_SPACE = re.compile(r"\s{2,}")

# System: what comes with the operating system rather than software someone chose to install
_SYSTEM_VENDORS = {"red hat", "canonical", "debian", "ubuntu", "centos", "suse", "opensuse", "fedora", "rocky",
                   "almalinux", "amazon linux", "oracle linux", "the centos project", "debian project", "gentoo",
                   "alpine", "freebsd"}
_SYSTEM_NAMES = re.compile(
    r"^(windows\b|microsoft windows\b|microsoft \.net|\.net (framework|runtime|desktop runtime)|microsoft visual c\+\+ .*"
    r"redistributable|visual c\+\+ .*redistributable|microsoft update health|update for |security update for |hotfix for |"
    r"kb\d{6,}|microsoft edge webview2 runtime|windows sdk|windows driver|microsoft vc\+\+|vcredist|"
    r"microsoft (directx|silverlight|xml parser|core xml|gdi\+)|microsoft policy platform|microsoft windows desktop runtime)",
    re.I)

# Windows' own app packages, named like "Microsoft.AAD.BrokerPlugin" or "MicrosoftWindows.Client.CBS"
_PACKAGE = re.compile(r"^(?:microsoft|microsoftwindows|windows|microsoftcorporationii|windowsapps|ms)\.[a-z0-9._-]+$", re.I)


# Linux packages: a scanner reports every installed package with the vendor "Linux" (Tanium's Linux endpoints too).
# The distribution's own packages carry its release tag in the version (1.2-3.el8_10, 2.4.0-1.amzn2023, 1.2-3ubuntu1,
# 1.2+deb12u1, 15.1-150500.3.1 on SUSE): those are the operating system. A vendor's package built for a distribution
# (falcon-sensor-7.1.el8) is third-party whatever its version says.
PACKAGES = "linux"
_DISTRO = re.compile(r"(?:^|[._\-+~:\d])(?:el\d+|amzn\d*|fc\d+|mga\d+|suse|sles?\d*|lp\d+|ubuntu|deb\d+u?\d*|debian|ph\d|"
                     r"oe\d+|mariner|cm\d|azl\d|module\+el)|-1[56]\d{2}00\.\d", re.I)   # ...-150400.3.49.1: a SUSE Linux Enterprise 15 build
_VENDOR_PKG = re.compile(
    r"^(?:falcon-sensor|mysql-community|jdk-|jre-|nginx-plus|google-chrome|microsoft-edge|mdatp|docker-ce|containerd\.io|zabbix|"
    r"splunk|qualys|cylance|tanium|r7|rapid7|mongodb-|percona-|elasticsearch|kibana|logstash|filebeat|metricbeat|auditbeat|grafana|"
    r"teleport|sentinel|ds_agent|trend|mcafee|trellix|sophos|nessus|cark|cyberark|rundeck|msodbcsql|mssql-|powershell|code$|teams|"
    r"zoom|slack|1password|gc-guest-agent|dcs-|datadog|newrelic|dynatrace|crowdstrike|forti|globalprotect|cisco|zscaler|"
    r"wazuh|osquery|nvidia-driver|cuda|pgdg|postgresql\d)", re.I)
_OS_PKG_NAMES = {"gpg-pubkey"}


# A distribution's name as the vendor ("Ubuntu", "libwrap0"): the same package another tool reports under "Linux",
# so both land on one "Linux <package>" title. Only a package name (no spaces): "Red Hat OpenShift" is a product.
_DISTROS = {"red hat", "canonical", "debian", "ubuntu", "centos", "suse", "opensuse", "fedora", "rocky", "almalinux",
            "amazon linux", "oracle linux", "the centos project", "debian project", "gentoo", "alpine"}
PACKAGE_VENDORS = sorted({PACKAGES, *_DISTROS})   # titles a name sent without its vendor never lands on
_PKG_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_~-]*(?::[a-z0-9_]*)?$")
_DEB_ARCH = re.compile(r":[a-z0-9_]*$")   # Debian's architecture qualifier ("libc6:amd64"), Tanium sends it


# A site someone installed from a browser (a web app or a shortcut) lists itself beside real programs. The browser
# registers it under its own install folder as the publisher ("Google\\Chrome"), which no program's vendor is.
_BROWSER_DIR = re.compile(r"^(?:google[\\/]chrome|microsoft[\\/]edge|bravesoftware[\\/]brave-browser)"
                          r"(?:[ -](?:beta|dev|sxs|canary|nightly))?$", re.I)
_LINK_NAME = re.compile(r"^(?:https?://|www\.)\S+$", re.I)   # a name that is an address
_LINK_PATH = re.compile(r"[\\/](?:chrome|edge|brave|chromium|vivaldi) apps(?:\.localized)?(?:[\\/]|$)|\.(?:url|website|webloc)$", re.I)


def browser_link(vendor_raw: str | None, product: str | None, install_path: str | None = None) -> bool:
    """A website installed or pinned from a browser, not software: never stored, whoever reports it."""
    return bool(_BROWSER_DIR.match(" ".join(str(vendor_raw or "").split()))
                or _LINK_NAME.match(str(product or "").strip())
                or _LINK_PATH.search(str(install_path or "").strip()))


def distro_package(vendor_raw: str | None, product: str | None) -> bool:
    name = (product or "").strip()   # a distribution names its packages in lowercase; "OpenShift" is a product
    return (vendor_raw or "").strip().lower() in _DISTROS and name == name.lower() and bool(_PKG_NAME.match(name))


def package_title(name: str) -> str:
    """"Linux <package>": the package name without its architecture or version, never cut inside the name
    ("gcc-13-x86-64-linux-gnu" stays whole), led by "Linux" even when the name says linux ("linux-image")."""
    n = _DEB_ARCH.sub("", name.strip())
    for _ in range(3):
        cut = _VERSION.sub("", n).strip("-_.")
        if cut == n or not cut:
            break
        n = cut
    return f"Linux {n}"[:200]


def os_package(vendor_raw: str | None, product: str | None, version: str | None) -> bool:
    """A Linux distribution's own package, so a system component rather than third-party software."""
    raw = (vendor_raw or "").strip().lower()
    if raw != PACKAGES and not distro_package(vendor_raw, product):
        return False
    name = (product or "").strip()
    if _VENDOR_PKG.match(name):
        return False
    # the distribution named itself as vendor; a "Linux" one is known by the release tag in its version
    return raw != PACKAGES or name.lower() in _OS_PKG_NAMES or bool(_DISTRO.search(version or ""))


def vendor(raw: str | None) -> str:
    v = " ".join(str(raw or "").replace("®", "").replace("™", "").split()).strip(" ,.")
    if not v or re.search(r"[\\/]", v):   # a registry or file path some installers leave as the publisher
        return ""
    low = v.lower()
    if low in _ALIASES:
        return _ALIASES[low]
    for _ in range(2):
        v = _SUFFIX.sub("", v).strip(" ,.")
    return _ALIASES.get(v.lower(), v)


def title(name: str | None, vendor_name: str = "") -> str:
    """The product name without version, edition, language or architecture, led by its vendor."""
    n = " ".join(str(name or "").replace("®", "").replace("™", "").split())
    for _ in range(3):
        before = n
        n = _EMPTY.sub(" ", _ARCH.sub(" ", _HOST.sub("", _BRACKET.sub("", n))))
        n = _SPACE.sub(" ", n).strip(" -_,")
        n = _VERSION.sub("", n).strip(" -_,")
        cut = _EDITION.sub("", n).strip(" -_,")
        own = set(re.findall(r"[a-z0-9+]+", cut.lower())) - set(re.findall(r"[a-z0-9+]+", vendor_name.lower()))
        # "Apps for enterprise" keeps its last word, and so does "Splunk Enterprise" (nothing but the vendor would be left)
        if not re.search(r"\b(for|and|of|the|with)$", cut, re.I) and (own or not vendor_name):
            n = cut
        if n == before:
            break
    if not n:
        return ""
    words = [w for w in re.findall(r"[a-z0-9+]+", vendor_name.lower()) if w not in _GENERIC and len(w) > 1]
    named = set(re.findall(r"[a-z0-9+]+", n.lower()))
    if words and not named & set(words) and not vendor_name.lower().startswith("the "):   # led by its vendor
        # unless the name already says who makes it (or the vendor is an organization: "The Document Foundation")
        n = f"{vendor_name} {n}"
    return n[:200]


def key(vendor_name: str, title_name: str) -> str:
    """The title alone: it already leads with its vendor (title()), so "SolarWinds Worldwide, LLC" and "SolarWinds"
    are one product, and a tool that sends no vendor (Tanium) lands on the same title when the name matches."""
    return title_name.lower()[:300]


def bare(vendor_name: str, title_name: str) -> str | None:
    """The title without the vendor that leads it ("Microsoft Teams" -> "teams"), how a tool that sends no vendor
    names it; None when the title doesn't lead with its vendor."""
    v, t = (vendor_name or "").lower(), title_name.lower()
    return t[len(v) + 1:] if v and t.startswith(v + " ") and len(t) > len(v) + 1 else None


def system(vendor_name: str, title_name: str, kind: str | None = None, cpe: str | None = None) -> bool:
    """The OS, its updates and runtimes, and distribution packages: not third-party software."""
    if (cpe or "").lower().startswith(("cpe:/o:", "cpe:2.3:o:")):
        return True
    if (kind or "").strip().lower() in ("os", "operating system", "package", "patch", "hotfix"):
        return True
    if vendor_name.lower() in _SYSTEM_VENDORS:
        return True
    bare = title_name[len(vendor_name):].strip() if vendor_name and title_name.lower().startswith(vendor_name.lower()) else title_name
    return bool(_SYSTEM_NAMES.match(title_name) or _SYSTEM_NAMES.match(bare) or _PACKAGE.match(title_name)
                or _PACKAGE.match(bare))


def normalize(vendor_raw: str | None, product: str | None, family: str | None = None, kind: str | None = None,
              cpe: str | None = None) -> dict | None:
    """{key, vendor, title, system} for one reported piece of software, or None when there's no usable name or it's
    a website installed from a browser."""
    if browser_link(vendor_raw, product):
        return None
    raw = (vendor_raw or "").strip().lower()
    name = (family or product or "").strip()
    tail = name[len(raw) + 1:].strip()
    if raw in PACKAGE_VENDORS and name.lower().startswith(raw + " ") and _PKG_NAME.match(tail) and (raw == PACKAGES or tail == tail.lower()):
        name = tail   # a stored title ("Ubuntu libwrap0") regrouped by its own name
    if (raw == PACKAGES or distro_package(vendor_raw, name)) and _PKG_NAME.match(name):
        t = package_title(name)
        own = raw != PACKAGES and not _VENDOR_PKG.match(name)   # a distribution's own package is the OS
        return {"key": key("Linux", t), "vendor": "Linux", "title": t,
                "system": own or system("Linux", t, kind, cpe)}
    v = vendor(vendor_raw)
    t = title(family or product, v) or title(product, v)
    if not t:
        return None
    return {"key": key(v, t), "vendor": v[:200], "title": t, "system": system(v, t, kind, cpe)}
