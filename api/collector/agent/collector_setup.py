"""Interactive bits: enroll this box, approve destinations, and (optionally) type secrets here."""
import hmac
import os
import re
import shutil
import ssl
from urllib.parse import urlsplit

import collector_common as cc
import collector_core as core
import collector_crypto as crypto

QUESTIONS = {"ldap": "Ship LDAP / Active Directory data?", "rapid7_console": "Ship Rapid7 InsightVM console data?",
             "crowdstrike": "Ship CrowdStrike Falcon data?", "splunk": "Ship local Splunk data?",
             "fortimanager": "Ship FortiGate WAN links from FortiManager?"}
SCHEDULES = ("15", "30", "60", "120", "240", "360", "720", "1440")
SVC_GROUP = "octem-collector"
CTEM_CA = "ctem-ca.pem"   # CTEM's own certificate, trusted here after its fingerprint was confirmed


def _share_with_service(path):
    # Root writes it; the service user only needs to read it
    try:
        shutil.chown(path, group=SVC_GROUP)
    except (LookupError, PermissionError, OSError):
        pass


def _write_ca(path, pem):
    os.makedirs(os.path.dirname(path) or ".", mode=0o700, exist_ok=True)
    tmp = f"{path}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)   # a public certificate, no secret
    with os.fdopen(fd, "w") as fh:
        fh.write(pem)
    os.replace(tmp, path)


def _pin_ctem(url, out_dir):
    """Offer to trust the certificate CTEM presents once its fingerprint is confirmed; verification stays on."""
    parts = urlsplit(url)
    try:
        der = cc.peer_cert(parts.hostname, parts.port or 443)
    except Exception as e:
        cc.say(f"  couldn't read CTEM's certificate directly: {cc.short_error(e)}")
        return None
    cc.say("  A fresh open-ctem install uses a self-signed certificate. On the CTEM server, compare:")
    cc.say("    openssl x509 -in docker/certs/server.crt -noout -fingerprint -sha256")
    cc.say(f"  CTEM presented SHA-256 fingerprint: {cc.pretty_fp(cc.fingerprint(der))}")
    if not cc.yes_no("  Does that match? Trust this certificate for CTEM", False):
        return None
    path = os.path.join(out_dir, CTEM_CA)
    _write_ca(path, ssl.DER_cert_to_PEM_cert(der))
    return path


def _saved_ca(cafile, out_dir):
    """Where the trusted CTEM certificate lives after install (the installer moves it next to collector.json)."""
    if cafile and out_dir and os.path.abspath(cafile) == os.path.abspath(os.path.join(out_dir, CTEM_CA)):
        return os.path.join(core.CONF_DIR, CTEM_CA)
    return cafile


def _ctem(default_url, out_dir=None):
    cc.say("\n== CTEM server ==")
    cafile, pinned = None, None
    while True:
        url = cc.ask("CTEM URL", default=default_url or None,
                     validate=lambda v: None if core.URL_RE.match(v.rstrip("/")) else "use https://host[:port] with nothing after it").rstrip("/")
        default_url = url
        try:
            return url, cafile, core.test_ctem(url, cafile)
        except Exception as e:
            cc.say(f"  CTEM test failed: {core.explain(e)}")
            if pinned and cafile == pinned and cc.is_cert_error(e):   # trusted it, still no: wrong host name for it
                cc.say("  the trusted certificate didn't verify (does the URL's host name match it?)")
                os.remove(pinned)
                cafile = pinned = None
            elif cc.is_cert_error(e) and out_dir:
                pinned = _pin_ctem(url, out_dir)
                if pinned:
                    cafile = pinned
                    continue
            if cc.is_cert_error(e) and cc.yes_no("Point at a CA bundle file for CTEM?", True):
                path = cc.ask("CA bundle path (PEM)")
                cafile = path if os.path.isfile(path) else None
            elif not cc.yes_no("Try again?", True):
                raise SystemExit("cancelled") from None


def _describe_box(args):
    """Generic installer: no profile in CTEM yet, so the box says what it ships."""
    host = core.host_name().split(".")[0]
    name = args.name or cc.ask("Name for this shipper", default=re.sub(r"[^A-Za-z0-9._-]", "-", host)[:64] or "shipper",
                               validate=lambda v: None if re.fullmatch(r"[A-Za-z0-9._-]{1,64}", v) else "letters, digits, . _ - only")
    modules = {}
    for kind, question in QUESTIONS.items():
        if cc.yes_no(question, kind == "ldap"):
            modules[kind] = core.mod(kind).ask_settings()
    if not modules:
        raise SystemExit("nothing selected to ship")
    minutes = int(cc.ask(f"Ship every how many minutes? ({', '.join(SCHEDULES)})", default="60",
                         validate=lambda v: None if v in SCHEDULES else "pick one of the listed values"))
    return name, modules, minutes


def _sign_in_and_enroll(api, info, args, pub):
    if not info.get("password_login"):
        raise SystemExit("password sign-in is off on this CTEM. Download this shipper's installer from CTEM > Shippers instead.")
    cc.say("\n== CTEM admin sign-in (used once to enroll; never saved) ==")
    while True:
        user, password = cc.ask("CTEM username"), cc.ask_secret("CTEM password")
        try:
            check = api.call("POST", "/api/v1/collector/login-check", {"username": user, "password": password})
            cc.say("  ok: credentials accepted")
            break
        except Exception as e:
            cc.say(f"  sign-in failed: {core.explain(e)}")
            if not cc.yes_no("Try again?", True):
                raise SystemExit("cancelled") from None
    name, modules, minutes = _describe_box(args)
    totp = None
    if check.get("mfa"):
        totp = cc.ask("CTEM MFA code", validate=lambda v: None if re.fullmatch(r"\d{6,8}", v) else "digits only")
    return api.call("POST", "/api/v1/collector/enroll-login", {
        **core.hello(), "username": user, "password": password, "totp": totp, "name": name,
        "public_key": pub, "schedule_minutes": minutes, "modules": modules})


def setup(args):
    cc.say("open-ctem shipper setup\n" + "-" * 23)
    url, cafile, info = _ctem(args.url, args.out_dir)
    api = core.Ctem(url, cafile=cafile)
    cc.say("  generating this shipper's key pair (the private key never leaves this box)")
    priv, pub = crypto.new_identity()
    fp = crypto.fingerprint(pub)
    try:
        if args.code:
            res = api.call("POST", "/api/v1/collector/enroll", {**core.hello(), "code": args.code, "public_key": pub})
        else:
            res = _sign_in_and_enroll(api, info, args, pub)
    except SystemExit:
        raise
    except Exception as e:
        raise SystemExit(f"enrollment failed: {core.explain(e)}") from None
    if res.get("key_fp") != fp:
        raise SystemExit("CTEM reported a different key fingerprint than the one we sent; stopping")
    cfg = res["config"]
    out = args.out_dir
    core.write_json(os.path.join(out, "collector.json"), {
        "ctem_url": url, "ctem_ca_file": _saved_ca(cafile, out), "name": cfg["name"],
        "profile_id": cfg["profile_id"], "collector_id": res["collector_id"]}, 0o640)
    core.write_json(os.path.join(out, "identity.json"),
                    {"token": res["token"], "private_key": priv, "public_key": pub, "key_fp": fp}, 0o600)
    cc.say(f"\nEnrolled as shipper '{cfg['name']}'.")
    cc.say(f"  key fingerprint {cc.pretty_fp(fp)[:47]}...")
    cc.say("  CTEM > Shippers should show the same fingerprint. If it doesn't, stop and revoke.")
    approve(out)
    enter_secrets(out, only_missing=True)


def approve(conf_dir=core.CONF_DIR):
    """Destinations only change with a yes typed on this box. That's what keeps passwords home."""
    sh = core.Shipper(conf_dir)
    sh.checkin()
    changed = False
    for m in sh.modules():
        if sh.approved(m):
            continue
        kind, new = m["kind"], cc.dest_of(m["kind"], m["settings"])
        old = (sh.pins.get(kind) or {}).get("dest")
        label, what = core.mod(kind).LABEL, "scope" if kind == "netprobe" else "destination"
        cc.say(f"\n== {label}: {what} {'change' if old else 'to approve'} ==")
        if old:
            cc.say(f"  was: {cc.dest_text(kind, old)}")
        cc.say(f"  now: {cc.dest_text(kind, new)}")
        try:
            cc.check_dest(kind, m["settings"])
            resolved, pin = core.mod(kind).probe(m["settings"])
        except Exception as e:
            cc.say(f"  can't reach it securely: {cc.short_error(e)}. Leaving it unapproved.")
            continue
        if cc.yes_no(f"Approve this {what} for {label}?", True):
            sh.pins[kind] = {"digest": cc.dest_digest(kind, m["settings"]), "dest": new, "resolved": resolved, "pin": pin}
            changed = True
    if changed:
        path = os.path.join(conf_dir, "pins.json")
        core.write_json(path, sh.pins, 0o640)
        _share_with_service(path)
        sh.checkin()
    waiting = [_label(m["kind"]) for m in sh.modules() if not sh.approved(m)]
    cc.say(f"\nApproved: {', '.join(_label(k) for k in sh.pins) or 'none'}" + (f"; still waiting: {', '.join(waiting)}" if waiting else ""))
    return 0


def _label(kind):
    return core.mod(kind).LABEL if kind in core.MODULES else cc.dest_text(None, kind)


def _current_fingerprint(kind, s):
    fn = getattr(core.mod(kind), "current_fingerprint", None)
    return fn(s) if fn else cc.peer_fingerprint(s["host"], s["port"])


def repin(kind, conf_dir=core.CONF_DIR):
    """A pinned source's certificate changed: show the pinned and the new fingerprint, re-pin only on a typed yes."""
    sh = core.Shipper(conf_dir)
    sh.checkin()
    m = next((x for x in sh.modules() if x["kind"] == kind), None)
    if m is None:
        cc.say(f"{_label(kind)} isn't enabled for this shipper in CTEM; nothing to re-pin")
        return 1
    entry = sh.approved(m)
    if entry is None:
        cc.say(f"{_label(kind)}: its destination changed in CTEM; run 'open-ctem-collector approve' to review it first")
        return 1
    if not entry.get("pin"):
        cc.say(f"{_label(kind)}: its certificate is checked against this machine's CA store, not pinned; nothing to re-pin")
        return 1
    s = sh.settings_for(m)
    try:
        new = _current_fingerprint(kind, s)
    except Exception as e:
        cc.say(f"{_label(kind)}: couldn't read its certificate: {cc.short_error(e)}")
        return 1
    if hmac.compare_digest(new, str(entry["pin"])):
        cc.say(f"{_label(kind)}: the certificate still matches the pin; nothing to change")
        return 0
    cc.say(f"\n== {_label(kind)}: certificate changed ({cc.dest_text(kind, entry.get('dest'))}) ==")
    cc.say(f"  pinned: {cc.pretty_fp(str(entry['pin']))}")
    cc.say(f"  now:    {cc.pretty_fp(new)}")
    cc.say("  Check the new fingerprint on the server itself. A change nobody made can mean someone is in between.")
    if not cc.yes_no("Trust the new certificate and pin it", False):
        cc.say("Nothing changed; the source stays stopped until the certificates match.")
        return 1
    sh.pins[kind] = {**entry, "pin": new}
    path = os.path.join(conf_dir, "pins.json")
    core.write_json(path, sh.pins, 0o640)
    _share_with_service(path)
    cc.say(f"Re-pinned {_label(kind)}; the next run uses the new certificate.")
    return 0


def enter_secrets(conf_dir=core.CONF_DIR, only_missing=False):
    sh = core.Shipper(conf_dir)
    sh.checkin()
    have = {(s["kind"], s["field"]) for s in sh.cfg.get("secrets", [])}
    todo = [(m, f, label) for m in sh.modules() for f, label in core.mod(m["kind"]).SECRETS.items()
            if not (only_missing and (m["kind"], f) in have)]
    if not todo:
        cc.say("All source secrets are already set in CTEM.")
        return 0
    cc.say("\nSource passwords can be typed here or later in CTEM > Shippers. Either way they're sealed")
    cc.say("to this box's key, so CTEM stores them but can't read them.")
    if not cc.yes_no("Enter them here now?", True):
        return 0
    for m, field, label in todo:
        kind, s = m["kind"], sh.settings_for(m)
        while True:
            val = cc.ask_secret(label)
            if s is not None:
                try:
                    core.mod(kind).test(s, {field: val})
                    cc.say(f"  ok: {kind} accepted it")
                except Exception as e:
                    cc.say(f"  {kind} test failed: {cc.short_error(e)}")
                    if cc.yes_no("Try again?", True):
                        continue
                    if not cc.yes_no("Store it anyway?", False):
                        break
            env = crypto.seal(sh.ident["public_key"], sh.cfg["profile_id"], kind, field, val)
            sh.api.call("PUT", "/api/v1/collector/secrets", {"secrets": [{"kind": kind, "field": field, "envelope": env}]})
            cc.say(f"  sealed and stored in CTEM: {kind}.{field}")
            break
    return 0


def set_url(args, conf_dir=core.CONF_DIR):
    """Point this shipper at CTEM's new address, keeping its enrollment, key, approvals and secrets.

    Only switches when the new address is the same CTEM: it must answer as open-ctem over verified
    HTTPS, accept this shipper's own token, and hand back this shipper's own profile. A different
    CTEM install doesn't know the token, so that needs a fresh 'setup' there instead."""
    conf = core.load_conf(conf_dir)
    old = conf["ctem_url"]
    url = (args.url or cc.ask("New CTEM URL", validate=lambda v: None if core.URL_RE.match(v.rstrip("/"))
                              else "use https://host[:port] with nothing after it")).rstrip("/")
    if not core.URL_RE.match(url):
        raise SystemExit("CTEM URL must be https://host[:port] with nothing after it")
    cafile = conf.get("ctem_ca_file") if args.ca_file is None else (args.ca_file or None)
    if cafile and not os.path.isfile(cafile):
        raise SystemExit(f"CA bundle not found: {cafile}")
    if url == old and cafile == conf.get("ctem_ca_file"):
        cc.say(f"Already pointed at {url}; nothing to change.")
        return 0
    cc.say(f"  now: {old}\n  new: {url}")
    try:
        core.test_ctem(url, cafile)
    except Exception as e:
        raise SystemExit(f"new address failed: {core.explain(e)}") from None
    if not args.yes and not cc.yes_no("Check in there with this shipper's token to confirm it's the same CTEM?", True):
        raise SystemExit("cancelled")
    ident, pins = core.load_identity(conf_dir), core.load_pins(conf_dir)
    approved = {k: v["digest"] for k, v in pins.items() if v.get("digest")}
    try:
        cfg = core.Ctem(url, ident["token"], cafile).call(
            "POST", "/api/v1/collector/checkin", core.hello({"approved": approved, "errors": {}, "ran": False}))
    except cc.HttpError as e:
        if e.status in (401, 409):
            raise SystemExit("that CTEM doesn't know this shipper: it's a different CTEM install, or the shipper "
                             "was revoked. Nothing changed. To ship there instead, enroll with the installer from it.") from None
        raise SystemExit(f"check-in at the new address failed: {core.explain(e)}") from None
    except Exception as e:
        raise SystemExit(f"check-in at the new address failed: {core.explain(e)}") from None
    if not isinstance(cfg, dict) or cfg.get("profile_id") != conf.get("profile_id"):
        raise SystemExit("the new address answered with a different shipper profile; nothing changed")
    path = os.path.join(conf_dir, "collector.json")
    core.write_json(path, {**conf, "ctem_url": url, "ctem_ca_file": cafile}, 0o640)
    _share_with_service(path)
    cc.say(f"Switched to {url}. Enrollment, approvals and secrets are unchanged; the next run ships there.")
    return 0
