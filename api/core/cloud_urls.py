"""The public addresses a cloud resource would answer on, worked out from its type, name and region alone (nothing is
fetched): where security should look to see whether it is really exposed, or how it could be abused. Types whose public
name the provider generates (load balancers, databases, CDNs) have none here; their provider's console shows it."""
from __future__ import annotations

import re

_DNS = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
_BUCKET = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_REGION = re.compile(r"^[a-z]{2}(-gov)?-[a-z]+-\d$")
_AZ_ACCOUNT = re.compile(r"^[a-z0-9]{3,24}$")


def _parts(name: str) -> list[str]:
    return [p for p in str(name or "").split("|") if p]


def _u(url: str, what: str, note: str) -> dict:
    return {"url": url, "what": what, "note": note}


def _aws(kind: str, name: str, region: str, arn: str) -> list[dict]:
    r = region if _REGION.match(region or "") else "us-east-1"
    if kind == "storagecontainer" and _BUCKET.match(name or "") and ".." not in name:
        out = []
        if "." not in name:   # a dotted name breaks the certificate on the virtual-host address
            out.append(_u(f"https://{name}.s3.amazonaws.com/", "Bucket address", "Lists the files if listing is public"))
        out.append(_u(f"https://s3.{r}.amazonaws.com/{name}/", "Bucket address (path style)", "Lists the files if listing is public"))
        out.append(_u(f"https://s3.{r}.amazonaws.com/{name}/index.html", "A typical website file",
                      "Readable if objects are public, even when listing is denied"))
        out.append(_u(f"http://{name}.s3-website-{r}.amazonaws.com/", "Static website address", "Answers only if website hosting is on"))
        return out
    if kind == "notificationtopic" and arn.startswith("arn:aws:sns:"):
        return [_u(f"https://sns.{r}.amazonaws.com/", "Notification service endpoint",
                   f"Not a web page: anyone the topic's policy allows can publish to or subscribe to {arn} here")]
    if kind == "messagequeue" and arn.startswith("arn:aws:sqs:"):
        acct = arn.split(":")[4] if arn.count(":") >= 5 else ""
        if acct.isdigit() and _DNS.match((name or "").lower().replace("_", "-").removesuffix(".fifo") or "x"):
            return [_u(f"https://sqs.{r}.amazonaws.com/{acct}/{name}", "Queue address",
                       "Anyone the queue's policy allows can read or send messages here")]
    return []


def _azure(kind: str, name: str) -> list[dict]:
    p = _parts(name)
    acct = (p[1] if len(p) >= 2 else p[0] if p else "").lower()
    if kind == "cognitiveservicesaccount" and _DNS.match(acct):
        out = [_u(f"https://{acct}.cognitiveservices.azure.com/", "AI service endpoint",
                  "Answers from the internet when public network access is on; abuse needs a key or token")]
        if len(p) >= 3 and p[2].lower() == "csopenai":
            out.insert(0, _u(f"https://{acct}.openai.azure.com/", "OpenAI endpoint",
                             "Answers from the internet when public network access is on; a leaked key runs up cost"))
        return out
    if kind in ("storageaccount", "storagecontainer") and _AZ_ACCOUNT.match(acct):
        cont = p[2].lower() if kind == "storagecontainer" and len(p) >= 3 and _DNS.match(p[2].lower()) else ""
        base = f"https://{acct}.blob.core.windows.net/"
        if cont:
            return [_u(f"{base}{cont}?restype=container&comp=list", "Container listing",
                       "Lists the files if the container allows anonymous access")]
        return [_u(base, "Storage account address", "Reachable from the internet when public network access is on")]
    return []


def public_urls(details: dict | None) -> list[dict]:
    """[{url, what, note}] for one cloud finding's resource; empty when its public name can't be known from the finding."""
    d = details or {}
    provider = str(d.get("provider") or "").lower()
    kind = str(d.get("resource_type") or "").lower()
    name, arn = str(d.get("resource") or ""), str(d.get("arn") or "")
    if provider == "aws":
        out = _aws(kind, name, str(d.get("region") or ""), arn)
    elif provider == "azure":
        out = _azure(kind, name)
    elif provider in ("gcp", "google") and kind == "storagecontainer" and _BUCKET.match(name):
        out = [_u(f"https://storage.googleapis.com/{name}/", "Bucket address", "Lists the files if the bucket is public")]
    else:
        out = []
    return [x for x in out if x["url"].startswith(("https://", "http://"))][:6]
