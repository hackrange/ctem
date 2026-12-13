"""One place for what each connector and feed is called on screen, so nothing shows a raw slug like "rapid7_insightvm"."""
from __future__ import annotations

NAMES = {
    "qualys": "Qualys", "tenable": "Tenable", "rapid7": "Rapid7",
    "rapid7_insightvm": "Rapid7 InsightVM", "rapid7_appsec": "Rapid7 InsightAppSec", "rapid7_cloudsec": "Rapid7 InsightCloudSec",
    "rapid7_console": "Rapid7 InsightVM console",
    "horizon3": "Horizon3.ai NodeZero", "grip": "Grip Security", "crowdstrike": "CrowdStrike Falcon",
    "crowdstrike_spotlight": "CrowdStrike Spotlight", "sentinelone": "SentinelOne", "ldap": "LDAP / Active Directory",
    "guardicore": "Akamai Guardicore", "splunk": "Splunk", "msdefender": "Microsoft Defender for Endpoint",
    "defender": "Microsoft Defender", "cortex_xdr": "Cortex XDR", "paloalto_ngfw": "Palo Alto NGFW", "fortinet": "Fortinet",
    "tanium": "Tanium", "servicenow": "ServiceNow", "snyk": "Snyk", "github_advanced": "GitHub Advanced Security",
    "forgerepo": "Forgejo / Gitea", "github_code_review": "GitHub Code Review", "anthropic": "Anthropic Claude",
    "openai": "OpenAI", "custom_ai": "Custom AI (OpenAI-compatible)", "bedrock": "Amazon Bedrock", "gcr_ai": "GitHub Code Review AI", "zscaler": "Zscaler",
    "fairtprm": "FairTPRM", "netprobe": "Network discovery", "fortimanager": "FortiManager", "maxmind": "MaxMind GeoLite2 ASN", "shodan": "Shodan", "email": "Email", "aws": "AWS", "azure": "Azure",
    "oci": "Oracle Cloud OCI", "okta": "Okta", "persona": "Persona", "twilio": "Twilio", "manual": "Manual entry",
    "ups": "UPS", "fedex": "FedEx", "usps": "USPS", "dhl": "DHL",
}

# Add Integration menu: longer names that say what the connector brings in
MENU = {**NAMES, "email": "Email (SMTP or Microsoft 365)", "github_code_review": "GitHub Code Review (SAST and DAST)",
        "aws": "AWS (cloud exposure)", "azure": "Azure (cloud exposure)", "oci": "Oracle Cloud OCI (cloud exposure)",
        "okta": "Okta (identity provider, read only)", "persona": "Persona (identity verification)",
        "twilio": "Twilio (SMS for identity verification)", "tanium": "Tanium (endpoints, patches, vulnerabilities; read only)",
        "ups": "UPS (shipment tracking; read only)", "fedex": "FedEx (shipment tracking; read only)",
        "usps": "USPS (shipment tracking; read only)", "dhl": "DHL (shipment tracking; read only)",
        "maxmind": "MaxMind GeoLite2 ASN (ISP names for public addresses; free)",
        "shodan": "Shodan (what the internet sees on our public addresses; read only)"}

# never added by hand: the legacy "ai" slug and the shipper's own network discovery
HIDDEN = {"ai", "netprobe", "fortimanager"}   # FortiManager: a shipper source (Settings > Shippers)


def name(slug: str | None) -> str:
    s = (slug or "").strip()
    return NAMES.get(s) or NAMES.get(s.lower()) or s.replace("_", " ").title()
