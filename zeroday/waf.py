"""WAF / CDN / reverse-proxy detection from headers, cookies and body."""

from __future__ import annotations

from .http_client import HttpClient

# (header name, value substring) -> label. Case-insensitive match on header name.
HEADER_WAF = {
    "cf-ray": "Cloudflare",
    "cf-cache-status": "Cloudflare",
    "cf-mitigated": "Cloudflare",
    "__cfduid": "Cloudflare (cookie)",
    "x-sucuri-id": "Sucuri",
    "x-iinfo": "Incapsula/Imperva",
    "x-cdn": "Imperva Incapsula",
    "x-waf-status": "Imperva WAF",
    "akamai-origin-hop": "Akamai",
    "x-akamai-transformed": "Akamai",
    "x-akamai-request-id": "Akamai",
    "x-amz-cf-id": "AWS CloudFront",
    "x-amz-request-id": "AWS",
    "server: awselb": "AWS ELB/ALB",
    "x-powered-by-plesk": "Plesk",
    "x-varnish": "Varnish cache",
    "via": None,
    "x-fw-hash": "F5 BigIP",
    "x-cnection": "Citrix NetScaler",
    "x-forwarded-proto": None,
    "x-forwarded-for": None,
    "bigipserver": "F5 BigIP (cookie)",
    "ts cookie": None,
}

BODY_WAF = {
    "cloudflare": "Cloudflare (challenge/error page)",
    "attention required! | cloudflare": "Cloudflare block page",
    "incapsula incident id": "Imperva Incapsula",
    "access denied | imperva": "Imperva Incapsula",
    "sucuri website firewall": "Sucuri",
    "www.sucuri.net": "Sucuri",
    "the requested url was rejected": "F5 BigIP ASM",
    "akamai": "Akamai",
}


def detect_waf(client: HttpClient) -> list[str]:
    resp = client.get(client.base_url + "/")
    if resp is None:
        return []
    found: list[str] = []
    headers = {k.lower(): v for k, v in resp.headers.items()}
    for name, label in HEADER_WAF.items():
        name_l = name.lower()
        if name_l in headers:
            if label:
                found.append(label)
            elif name_l == "via" and headers[name_l]:
                found.append(f"Proxy/Via: {headers[name_l]}")
    for cookie in resp.cookies:
        cl = cookie.name.lower()
        for name, label in HEADER_WAF.items():
            if name.endswith("cookie") and name.startswith(cl):
                found.append(label)
    lowered = resp.text.lower()
    for marker, label in BODY_WAF.items():
        if marker in lowered:
            found.append(label)
    # De-dupe, preserve order.
    return list(dict.fromkeys(found))
