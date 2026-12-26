import ipaddress, re
from urllib.parse import urlsplit
HASHES = {"md5":32, "sha1":40, "sha256":64}
CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
DOMAIN = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)

def normalise(value: str):
    raw = (value or "").strip()
    if not raw:
        raise ValueError("indicator is empty")
    if CVE.fullmatch(raw):
        return raw.upper(), "cve"
    for kind, length in HASHES.items():
        if len(raw) == length and re.fullmatch(r"[a-fA-F0-9]+", raw):
            return raw.lower(), kind
    try:
        ip = ipaddress.ip_address(raw)
        return ip.compressed, "ipv4" if ip.version == 4 else "ipv6"
    except ValueError:
        pass
    if "://" in raw:
        u = urlsplit(raw)
        if u.scheme.lower() not in {"http","https"} or not u.hostname:
            raise ValueError("unsupported or malformed URL")
        host = u.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        port = f":{u.port}" if u.port else ""
        return f"{u.scheme.lower()}://{host}{port}{u.path or '/'}", "url"
    domain = raw.lower().rstrip(".")
    if not DOMAIN.fullmatch(domain):
        raise ValueError(f"unsupported indicator: {raw}")
    return domain, "domain"
