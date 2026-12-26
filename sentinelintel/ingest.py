from datetime import datetime, timezone
import httpx
from .config import HTTP_TIMEOUT, USER_AGENT, URLHAUS_AUTH_KEY
from .db import add_indicator
from .models import Indicator
from .normalize import normalise
from .samples import sample_indicators
CISA_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
def save(c, items):
    n=0
    for item in items:
        add_indicator(c,item); n+=1
    c.commit()
    return n
def ingest_samples(c):
    return save(c,sample_indicators())
def ingest_cisa(c):
    with httpx.Client(timeout=HTTP_TIMEOUT,headers={"User-Agent":USER_AGENT}) as client:
        r=client.get(CISA_URL); r.raise_for_status(); payload=r.json()
    stamp=datetime.now(timezone.utc).isoformat(); items=[]
    for row in payload.get("vulnerabilities",[]):
        try: value,kind=normalise(row.get("cveID",""))
        except ValueError: continue
        items.append(Indicator(value,kind,"CISA KEV",CISA_URL,stamp,row.get("shortDescription",""),"vulnerability;kev",value))
    return save(c,items)
def ingest_urlhaus(c):
    headers = {"User-Agent": USER_AGENT}

    if URLHAUS_AUTH_KEY:
        headers["Auth-Key"] = URLHAUS_AUTH_KEY

    with httpx.Client(
        timeout=HTTP_TIMEOUT,
        headers=headers
    ) as client:
        r = client.get(URLHAUS_URL)
        r.raise_for_status()
        payload = r.json()

    stamp = datetime.now(timezone.utc).isoformat()
    items = []

    for row in payload.get("urls", []):
        try:
            value, kind = normalise(row.get("url", ""))
        except ValueError:
            continue

        items.append(
            Indicator(
                value,
                kind,
                "URLhaus",
                URLHAUS_URL,
                stamp,
                row.get("url_status") or "URLhaus URL metadata",
                "malware-url;urlhaus",
                row.get("threat", "")
            )
        )

    return save(c, items)
