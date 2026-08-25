#!/usr/bin/env python3
"""
Conditional-response probe for the Visualping challenge.

Six of the eight flags live in static resources (found by crawler.py). The last
two are served only under specific request conditions -- the site advertises one
such page: /status/eu-region/ returns 403 "only visible to Germany region".

This probe:
  1. Tries to unlock /status/eu-region/ with a matrix of geo-spoofing headers.
  2. Sweeps the homepage + each section index with alternate User-Agents,
     Accept types, Referer, X-Requested-With, and a cookie round-trip, in case
     another endpoint changes its BODY based on how you ask.
It reports any full-format VISUALPING{16 hex} flag found in a response BODY,
along with the exact request tweak that revealed it. (Header-only hits are
reported separately -- the site rules disqualify those.)

    python3 probe.py
"""
import base64, re
from urllib.request import Request, build_opener, HTTPCookieProcessor
from urllib.error import HTTPError, URLError
from http.cookiejar import CookieJar

BASE = "http://54.214.7.161/"
USER, PW = "jason.sun", "11ac3123896c22dffbca"
FLAG = re.compile(r"VISUALPING\{[0-9a-fA-F]{16}\}")
AUTH = "Basic " + base64.b64encode(f"{USER}:{PW}".encode()).decode()

def req(url, headers=None, jar=None):
    o = build_opener(*( [HTTPCookieProcessor(jar)] if jar is not None else [] ))
    h = {"Authorization": AUTH, "User-Agent": "probe/1.0"}
    if headers: h.update(headers)
    try:
        with o.open(Request(url, headers=h), timeout=15) as r:
            return r.status, dict(r.headers.items()), r.read().decode("utf-8","replace")
    except HTTPError as e:
        body=""
        try: body=e.read().decode("utf-8","replace")
        except Exception: pass
        return e.code, dict(e.headers.items()) if e.headers else {}, body
    except URLError as e:
        return None, {}, f"ERR {e.reason}"

def flags_in(text): return set(FLAG.findall(text))

# --- German IPs to try in forwarding headers ---
DE_IPS = ["53.1.2.3", "91.7.100.100", "217.0.0.1", "84.128.0.1", "46.5.0.1"]
GEO_HEADERS = []
for ip in DE_IPS:
    for k in ("X-Forwarded-For", "X-Real-IP", "True-Client-IP", "Client-IP",
              "X-Client-IP", "X-Originating-IP", "Forwarded"):
        GEO_HEADERS.append({k: (f"for={ip}" if k == "Forwarded" else ip)})
for k in ("CF-IPCountry", "X-Country", "X-Country-Code", "X-Geo-Country",
          "X-GeoIP-Country", "X-AppEngine-Country", "GeoIP-Country-Code"):
    GEO_HEADERS.append({k: "DE"})
GEO_HEADERS.append({"Accept-Language": "de-DE,de;q=0.9"})
GEO_HEADERS.append({"X-Forwarded-For": "53.1.2.3", "Accept-Language": "de-DE,de;q=0.9"})

print("="*70)
print("PART 1 — unlocking /status/eu-region/ (geo gate)")
print("="*70)
eu = BASE + "status/eu-region/"
base_status,_,base_body = req(eu)
print(f"baseline: HTTP {base_status}; body flags: {flags_in(base_body) or '-'}")
found_geo=False
for hd in GEO_HEADERS:
    st, hdrs, body = req(eu, hd)
    fl = flags_in(body)
    tag = ",".join(f"{k}={v}" for k,v in hd.items())
    if st != base_status or fl:
        print(f"  [{st}] {tag:<45} bodyflags={fl or '-'}")
    if fl:
        found_geo=True
        print(f"     *** FLAG(S): {fl}  via {tag}")
if not found_geo:
    print("  (no geo header unlocked it — try a different header/IP, or the")
    print("   check may use a real GeoIP DB on the true client IP.)")

print()
print("="*70)
print("PART 2 — conditional body changes on main pages")
print("="*70)
PAGES = ["", "docs/", "blog/", "products/", "help/", "notes/", "wiki/", "status/eu-region/"]
VARIANTS = {
    "googlebot": {"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"},
    "iphone":    {"User-Agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15"},
    "vp-bot":    {"User-Agent": "Visualping/1.0"},
    "curl":      {"User-Agent": "curl/8.4.0"},
    "accept-json": {"Accept": "application/json"},
    "accept-text": {"Accept": "text/plain"},
    "xhr":       {"X-Requested-With": "XMLHttpRequest"},
    "referer":   {"Referer": BASE},
    "de-lang":   {"Accept-Language": "de-DE,de;q=0.9"},
}
seen_cookies=set()
new_hits={}
for pg in PAGES:
    url = BASE + pg
    _, base_hdrs, base_body = req(url)
    base_flags = flags_in(base_body)
    sc = base_hdrs.get("Set-Cookie")
    if sc: seen_cookies.add(f"{pg or '/'} -> {sc}")
    for name, hd in VARIANTS.items():
        st, hdrs, body = req(url, hd)
        fl = flags_in(body) - base_flags
        if fl:
            for f in fl: new_hits.setdefault(f, set()).add(f"{pg or '/'} [{name}]")
    # cookie round-trip: grab a cookie, re-request with a jar
    jar = CookieJar()
    req(url, jar=jar)                    # populate jar
    st, hdrs, body = req(url, jar=jar)   # re-request carrying cookies
    fl = flags_in(body) - base_flags
    if fl:
        for f in fl: new_hits.setdefault(f, set()).add(f"{pg or '/'} [cookie-roundtrip]")

if seen_cookies:
    print("Set-Cookie headers observed:")
    for c in sorted(seen_cookies): print("   ", c)
else:
    print("No Set-Cookie headers observed.")
print()
if new_hits:
    print("NEW body flags from conditional requests:")
    for f, ws in sorted(new_hits.items()):
        print(f"   {f}")
        for w in sorted(ws): print(f"       via {w}")
else:
    print("No new body flags from the Part-2 variants.")
print("="*70)
