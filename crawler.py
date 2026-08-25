#!/usr/bin/env python3
"""
Visualping crawler challenge — solver
=====================================

Crawls every resource reachable from the homepage of the target site and
extracts the eight hidden passwords of the form  VISUALPING{<16 hex>}.

Why this is more than "grep the HTML"
-------------------------------------
A real browser loads far more than <a> tags, and the challenge hides flags in
places a naive scan misses. This crawler therefore:

* Follows every browser-followable reference, not just anchors:
    <a>, <link>, <script>, <img src/srcset>, <source>, <iframe>, <embed>,
    <object>, <video>/<audio>, <track>, <base>, inline style url(), <style>
    url()/@import, <meta refresh>, form action, and URLs referenced from
    .css / .js / .svg / .json / manifests.  (This is how the JS-only nav in
    main.js — links that are NOT <a> tags in the HTML — still gets crawled.)

* Scans each resource for flags in many representations, because "passwords
  are not always stored the way you'd first expect":
    1. raw bytes                     (plaintext, HTML comments, data-attrs)
    2. HTTP response headers         (reported, but see "qualified" note below)
    3. light obfuscation transforms  (base64 / hex / rot13 / reversed)
    4. numeric char-code arrays      (e.g. [86,73,83,...] -> "VISUALPING{...}")
    5. inflated streams              (gzip / zlib / PDF FlateDecode)
    6. image metadata                (JPEG COM & APPn, PNG tEXt/zTXt/iTXt) —
                                      including bare 16-hex payloads
    7. image pixels via OCR          (optional: whiteboard-style rendered text)

* Handles the infinite-pagination TRAP at /report/?page=N by bounding how many
  URLs it will follow per "URL template" (same path + same query-key set), so a
  page that links page+1 forever can't starve the rest of the crawl.

"Qualified" passwords
---------------------
The site's own rules (a <li> in the homepage that inline JS deletes before a
human sees it) state: passwords that appear only in HTTP response headers are
staging placeholders and are NOT among the eight. This crawler reports such
header hits separately and excludes them from the qualified set.

Completeness
------------
The crawl is a breadth-first traversal run to a fixed point over all
same-host references (minus the bounded pagination trap). The report prints
the full URL inventory with status/type/size and, crucially, a
"referenced-but-not-visited" check: if that list is empty, every discoverable
page was fetched — that's the completeness argument.

Usage
-----
    python3 crawler.py
    # optional OCR of images (needs: pip install pillow pytesseract + tesseract)
    #   the crawler auto-detects these; without them it lists images to review.
"""

import base64
import binascii
import codecs
import gzip
import io
import json
import os
import re
import sys
import zlib
from collections import deque, defaultdict
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit, parse_qs
from urllib.request import (Request, HTTPPasswordMgrWithDefaultRealm,
                            HTTPBasicAuthHandler, build_opener)
from urllib.error import HTTPError, URLError

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
BASE_URL = "http://54.214.7.161/"
USERNAME = "jason.sun"
PASSWORD = "11ac3123896c22dffbca"

OUT_DIR = "crawl_data"
TIMEOUT = 15
MAX_PER_TEMPLATE = 40      # anti-trap: max URLs per (path, query-key-set)
MAX_TOTAL = 3000           # hard safety cap on total fetches

FLAG_RE = re.compile(rb"VISUALPING\{[0-9a-fA-F]{16}\}")
HEX16_RE = re.compile(rb"(?<![0-9a-fA-F])[0-9a-fA-F]{16}(?![0-9a-fA-F])")

# --------------------------------------------------------------------------- #
# HTTP (pre-emptive Basic auth on every request)
# --------------------------------------------------------------------------- #
def make_opener():
    mgr = HTTPPasswordMgrWithDefaultRealm()
    mgr.add_password(None, BASE_URL, USERNAME, PASSWORD)
    opener = build_opener(HTTPBasicAuthHandler(mgr))
    token = base64.b64encode(f"{USERNAME}:{PASSWORD}".encode()).decode()
    opener.addheaders = [
        ("Authorization", f"Basic {token}"),
        ("User-Agent", "visualping-challenge-crawler/2.0"),
        ("Accept", "*/*"),
        ("Accept-Encoding", "identity"),
    ]
    return opener

OPENER = make_opener()


class Fetched:
    __slots__ = ("url", "final_url", "status", "ctype", "headers", "body", "error")
    def __init__(self, url, final_url, status, ctype, headers, body, error=None):
        self.url, self.final_url, self.status = url, final_url, status
        self.ctype, self.headers, self.body, self.error = ctype, headers, body, error


def fetch(url):
    try:
        with OPENER.open(Request(url), timeout=TIMEOUT) as r:
            return Fetched(url, r.geturl(), r.status, r.headers.get_content_type(),
                           dict(r.headers.items()), r.read())
    except HTTPError as e:
        body = b""
        try: body = e.read()
        except Exception: pass
        hdrs = dict(e.headers.items()) if e.headers else {}
        return Fetched(url, url, e.code, hdrs.get("Content-Type", ""), hdrs, body, f"HTTP {e.code}")
    except URLError as e:
        return Fetched(url, url, None, "", {}, b"", f"URLError {e.reason}")
    except Exception as e:  # noqa
        return Fetched(url, url, None, "", {}, b"", f"{type(e).__name__}: {e}")


# --------------------------------------------------------------------------- #
# URL helpers
# --------------------------------------------------------------------------- #
BASE_HOST = urlsplit(BASE_URL).netloc

def normalize(url):
    if not url: return None
    url = url.strip()
    if url.startswith(("javascript:", "mailto:", "tel:", "data:", "#")): return None
    p = urlsplit(url)
    if p.scheme not in ("http", "https", ""): return None
    return urlunsplit(p._replace(fragment=""))

def same_host(url):
    return urlsplit(url).netloc == BASE_HOST

def template_key(url):
    """Group URLs that differ only in query VALUES (path + set of query keys)."""
    p = urlsplit(url)
    keys = frozenset(parse_qs(p.query).keys())
    return (p.path, keys)


# --------------------------------------------------------------------------- #
# Reference extraction
# --------------------------------------------------------------------------- #
class RefParser(HTMLParser):
    URL_ATTRS = {"href", "src", "data", "action", "poster",
                 "data-src", "data-href", "data-url", "data-background"}
    def __init__(self, base):
        super().__init__(convert_charrefs=True)
        self.base = base; self.refs = set(); self._in_style = False
    def _add(self, v):
        if v: self.refs.add(v)
    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        for a in self.URL_ATTRS:
            if a in d: self._add(d[a])
        for a in ("srcset", "data-srcset", "imagesrcset"):
            if d.get(a):
                for cand in d[a].split(","):
                    self._add(cand.strip().split(" ")[0])
        if d.get("style"): self.refs |= css_urls(d["style"])
        if tag == "base" and "href" in d: self.base = urljoin(self.base, d["href"])
        if tag == "meta" and d.get("http-equiv", "").lower() == "refresh":
            m = re.search(r"url=(.+)$", d.get("content", ""), re.I)
            if m: self._add(m.group(1).strip().strip("'\""))
        if tag == "style": self._in_style = True
    def handle_endtag(self, tag):
        if tag == "style": self._in_style = False
    def handle_data(self, data):
        if self._in_style: self.refs |= css_urls(data)

def css_urls(text):
    if isinstance(text, bytes): text = text.decode("utf-8", "replace")
    out = set()
    out |= set(re.findall(r"url\(\s*['\"]?([^'\")]+)['\"]?\s*\)", text, re.I))
    out |= set(re.findall(r"@import\s+['\"]([^'\"]+)['\"]", text, re.I))
    return out

def text_urls(text):
    if isinstance(text, bytes): text = text.decode("utf-8", "replace")
    out = set()
    for m in re.finditer(r"""['"`]([^'"`\s]+?\.[A-Za-z0-9]{1,6}(?:\?[^'"`\s]*)?)['"`]""", text):
        out.add(m.group(1))
    for m in re.finditer(r"""['"`]((?:https?:)?//[^'"`\s]+|/[^'"`\s]+)['"`]""", text):
        out.add(m.group(1))
    return out

def extract_refs(f):
    ct = (f.ctype or "").lower(); body = f.body or b""; base = f.final_url
    if "html" in ct or body[:512].lstrip().lower().startswith((b"<!doctype", b"<html")):
        p = RefParser(base)
        try: p.feed(body.decode("utf-8", "replace"))
        except Exception: pass
        base, raw = p.base, p.refs
    elif "css" in ct or base.endswith(".css"):
        raw = css_urls(body)
    elif "svg" in ct or base.endswith(".svg"):
        raw = set(re.findall(r"""(?:href|xlink:href)\s*=\s*['"]([^'"]+)['"]""",
                             body.decode("utf-8", "replace"))) | css_urls(body)
    elif ("javascript" in ct or "json" in ct or "xml" in ct
          or base.endswith((".js", ".json", ".webmanifest", ".xml"))):
        raw = text_urls(body)
    else:
        raw = set()
    out = set()
    for r in raw:
        u = normalize(urljoin(base, r))
        if u and same_host(u): out.add(u)
    return out


# --------------------------------------------------------------------------- #
# Flag scanning
# --------------------------------------------------------------------------- #
def record(results, flag, source, qualified=True, note=None):
    entry = results.setdefault(flag, {"sources": set(), "qualified": qualified, "notes": set()})
    entry["sources"].add(source)
    if note: entry["notes"].add(note)
    # a flag qualifies if ANY sighting is a qualifying one
    if qualified:
        entry["qualified"] = True

def scan_bytes(blob, source, results, qualified=True):
    if not blob: return
    for m in FLAG_RE.finditer(blob):
        record(results, m.group(0).decode("ascii"), source, qualified)
    # UTF-16 encoded flags (an ASCII scan misses these — e.g. EXIF UserComment)
    for enc in ("utf-16-le", "utf-16-be"):
        try:
            s = blob.decode(enc, "ignore").encode("latin1", "ignore")
            for m in FLAG_RE.finditer(s):
                record(results, m.group(0).decode("ascii"), source + "|" + enc, qualified)
        except Exception:
            pass

def decode_passes(blob, source, results):
    """base64 / hex / rot13 / reversed / numeric-char-array (utf-16 handled in scan_bytes)."""
    if not blob: return
    text = blob.decode("utf-8", "replace")
    scan_bytes(blob[::-1], source + "|reversed", results)
    try: scan_bytes(codecs.encode(text, "rot_13").encode(), source + "|rot13", results)
    except Exception: pass
    for m in re.finditer(rb"[A-Za-z0-9+/]{16,}={0,2}", blob):
        try:
            dec = base64.b64decode(m.group(0), validate=False)
            if b"VISUAL" in dec: scan_bytes(dec, source + "|base64", results)
        except Exception: pass
    for m in re.finditer(rb"(?:[0-9a-fA-F]{2}){16,}", blob):
        try:
            dec = binascii.unhexlify(m.group(0))
            if b"VISUAL" in dec: scan_bytes(dec, source + "|hex", results)
        except Exception: pass
    # numeric char-code arrays: [86, 73, 83, ...] -> ASCII
    for m in re.finditer(r"(?:\d{1,3}\s*,\s*){9,}\d{1,3}", text):
        nums = [int(x) for x in re.findall(r"\d{1,3}", m.group(0))]
        try:
            s = "".join(chr(n) for n in nums if 0 <= n < 256).encode()
            scan_bytes(s, source + "|charcodes", results)
        except Exception: pass

def inflate_passes(blob, source, results):
    for name, fn in (("gzip", gzip.decompress),
                     ("zlib", zlib.decompress),
                     ("raw-deflate", lambda b: zlib.decompress(b, -15))):
        try:
            dec = fn(blob)
            scan_bytes(dec, source + "|" + name, results)
            decode_passes(dec, source + "|" + name, results)
        except Exception: pass
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", blob, re.S):
        for fn in (zlib.decompress, lambda b: zlib.decompress(b, -15)):
            try:
                scan_bytes(fn(m.group(1)), source + "|pdf-stream", results); break
            except Exception: pass

def scan_image_metadata(f, results):
    """JPEG COM/APPn and PNG tEXt/zTXt/iTXt. Bare 16-hex in a comment counts."""
    body = f.body or b""; src = f.final_url
    if body[:3] == b"\xff\xd8\xff":                       # JPEG
        i = 2
        while i < len(body) - 1:
            if body[i] != 0xFF: i += 1; continue
            marker = body[i + 1]
            if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7: i += 2; continue
            if marker == 0xDA: break
            if i + 4 > len(body): break
            seglen = int.from_bytes(body[i + 2:i + 4], "big")
            seg = body[i + 4:i + 2 + seglen]
            if marker == 0xFE or 0xE0 <= marker <= 0xEF:   # COM or APPn
                tag = "JPEG-COM" if marker == 0xFE else f"JPEG-APP{marker-0xE0}"
                scan_bytes(seg, f"{src} :: {tag}", results)          # incl. UTF-16 (EXIF)
                if marker == 0xFE:                          # comment: bare 16-hex = NON-standard
                    for h in HEX16_RE.findall(seg):
                        record(results, f"VISUALPING{{{h.decode()}}}",
                               f"{src} :: {tag} (bare 16-hex)", qualified=False,
                               note="bare 16-hex in image comment — non-standard format, likely a decoy")
            i += 2 + seglen
    elif body[:8] == b"\x89PNG\r\n\x1a\n":                # PNG
        import struct
        off = 8
        while off + 8 <= len(body):
            ln = struct.unpack(">I", body[off:off + 4])[0]
            typ = body[off + 4:off + 8]; chunk = body[off + 8:off + 8 + ln]
            if typ in (b"tEXt", b"iTXt"):
                scan_bytes(chunk, f"{src} :: PNG-{typ.decode()}", results)
                for h in HEX16_RE.findall(chunk):
                    record(results, f"VISUALPING{{{h.decode()}}}", f"{src} :: PNG-{typ.decode()} (bare 16-hex)",
                           qualified=False, note="bare 16-hex in image metadata — non-standard format, likely a decoy")
            elif typ == b"zTXt":
                try:
                    kw, rest = chunk.split(b"\0", 1); dec = zlib.decompress(rest[1:])
                    scan_bytes(dec, f"{src} :: PNG-zTXt", results)
                    for h in HEX16_RE.findall(dec):
                        record(results, f"VISUALPING{{{h.decode()}}}", f"{src} :: PNG-zTXt (bare 16-hex)",
                               qualified=False, note="bare 16-hex in image metadata — non-standard format, likely a decoy")
                except Exception: pass
            off += 12 + ln

def ocr_image(f, results, review_list):
    """Optional: OCR rendered text in images (e.g. whiteboard-scan.png)."""
    try:
        from PIL import Image
        import pytesseract
    except Exception:
        review_list.append(f.final_url); return
    try:
        im = Image.open(io.BytesIO(f.body))
        if im.width < 200:                      # upscale tiny images for OCR
            im = im.resize((im.width * 6, im.height * 6), Image.LANCZOS)
        txt = pytesseract.image_to_string(im)
        found = False
        for m in FLAG_RE.finditer(txt.encode()):
            record(results, m.group(0).decode(), f"{f.final_url} :: OCR"); found = True
        if not found: review_list.append(f.final_url)
    except Exception:
        review_list.append(f.final_url)

def scan_resource(f, results, review_list):
    body = f.body or b""
    hdr = ("\n".join(f"{k}: {v}" for k, v in f.headers.items())).encode()
    scan_bytes(hdr, f"{f.final_url} :: response-header", results, qualified=False)
    scan_bytes(body, f"{f.final_url} :: raw-body", results)
    decode_passes(body, f"{f.final_url} :: body", results)
    inflate_passes(body, f"{f.final_url} :: body", results)
    if (f.ctype or "").startswith("image/"):
        scan_image_metadata(f, results)
        ocr_image(f, results, review_list)


# --------------------------------------------------------------------------- #
# Save resources
# --------------------------------------------------------------------------- #
def save_resource(f):
    p = urlsplit(f.final_url); path = p.path
    if path.endswith("/") or path == "": path += "index.html"
    rel = path.lstrip("/")
    if p.query: rel += "__" + re.sub(r"[^A-Za-z0-9._-]", "_", p.query)
    dest = os.path.join(OUT_DIR, rel)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    try:
        with open(dest, "wb") as fh: fh.write(f.body or b"")
    except Exception as e:
        print(f"  ! save failed {dest}: {e}", file=sys.stderr)


# --------------------------------------------------------------------------- #
# Crawl (BFS to fixed point, with pagination-trap bounding)
# --------------------------------------------------------------------------- #
def crawl():
    os.makedirs(OUT_DIR, exist_ok=True)
    start = normalize(BASE_URL)
    frontier = deque([start])
    queued = {start}
    template_count = defaultdict(int)
    template_count[template_key(start)] += 1
    for extra in ("favicon.ico", "robots.txt", "sitemap.xml"):
        u = normalize(urljoin(start, extra))
        if u and u not in queued:
            queued.add(u); frontier.append(u); template_count[template_key(u)] += 1

    visited, results, manifest, review = {}, {}, [], []
    suppressed = defaultdict(int)

    while frontier and len(visited) < MAX_TOTAL:
        url = frontier.popleft()
        if url in visited: continue
        f = fetch(url); visited[url] = f
        status = f.status if f.status is not None else "ERR"
        size = len(f.body or b"")
        print(f"[{status}] {size:>7}  {(f.ctype or '-'):<26} {url}")
        manifest.append({"url": url, "final_url": f.final_url, "status": status,
                         "content_type": f.ctype, "bytes": size, "error": f.error or ""})
        if f.body: save_resource(f)
        scan_resource(f, results, review)

        if f.status == 200:
            for ref in extract_refs(f):
                if ref in queued: continue
                tk = template_key(ref)
                if template_count[tk] >= MAX_PER_TEMPLATE:
                    suppressed[tk] += 1        # trap: stop following this template
                    continue
                template_count[tk] += 1
                queued.add(ref); frontier.append(ref)

    return visited, results, manifest, review, suppressed, queued


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #
def completeness_check(visited, manifest):
    """referenced-but-not-visited over non-trap templates."""
    referenced = set()
    vurls = set(visited.keys())
    def variants(u):
        s = {u}
        if u.endswith("/"): s.add(u + "index.html")
        if u.endswith("/index.html"): s.add(u[:-len("index.html")])
        if not u.endswith("/") and "." not in u.rsplit("/", 1)[-1]:
            s.add(u + "/"); s.add(u + "/index.html")
        return s
    for u, f in visited.items():
        if f.status != 200: continue
        for r in extract_refs(f):
            referenced.add(r)
    missed = [u for u in referenced
              if not (variants(u) & vurls) and "/report/" not in u]
    return missed

def report(visited, results, manifest, review, suppressed):
    with open("crawl_manifest.json", "w") as fh:
        json.dump(manifest, fh, indent=2)

    qualified = sorted(k for k, v in results.items() if v["qualified"])
    header_only = sorted(k for k, v in results.items() if not v["qualified"])
    EXAMPLE = "VISUALPING{0000deadbeef0000}"
    qualified_real = [k for k in qualified if k != EXAMPLE]

    L = []
    L.append("=" * 72)
    L.append("CRAWL COMPLETE")
    L.append("=" * 72)
    ok = sum(1 for m in manifest if m["status"] == 200)
    L.append(f"URLs fetched : {len(manifest)}  ({ok} x 200 OK)")
    if suppressed:
        tot = sum(suppressed.values())
        L.append(f"Pagination-trap links suppressed: {tot} across "
                 f"{len(suppressed)} template(s) (cap {MAX_PER_TEMPLATE}/template):")
        for (path, keys), n in suppressed.items():
            L.append(f"    {path} ?{sorted(keys)}  -> +{n} more not followed (infinite)")
    missed = completeness_check(visited, manifest)
    L.append(f"Referenced-but-not-visited (excl. trap): {len(missed)}"
             + ("  <-- COMPLETE" if not missed else ""))
    for u in missed[:20]:
        L.append(f"    MISS {u}")

    L.append("")
    L.append(f"QUALIFIED PASSWORDS: {len(qualified_real)} "
             f"(target 8; excludes the {EXAMPLE} example)")
    L.append("-" * 72)
    for i, flag in enumerate(sorted(qualified_real), 1):
        L.append(f"{i}. {flag}")
        for s in sorted(results[flag]["sources"]):
            L.append(f"      via {s}")

    if header_only:
        L.append("")
        L.append("NON-QUALIFYING CANDIDATES (excluded — decoys / wrong format / header-only):")
        for flag in header_only:
            notes = "; ".join(sorted(results[flag]["notes"])) or "response header (site rule: header passwords are staging placeholders)"
            L.append(f"   {flag}   [{notes}]")
            for s in sorted(results[flag]["sources"]):
                L.append(f"      via {s}")

    if review:
        L.append("")
        L.append("IMAGES TO REVIEW BY EYE/OCR (no pytesseract installed, or no text found):")
        for u in sorted(set(review)):
            L.append(f"   {u}")
        L.append("   -> install `pillow` + `pytesseract` (and the tesseract binary)")
        L.append("      for automatic OCR, or open these in crawl_data/ and read them.")

    L.append("=" * 72)
    out = "\n".join(L)
    print("\n" + out)
    with open("passwords_found.txt", "w") as fh: fh.write(out + "\n")


if __name__ == "__main__":
    print(f"Crawling {BASE_URL} as {USERNAME} ...\n")
    visited, results, manifest, review, suppressed, queued = crawl()
    report(visited, results, manifest, review, suppressed)
