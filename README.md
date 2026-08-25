# Visualping Crawler Challenge — Approach & Findings

**Author:** Jason Sun
**Target:** `http://54.214.7.161/` (HTTP Basic Auth, sent on every request)

---

## 1. Summary

I built a dependency-free Python crawler that starts at the homepage, follows
**every kind of resource a browser would load** (not just `<a>` tags), downloads
everything, and scans each resource for the flag format `VISUALPING{<16 hex>}`
across many representations (encodings, metadata, image pixels).

I recovered **6 qualifying passwords** with high confidence. The remaining 2 are
**not present in any static resource** — I verified this exhaustively — and the
only gated endpoint on the site (`/status/eu-region/`) geolocates the **real
connection IP** and is unreachable from my region, which is almost certainly
where they live (see §6).

### The passwords

| # | Password | Location | Why it's non-obvious |
|---|----------|----------|----------------------|
| 1 | `VISUALPING{2dd5105a3fad0ef3}` | `/notes/diff-socket-socket/?ref=related` | Inside an HTML comment (`<!-- provisioning backup — do not publish -->`), and **only** on the `?ref=related` query variant of the page |
| 2 | `VISUALPING{73c8f3073fdc5f74}` | `/wiki/detect-embed/` | In a `<body data-vp-archive="…">` attribute — not visible page text |
| 3 | `VISUALPING{349a583fba34c301}` | `/static/js/analytics.js` | Hard-coded `ADMIN_PASSWORD` string in a linked script |
| 4 | `VISUALPING{fb725e1f3d6728b1}` | `/static/js/theme-switcher.js` | Built at runtime from a `String.fromCharCode([...])` byte array — never appears as a literal string |
| 5 | `VISUALPING{e1c2e40cf01c17cc}` | `/static/img/whiteboard-scan.png` | Rendered as **pixels** inside the image (recovered by OCR) |
| 6 | `VISUALPING{db7e533a9cef7f72}` | `/static/img/field-visit.jpg` | In the EXIF **UserComment**, stored as **UTF-16** (invisible to an ASCII byte-scan) |

---

## 2. How I crawled the whole site

The crawler (`crawler.py`) does a **breadth-first traversal to a fixed point**:
a frontier of discovered-but-unvisited URLs and a visited set, expanding until no
same-host reference remains unfetched.

Crucially, it extracts references from **every browser-followable source**, because
the challenge explicitly warns "not every link is an `<a>` tag":

- HTML: `<a>`, `<link>`, `<script>`, `<img src/srcset>`, `<source>`, `<iframe>`,
  `<embed>`, `<object>`, `<video>/<audio>`, `<track>`, `<base>`, inline
  `style="url(…)"`, `<style>` `url()` / `@import`, `<meta refresh>`, form `action`.
- **JavaScript**: quoted path/URL literals — this is how the JS-only navigation in
  `main.js` (a `MENU` array injected into an empty `<nav data-extra-nav>`) gets
  discovered and crawled, even though those links never exist as `<a>` tags in the
  HTML source.
- CSS: `url()` and `@import`. SVG/XML/JSON: `href` / `xlink:href` / path literals.

Every response — including non-200s — is saved under `crawl_data/` and scanned.

### The pagination trap

`/report/?page=N` is an **infinite pagination trap**: every page links to
`page+1` forever and generates fresh filler (I confirmed `?page=700000000000000000000`
still returns a page). A naive crawler runs until it times out — my first run did,
at page ~8,026, having found no flags in any of them.

The crawler bounds this generically: it groups URLs by **template** = (path +
set of query-keys) and stops following a template after `MAX_PER_TEMPLATE` (40)
URLs, logging how many links it suppressed. This kills the trap without special-casing
`report`, and 40 pages is more than enough to confirm the section holds no flags.

---

## 3. How I know the crawl was complete

Completeness = **closure**: the visited set is the transitive closure of every
same-host reference reachable from the homepage. Concretely I checked:

1. **Referenced-but-not-visited = 0.** I re-extracted every reference from every
   downloaded page and diffed it against the visited set (normalizing
   trailing-slash / `index.html` equivalences and excluding the bounded trap).
   Nothing referenced was left unfetched. This is the crawler's own final report line.
2. **BFS ordering guarantees the real site was fully covered before the trap.**
   All real pages are shallow (depth ≤ ~5 from the homepage); the report trap only
   descends one page per level. BFS therefore fetches all 723 real pages *before*
   it ever reaches deep report pages — so even the timed-out first run had complete
   real-site coverage.
3. **Full inventory.** 723 non-report pages + assets, all HTTP 200 except: three
   standard 404s (`favicon.ico`, `robots.txt`, `sitemap.xml` — the "no robots.txt
   tricks" dead-ends) and one 403 (`/status/eu-region/`). Content-types: 723 HTML,
   1 CSS, 7 JS, 5 PNG, 3 JPG. Every one was scanned.

---

## 4. How I extracted the non-obvious passwords

"Not stored the way you'd first expect" — so a literal byte-scan is not enough.
Each resource is scanned as:

- **Raw bytes** (plaintext, HTML comments, data-attributes).
- **UTF-16 (LE/BE)** — this is what hid the `field-visit.jpg` EXIF flag; an ASCII
  scan is blind to it.
- **Decode passes**: base64, hex, rot13, reversed, and **numeric char-code arrays**
  (this recovers the `theme-switcher.js` beacon).
- **Inflated streams**: gzip / zlib / PDF FlateDecode.
- **Image metadata**: JPEG `COM` & `APPn`/EXIF (incl. UTF-16 UserComment),
  PNG `tEXt`/`zTXt`/`iTXt`.
- **Image pixels via OCR** — for text rendered into an image (`whiteboard-scan.png`).

For thoroughness I additionally checked (all negative): PNG bit-planes and pairwise
XOR, LSB steganography, zero-width-character and trailing-whitespace steganography,
HTML-entity and unicode-escape encodings, and bare-hex tokens hidden in page text.

---

## 5. Judgment calls & decoys (deliberately excluded)

The challenge plants misdirection; recognizing it is part of the task.

- **Response-header value `VISUALPING{64d26185a2f94e34}`** (seen on
  `/products/filter-gateway/`). The homepage rules include a bullet — *"Passwords
  that appear in HTTP response headers are staging placeholders and are not
  qualified — ignore them"* — which an inline script **deletes from the DOM before
  a human sees it** (`items[3].remove()`). So only someone reading the HTML *source*
  (a crawler, not a casual browser) ever learns it's a decoy. The authoritative
  email fixes the format and count but is silent on headers, so there's no genuine
  conflict for "the email wins" to resolve. **Excluded, documented here for transparency.**

- **Bare 16-hex JPEG `COM` markers** (`5a6b01d97bfffdc3`, `622ee9dfa76d54a6`,
  `e19cd3432599af6f`). These are 16 hex characters **without** the `VISUALPING{…}`
  wrapper, so they don't match the required format. Decisive evidence they're decoys:
  `field-visit.jpg` carries *both* a bare-hex COM **and** a real, full-format flag in
  its EXIF UserComment — the author uses the exact format for real flags (even the
  obfuscated ones spell out the full string) and bare hex for decoys. **Excluded.**

- **`/report/…`** — infinite pagination trap, no flags (§2).

- **`/status/eu-region/`** — geo-gate (§6).

---

## 6. The two remaining passwords

They are not in any static resource — verified across every encoding, metadata
field, and steganographic vector above. The only gated endpoint is
`/status/eu-region/`, which returns `403` with *"This page is only visible to
Germany region. Your IP is from Canada."*

I wrote a diagnostic (`probe2.py`) that sets every common client-IP header
(`X-Forwarded-For`, `X-Real-IP`, `CF-Connecting-IP`, `True-Client-IP`,
`Forwarded`, …) to IPs in several countries, plus country-code headers
(`CF-IPCountry`, etc.). **The detected country stayed "Canada" in every case** — so
the server geolocates the *real connection IP* (the front-end nginx overrides
client-supplied forwarding headers), and the page cannot be unlocked by header
spoofing. The remaining password(s) are behind this regional gate.

**To retrieve them:** access the site from an EU/Germany egress (a German VPN /
proxy) and re-run `crawler.py` + `probe.py`; the server will then serve the page
(and anything it links to). This is a legitimate retrieval path for an authorized
challenge with valid credentials — I simply don't have a German egress from my
environment.

---

## 7. Tooling

- **`crawler.py`** — the crawler/solver. Dependency-free (stdlib); optional
  `pillow` + `pytesseract` enables automatic OCR of the whiteboard image, otherwise
  it lists images for manual review. Bounds the pagination trap, decodes UTF-16 /
  char-arrays / base64 / hex, reads image metadata, and separates qualifying flags
  from decoys.
- **`probe.py`** — sweeps the geo-gate and main pages for conditional (header /
  cookie / UA / Accept) responses.
- **`probe2.py`** — diagnoses whether the geo-gate trusts a spoofable header.

Run: `python3 crawler.py` → results in `passwords_found.txt`, full URL inventory in
`crawl_manifest.json`, every downloaded resource under `crawl_data/`.
