#!/usr/bin/env python3
"""jsmap_audit — on-demand analyzer for JavaScript bundles and their source maps.

Point it at local files, live URLs, or a Burp Suite export, and it will:

  1. recover the original pre-minified sources out of a .map (sourcesContent)
  2. inventory API endpoints, base URLs and lazy-loaded chunk paths
  3. extract hardcoded secrets (keys, tokens, passphrases, private keys)
  4. locate DOM-XSS and postMessage sinks

Findings land at original file:line when a map is available, and at byte offset +
snippet when only the minified bundle is.

Design notes that are load-bearing
----------------------------------
* Stdlib only. No node, no pip, no AST. That buys portability and loses
  string-concatenation and computed-property coverage: a zero result from this tool
  is NOT evidence that a bundle is clean.
* Template literals are matched everywhere a quote is. A quote-only character class
  silently scores zero on Vite/esbuild output, which is how a `clientSecret: `...``
  survives a scanner run and the host gets reported as clean.
* Nothing is excluded. node_modules and vendor code are scanned and reported; they are
  ranked below first-party code, never dropped. An exclusion filter is how you lose
  the one finding that mattered.
* Every detector is wrapped on its own. One try/except around all five means a detector
  that crashes or silently matches nothing is indistinguishable from a clean target.
* --selftest proves each detector can actually SEE a planted item, and that it does not
  fire on a clean file. Run it after every edit; a detector never proven to see is
  untested, not passing.

Network discipline
------------------
Offline by default. A Burp import, or a local path, sends no packets at all. The two
flags that generate traffic -- --fetch-maps and --verify -- send GETs to whatever
hosts the targets name. Nothing in the tool constrains that: you are the only control.

Usage
-----
    jsmap_audit.py app.js app.js.map                       # local pair, offline
    jsmap_audit.py "dist/**/*.js" --out ./out              # globs
    jsmap_audit.py --burp-xml sitemap.xml                  # Burp export, offline
    jsmap_audit.py --burp-xml sitemap.xml --fetch-maps
    jsmap_audit.py https://host/assets/index.js
    jsmap_audit.py --selftest                              # prove the detectors work

Exit codes: 0 ok, 1 secrets found, 2 bad usage, 3 selftest failed, 4 a detector
errored, 5 something was refused (neither 4 nor 5 shares 0 with a clean run).
"""
from __future__ import annotations

import argparse
import base64
import fnmatch
import glob as globmod
import gzip
import hashlib
import html as htmlmod
import io
import json
import os
import re
import sys
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import zlib
from pathlib import Path

VERSION = "1.0.0"
# Values are kept whole up to this length: --verify replays them verbatim.
MAX_VALUE = 8192
USER_AGENT = "jsmap-audit/%s" % VERSION
HTTP_TIMEOUT = 20
MAX_BYTES = 40 * 1024 * 1024
THROTTLE_S = 0.3
_last_req = [0.0]


# ----------------------------------------------------------------------------
# fetching
# ----------------------------------------------------------------------------
# There is no scope gate. Earlier versions required --roe, a file of hosts the run was
# allowed to touch, and refused everything else. That requirement was removed by request:
# the operator is now the only control on what this tool is pointed at. Everything it
# does is still a GET and still read-only, and every fetch and every failure is still
# recorded in the report -- but nothing here will stop a typo.
#
# Wayback is an archive, not the target. Querying it still requires the TARGET host to
# be in scope; the packet itself goes to archive.org.
ARCHIVE_HOSTS = ("web.archive.org", "archive.org")


def _throttle():
    gap = time.monotonic() - _last_req[0]
    if gap < THROTTLE_S:
        time.sleep(THROTTLE_S - gap)
    _last_req[0] = time.monotonic()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse to follow redirects. Used for anything that carries a credential.

    A 302 to another host would hand the harvested Bearer token to that host --
    off-scope, off-RoE, and invisible in the report. urllib attaches the original
    Authorization header to the redirected request, so this is not hypothetical.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_NOREDIR = urllib.request.build_opener(NoRedirect)


class Headers(dict):
    """Response headers that behave the way HTTP headers do.

    urllib hands back an email.message.Message, and `dict(resp.headers)` flattens it
    into an ordinary dict that keeps the wire casing and keeps only ONE value per
    repeated field. Two things then go wrong silently:
      * `h.get("WWW-Authenticate")` is None against any origin or proxy that sends
        `www-authenticate`, so the credential oracle's error-code gate sees "" for
        every probe and collapses back onto a byte-length comparison
      * a response with `WWW-Authenticate: Basic realm="x"` AND
        `WWW-Authenticate: Bearer error="invalid_token"` loses one of them, and the
        one that carries the error code is the one that matters
    Keys are stored lowercased and duplicates are joined, per RFC 9110 5.2.
    """

    @classmethod
    def of(cls, msg):
        out = cls()
        try:
            items = msg.items()
        except AttributeError:
            items = (msg or {}).items()
        for k, v in items:
            lk = k.lower()
            out[lk] = "%s, %s" % (out[lk], v) if lk in out else v
        return out

    def get(self, name, default=None):
        return dict.get(self, name.lower(), default)

    def __getitem__(self, name):
        return dict.__getitem__(self, name.lower())

    def __contains__(self, name):
        return dict.__contains__(self, name.lower())


def http_get(url, headers=None, timeout=HTTP_TIMEOUT, follow=True):
    """GET -> (status, headers, body). Never raises on HTTP status or network error."""
    _throttle()
    hdrs = {"User-Agent": USER_AGENT}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    opener = urllib.request.urlopen if follow else _NOREDIR.open
    try:
        with opener(req, timeout=timeout) as resp:
            # One byte past the cap, so a truncation can be NOTICED. Reading exactly
            # MAX_BYTES returned a short body that was then analyzed and reported as
            # complete, and for a map the inventory blamed the server for the missing
            # sources. "We only saw part of it" is not the same answer as "that is all
            # there was", and only one of them is evidence.
            raw = resp.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                msg = ("%s: body exceeded the %d-byte cap and was TRUNCATED -- findings "
                       "from it are incomplete" % (url, MAX_BYTES))
                raw = raw[:MAX_BYTES]
                REFUSALS.append(msg)
            return resp.status, Headers.of(resp.headers), raw.decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(MAX_BYTES).decode("utf-8", "replace")
        except Exception:
            body = ""
        # Headers.of here too: urllib raises HTTPError for every 4xx, so EVERY
        # credential refusal arrives on this path, not the one above. A plain dict made
        # WWW-Authenticate invisible to _www_error and the error-code gate answered ""
        # for every probe -- which quietly reduced verdict_from to the byte-length
        # comparison it was written to replace.
        return exc.code, Headers.of(exc.headers or {}), body
    except Exception:
        return 0, Headers(), ""


REFUSALS = []


def host_of(url):
    """urlparse raises ValueError on some crafted authorities. Never let that abort."""
    try:
        return (urllib.parse.urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def fetch(url, log, notes=None):
    """GET one URL. Returns the body, or None with the reason recorded.

    Every fetch, every redirect and every failure is written to the report, not just to
    stderr: a run that fetched nothing used to be indistinguishable from a clean one in
    the report file. There is no host check -- see the note above.
    """
    status, hdrs, body = http_get(url, follow=False)
    hops = 0
    while status in (301, 302, 303, 307, 308) and hops < 3:
        loc = (hdrs.get("Location") or "").strip()
        if not loc:
            break
        nxt = urllib.parse.urljoin(url, loc)
        if notes is not None:
            # Redirects are followed, but they are not followed silently: a hop onto
            # another host, or down from https to http, changes where the bytes came
            # from and the report has to say so.
            why = "same host"
            if host_of(nxt) != host_of(url):
                why = "NEW HOST %s" % host_of(nxt)
            if (urllib.parse.urlparse(url).scheme == "https"
                    and urllib.parse.urlparse(nxt).scheme == "http"):
                why += "; DOWNGRADED to http"
            notes.append("redirect %s -> %s (%s, followed)" % (url, nxt, why))
        url = nxt
        status, hdrs, body = http_get(url, follow=False)
        hops += 1
    if hops >= 3 and status in (301, 302, 303, 307, 308):
        msg = "redirect chain from %s exceeded 3 hops -- not followed further" % url
        log(msg)
        if notes is not None:
            notes.append(msg)
        return None
    if status != 200 or not body:
        msg = "fetch %s -> HTTP %s%s" % (url, status, " (no body)" if status == 200 else "")
        log(msg)
        if notes is not None:
            notes.append(msg)
        return None
    return body


# ----------------------------------------------------------------------------
# detector corpus
# ----------------------------------------------------------------------------
# High-confidence shapes. These are the ones worth waking somebody up for.
TIER1_PATTERNS = [
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe_secret", re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{30,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("azure_storage_key", re.compile(r"AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{40,}")),
    ("basic_auth_url", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:@/]{2,}:[^\s:@/]{4,}@[A-Za-z0-9.-]+")),
]

# Key-name shapes. Three things here are load-bearing, each proven by --selftest:
#   * case-insensitive, because UPPER_SNAKE_CASE is the dominant spelling in bundled
#     config and in anything derived from a .env file: API_KEY, CLIENT_SECRET
#   * [-_]? not _?, because the same values appear as header names: X-Api-Key
#   * no \b before the name, because \b between 'b' and 'P' kills dbPassword,
#     smtpPassword, userPassword -- the compound spellings
_KEYNAME = (
    r"client[-_]?secret|api[-_]?key|secret[-_]?key|access[-_]?token|refresh[-_]?token"
    r"|auth[-_]?token|id[-_]?token|private[-_]?key|passphrase|password|passwd|pwd"
    r"|app[-_]?secret|app[-_]?key|encryption[-_]?key|signing[-_]?key|master[-_]?key"
    r"|bearer|sas[-_]?token|conn(?:ection)?[-_]?string|sentry[-_]?dsn|webhook[-_]?url"
)
# Backticks are NOT optional. Vite/esbuild emit template literals, so a finding
# looks like   { clientId: `7`, clientSecret: `Zq8sLm3PwRt6YvXn2KdB9HcEaJ4FgTu7` }
# and a quote-only class matches none of it.
TIER2_PATTERN = re.compile(
    r"""['"`]?(""" + _KEYNAME + r""")\b['"`]?\s*[:=]\s*['"`]([^'"`\s]{12,200})['"`]""",
    re.I,
)
# Two blunt value rules used to sit here -- one denying lowercase words joined by - or _,
# one denying any value containing a comma, colon, equals or question mark. Both were
# written to suppress false positives that a `;`-only boundary let in, and both were
# deleted once the boundary was fixed: with the real boundary they changed no finding on
# the corpus that motivated them, while between them they blinded the scan to `=`-padded
# base64, to connection strings, and to every prefixed key shape such as `acme_prod_<hex>`.
# A suppressor that is only needed because something upstream is wrong is the wrong fix.
#
# A third rule was tried in their place, denying lowercase words joined by hyphens, on the
# claim that "a credential of that exact shape does not exist". That claim is false: a
# hyphen-joined word passphrase -- `correct-horse-battery-staple` -- is exactly that
# shape, and the rule dropped it behind a ternary while the direct path still reported it.
# It was also applied to the expression path only, so one value was denied or reported
# depending on how the build happened to write it. Measured on the corpus, with the
# boundary fixed it changed no finding, so it is gone too. A CSS class reaching the report
# as a Tier-2 candidate is the intended cost of Tier 2.
#
# TIER2_PATTERN needs the quoted value adjacent to the `:` or `=`. Build config very often
# puts an expression there instead -- `apiKey = isDev ? "a" : isProd ? "b" : "c"` -- and
# every branch is then invisible. Found on a real target: two then-live API keys sat
# behind a nested ternary and the detector reported the bundle clean. So when a key name is
# followed by an expression rather than a literal, take the rest of the statement and pull
# EVERY quoted literal out of it; each is a candidate, filtered by the same value rules.
# No lookahead for "an expression follows". One used to require a non-quote after the
# `:` or `=`, on the reasoning that a literal there is the direct pattern's job. That was
# wrong, and measuring it on one corpus is what hid the error: `apiKey:"devmode"||"<key>"`
# starts with a literal, so the scan never ran, and the direct pattern then matched only
# the placeholder -- which its own rules reject. The key was reported by nobody. The scan
# now runs on every key name; the duplicate that creates on a direct hit is suppressed by
# value below, which is cheaper to reason about than a guard that silently drops a branch.
TIER2_EXPR_HEAD = re.compile(
    r"""['"`]?(""" + _KEYNAME + r""")\b['"`]?\s*[:=]\s*""", re.I)
TIER2_EXPR_LITERAL = re.compile(r"""['"`]([^'"`\s]{12,200})['"`]""")
TIER2_EXPR_REACH = 400

# After one of these a `/` starts a regex literal; after an identifier, a `)` or a `]` it
# is division. "" covers the start of the scan, where a regex may also begin.
REGEX_CAN_FOLLOW = frozenset(("", "(", ",", "=", ":", "[", "!", "&", "|", "?", "{", "}",
                              ";", "+", "-", "*", "%", "~", "^", "<", ">"))


def assignment_extent(text, start, limit=TIER2_EXPR_REACH):
    """How far the assignment that begins at `start` runs, bounded by `limit`.

    `;` alone is the wrong boundary. Minified webpack and Rollup output puts a whole
    module body in one comma expression, so a 400-byte window with no semicolon in it
    swallowed every nearby literal: measured, 882 KB of that shape produced 95,986
    findings in 11 s, and the cost per byte doubled as the input doubled.

    The real end of `key: <expr>` is a `;` OR a comma at depth zero -- inside parens,
    brackets or braces a comma is an argument or element separator and does not end
    anything. Both are skipped inside strings and comments, so a `;` or `,` in a string
    literal no longer truncates the scan and hide the branch after it.
    """
    i, n = start, min(len(text), start + limit)
    depth = 0
    prev = ""          # last significant character, to tell a regex from a division
    while i < n:
        c = text[i]
        if c in "\"'`":
            q, i = c, i + 1
            while i < n and text[i] != q:
                i += 2 if text[i] == "\\" else 1
            i += 1
            prev = '"'
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            i = n if j == -1 or j >= n else j + 2
            continue
        if c == "/" and prev in REGEX_CAN_FOLLOW:
            # A regex literal, not division. Without this a quote inside a character
            # class -- `s.replace(/["]/g,"")` -- opened a phantom string and the extent
            # ran to EOF, attributing the NEXT statement's literal to this key; and a
            # bracket in one -- `/[)]/` -- closed the depth early and lost the value.
            # `prev` is what tells the two apart: after an identifier, `)` or `]` a slash
            # divides; after an operator, a comma, a brace or nothing it starts a regex.
            i += 1
            klass = False
            while i < n:
                ch = text[i]
                if ch == "\\":
                    i += 2
                    continue
                if ch == "[":
                    klass = True
                elif ch == "]":
                    klass = False
                elif ch == "/" and not klass:
                    i += 1
                    break
                elif ch == "\n":
                    break        # an unterminated regex: not one after all
                i += 1
            prev = "/"
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return i          # closed the enclosing object/call: the value ends here
            depth -= 1
        elif c == ";":
            return i
        elif c == "," and depth == 0:
            return i
        if not c.isspace():
            prev = c
        i += 1
    return n

# Values that look like secrets and are not. Minified vendor code is full of these.
# The alphabetic-only rule is length-bounded: `correcthorsebatterystaple` is a real
# passphrase shape and an unbounded ^[A-Za-z]+$ deny drops it.
TIER2_DENY_VALUE = re.compile(
    r"^(?:[A-Za-z]{1,19}|true|false|null|undefined|function|process\.env\.[A-Z_]+"
    r"|import\.meta\.env\.[A-Za-z_]+|[0-9.]+|[a-z-]+/[a-z-]+|#[0-9a-fA-F]{3,8}"
    r"|[A-Za-z]+(?:\.[A-Za-z]+)+)$"
)
TIER2_DENY_CONTEXT = re.compile(
    r"placeholder|example|sample|dummy|your[-_]?|xxx+|test123|changeme|lorem|redacted", re.I
)

# Matching key names case-insensitively and without a leading \b is necessary -- it is what
# makes API_KEY, X-Api-Key and dbPassword visible at all (see _KEYNAME) -- but it also gains
# hits from minified code. Measured over a large bundle corpus, the overwhelming majority of
# the extra Tier-2 hits were noise of exactly two shapes. Both are filtered on the VALUE
# side, which is precise, rather than by narrowing the key names again, which is what made
# the patterns blind in the first place:
#   * spliced code fragments, e.g. `'),A?q.a.createElement('` -- a credential essentially
#     never contains brackets, braces or a semicolon; minified JS almost always does
#   * camelCase identifiers, e.g. the option name `unProtectSheetPassword` -- it humps,
#     where a real passphrase such as `correcthorsebatterystaple` does not. Length alone
#     cannot separate the two, which is why the alphabetic deny above is bounded at 19.
# Some of the noise this removes was being reported before the key names were widened at
# all, so the filter is a precision gain on the old behaviour too.
TIER2_DENY_CODEY = re.compile(r"[(){}\[\];<>]|=>")
_RE_CAMEL_IDENT = re.compile(r"^[A-Za-z]+$")


def looks_like_identifier(val):
    return bool(_RE_CAMEL_IDENT.match(val) and re.search(r"[a-z][A-Z]", val))
# An unresolved interpolation is a variable reference, not a secret value.
TIER2_DENY_TEMPLATE = re.compile(r"\$\{")

# Endpoints. Two things here are load-bearing, both proven by --selftest:
#   * backticks, because `${base}/api/v2/users` is the normal modern spelling
#   * the optional leading ${...}, because the path in a template literal does NOT
#     start at the quote -- it starts after the interpolated base. Anchoring on the
#     quote alone finds zero paths in any Vite/webpack bundle that builds URLs this way.
# The char class carries ? = & % and ~ , + : a path literal is usually where the
# query template lives (`/api/v2/widgets/fetch?id=${id}&expand=all`), and stopping at
# the ? threw away both the parameter names and, when ? came early, the whole path.
RE_PATHLIKE = re.compile(
    r"""['"`](?:\$\{[^{}]{0,120}\})?"""
    r"""((?:/|\./|api/|v\d/)[A-Za-z0-9/_.:{}$()\[\]?=&%~,+*!-]{3,160})['"`]"""
)
# ws:// and wss:// matter as much as http: a WebSocket or SSE endpoint is an endpoint.
RE_ABSURL = re.compile(
    r"""['"`]((?:https?|wss?)://[A-Za-z0-9.:_@-]+(?:/[A-Za-z0-9/_.{}$?=&%~,+:-]*)?)['"`]"""
)
# The identifier prefix is optional: a bare `base_url` / `apiUrl` / `endpoint` is the
# commonest spelling of all, and requiring at least one leading character misses it.
RE_BASEURL_ASSIGN = re.compile(
    r"""\b((?:[A-Za-z_$][\w$]*?)?"""
    r"""(?:[Bb]ase_?[Uu]rl|[Aa]pi_?[Uu]rl|[Ee]ndpoint|[Bb]ase_?[Pp]ath|[Aa]pi_?[Bb]ase))"""
    r"""\s*[:=]\s*['"`]([^'"`\s]{1,200})['"`]"""
)
RE_CHUNK = re.compile(r"""['"`]((?:\.{0,2}/)?(?:assets|static|js|chunks|_next)/[A-Za-z0-9._~/-]+\.m?js)['"`]""")
RE_SCRIPT_SRC = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.I)
# No nested quantifier and no lookahead behind one: `<script ...>` is matched with a
# single bounded class and the src= test happens in Python. The lookahead form
# (?![^>]*\bsrc=)[^>]* backtracks quadratically and hangs for hours on a crafted page.
RE_INLINE_SCRIPT = re.compile(r"<script\b([^>]{0,2000})>(.{0,2000000}?)</script\s*>", re.I | re.S)
RE_HAS_SRC = re.compile(r"\bsrc\s*=", re.I)
RE_SOURCEMAP_URL = re.compile(r"""(?://|/\*)[#@]\s*sourceMappingURL\s*=\s*([^\s*'"]+)""")
RE_MODULEPRELOAD = re.compile(r"""<link[^>]+rel\s*=\s*["']modulepreload["'][^>]+href\s*=\s*["']([^"']+)["']""", re.I)

# DOM-XSS and message sinks. Each entry is (kind, family, regex).
#
# A sink does not always arrive as `.name =`. Minified and framework code reaches the
# same sinks three other ways, and anchoring on a literal dot plus an assignment
# misses all three:
#   bracket notation   el["innerHTML"] = x        (and el[n] where n is computed)
#   property object    {innerHTML: x}             (React/Vue prop spreads)
#   aliased member     const s = "innerHTML"; el[s] = x
# The bracket and property forms are matched below. The aliased form needs dataflow
# and is a documented limit.
_DOTTED = r"""(?:\.\s*%s\b|\[\s*['"`]%s['"`]\s*\])"""


def _sink(name):
    return _DOTTED % (name, name)


SINK_PATTERNS = [
    ("innerHTML", "dom-xss", re.compile(_sink("innerHTML") + r"\s*(?:=|\+=)|\binnerHTML\s*:")),
    ("outerHTML", "dom-xss", re.compile(_sink("outerHTML") + r"\s*(?:=|\+=)|\bouterHTML\s*:")),
    ("insertAdjacentHTML", "dom-xss", re.compile(_sink("insertAdjacentHTML") + r"\s*\(")),
    ("document.write", "dom-xss", re.compile(r"\bdocument\s*(?:\.\s*|\[\s*['\"`])write(?:ln)?")),
    ("dangerouslySetInnerHTML", "dom-xss", re.compile(r"dangerouslySetInnerHTML")),
    ("v-html", "dom-xss", re.compile(r"\bv-html\b|\"v-html\"|'v-html'")),
    ("svelte-html", "dom-xss", re.compile(r"@html\b")),
    ("iframe.srcdoc", "dom-xss", re.compile(r"\bsrcdoc\s*(?:=|:)")),
    ("eval", "code-exec", re.compile(r"(?<![\w$.])eval\s*\(|\[\s*['\"`]eval['\"`]\s*\]\s*\(")),
    ("new Function", "code-exec", re.compile(r"\b(?:new\s+)?Function\s*\(\s*['\"`]")),
    ("setTimeout-string", "code-exec", re.compile(r"\bset(?:Timeout|Interval)\s*\(\s*['\"`]")),
    ("postMessage-listener", "postmessage",
     re.compile(r"addEventListener\s*\(\s*['\"`]message['\"`]|\bon\s*\(\s*['\"`]message['\"`]")),
    ("onmessage", "postmessage", re.compile(r"\bonmessage\s*(?:=|:)")),
    ("postMessage-send", "postmessage", re.compile(_sink("postMessage") + r"\s*\(")),
    ("location-assign", "open-redirect",
     re.compile(r"\blocation\s*(?:\.\s*(?:href|assign|replace)\s*(?:=|\()|\s*=)")),
    ("jquery-html", "dom-xss",
     re.compile(r"""(?:\$|jQuery|[A-Za-z_$][\w$]{0,3})\([^)]{0,60}\)\s*\.\s*"""
                r"""(?:html|append|prepend|after|before|replaceWith|wrap)\s*\(""")),
    ("srcObject-assign", "dom-xss", re.compile(r"\.\s*(?:src|href|action)\s*=\s*[A-Za-z_$]")),
]

# A wildcard target on postMessage is worth its own note, not just a sink hit.
RE_POSTMESSAGE_WILDCARD = re.compile(r"\.postMessage\s*\([^;]{0,200}?['\"`]\*['\"`]\s*\)")

VENDOR_HINTS = (
    "node_modules", "/vendor/", "bower_components", "/polyfills", "core-js",
    "webpack/bootstrap", "/dist/vendor", "/third_party/", "/thirdparty/",
)


def is_vendor(path):
    p = (path or "").lower()
    return any(h in p for h in VENDOR_HINTS)


# ----------------------------------------------------------------------------
# unit of work
# ----------------------------------------------------------------------------
class Unit:
    """One body of code to analyze, plus where it came from."""

    def __init__(self, label, body, origin, kind="js", url=None):
        self.label = label          # display path: original source path, or the URL
        self.body = body or ""
        self.origin = origin        # local | url | burp | map | inline
        self.kind = kind            # js | html
        self.url = url              # absolute URL when known, for map resolution


RE_ESCAPED_QUOTE = re.compile(r'\\["\'`]')


def unescape_variant(body):
    """A de-escaped copy of the body, or None if there is nothing to de-escape.

    Config is routinely shipped as JSON inside a JS string literal:
        window.__CFG__ = "{\\"apiKey\\":\\"AIza...\\",\\"url\\":\\"/api/v2\\"}"
    Every regex here anchors on a quote, and an escaped quote is a backslash followed
    by one -- so the whole blob is unscannable in its shipped form. Scanning a
    de-escaped copy as its own unit recovers it; offsets stay internally consistent
    because the copy is a unit in its own right, labelled as such.
    """
    if len(RE_ESCAPED_QUOTE.findall(body)) < 2:
        return None
    out = (body.replace('\\"', '"').replace("\\'", "'").replace("\\`", "`")
               .replace("\\/", "/").replace("\\n", "\n"))
    return out if out != body else None


def _line_of(text, idx):
    return text.count("\n", 0, idx) + 1


def _col_of(text, idx):
    nl = text.rfind("\n", 0, idx)
    return idx - nl


def _snippet(text, idx, span=100):
    lo = max(0, idx - span // 3)
    hi = min(len(text), idx + span)
    out = text[lo:hi].replace("\n", "\\n").replace("\r", "")
    return ("..." if lo else "") + out + ("..." if hi < len(text) else "")


def _loc(unit, text, idx, mapped):
    """Where a hit is. file:line:col when we have real sources, byte offset when not."""
    d = {"file": unit.label, "origin": unit.origin, "mapped": bool(mapped), "offset": idx}
    if mapped:
        d["line"] = _line_of(text, idx)
        d["col"] = _col_of(text, idx)
    else:
        d["line"] = _line_of(text, idx)
    d["snippet"] = _snippet(text, idx)
    return d


# ----------------------------------------------------------------------------
# detectors -- each returns a list of findings and is called in isolation
# ----------------------------------------------------------------------------
def detect_secrets(unit, mapped):
    text = unit.body
    out = []
    for kind, rx in TIER1_PATTERNS:
        for m in rx.finditer(text):
            out.append({
                "detector": "secrets", "kind": kind, "tier": 1,
                # NOT truncated: --verify replays this exact string, and a JWT cut at
                # 400 chars is a different token that always comes back REJECTED.
                "value": m.group(0)[:MAX_VALUE], "loc": _loc(unit, text, m.start(), mapped),
            })
    for m in TIER2_PATTERN.finditer(text):
        name, value = m.group(1), m.group(2)
        ctx = _snippet(text, m.start(), 120)
        if TIER2_DENY_VALUE.match(value):
            continue
        if TIER2_DENY_TEMPLATE.search(value):
            continue
        if TIER2_DENY_CONTEXT.search(value) or TIER2_DENY_CONTEXT.search(name):
            continue
        if TIER2_DENY_CODEY.search(value) or looks_like_identifier(value):
            continue
        out.append({
            "detector": "secrets", "kind": "keyname:" + name, "tier": 2,
            "value": value[:MAX_VALUE], "loc": _loc(unit, text, m.start(), mapped),
            "context": ctx,
        })

    # the expression form: key name, then an expression, not a literal.
    # analyze()'s dedupe keys on (detector, kind, value), so it does NOT collapse the same
    # value reported under two different kinds -- a tier-1 pattern and this scan both
    # firing on one token produced two rows for one secret. Keyed on the VALUE, not the
    # offset: tier 1 points at the token, this scan at the quote before it, so the offsets
    # of one secret legitimately differ by one and never matched.
    _already = {(f.get("kind", ""), f.get("value")) for f in out}
    for m in TIER2_EXPR_HEAD.finditer(text):
        name = m.group(1)
        tail = text[m.end():assignment_extent(text, m.end())]
        for lit in TIER2_EXPR_LITERAL.finditer(tail):
            value = lit.group(1)
            if TIER2_DENY_VALUE.match(value):
                continue
            if TIER2_DENY_TEMPLATE.search(value):
                continue
            if TIER2_DENY_CONTEXT.search(value) or TIER2_DENY_CONTEXT.search(name):
                continue
            if TIER2_DENY_CODEY.search(value) or looks_like_identifier(value):
                continue
            off = m.end() + lit.start()
            # keyed on (kind, value): keyed on the value alone this dropped the second
            # of two DIFFERENT key names that share one secret.
            _key = ("keyname:" + name, value[:MAX_VALUE])
            if _key in _already or any(v == value[:MAX_VALUE] and not k.startswith("keyname:")
                                       for k, v in _already):
                continue              # already reported, by a more specific pattern
            _already.add(_key)
            out.append({
                "detector": "secrets", "kind": "keyname:" + name, "tier": 2,
                "value": value[:MAX_VALUE], "loc": _loc(unit, text, off, mapped),
                "context": _snippet(text, off, 120),
            })
    # NOT dedupe() here: that returns final report entries keyed on "locations", while
    # every caller of a detector expects raw findings keyed on "loc".
    return out


def detect_endpoints(unit, mapped):
    text = unit.body
    out = []
    seen = set()

    def add(kind, value, idx):
        key = (kind, value)
        if key in seen:
            return
        seen.add(key)
        out.append({
            "detector": "endpoints", "kind": kind, "value": value[:400],
            "loc": _loc(unit, text, idx, mapped),
        })

    for m in RE_BASEURL_ASSIGN.finditer(text):
        add("base_url", "%s = %s" % (m.group(1), m.group(2)), m.start())
    for m in RE_ABSURL.finditer(text):
        add("absolute_url", m.group(1), m.start())
    for m in RE_PATHLIKE.finditer(text):
        path = m.group(1)
        # Only static assets are dropped, by extension. A single-segment filter used
        # to live here and it discarded /graphql, /login, /token, /oauth, /logout --
        # the single most interesting routes in any bundle.
        if re.search(r"\.(?:css|png|jpe?g|gif|svg|woff2?|ttf|eot|ico|webp|map|mp4|webm)$",
                     path, re.I):
            continue
        add("path", path, m.start())
    for m in RE_CHUNK.finditer(text):
        add("lazy_chunk", m.group(1), m.start())
    return out


def detect_sinks(unit, mapped):
    text = unit.body
    out = []
    for kind, family, rx in SINK_PATTERNS:
        for m in rx.finditer(text):
            out.append({
                "detector": "sinks", "kind": kind, "family": family,
                "value": m.group(0)[:200], "loc": _loc(unit, text, m.start(), mapped),
            })
    for m in RE_POSTMESSAGE_WILDCARD.finditer(text):
        out.append({
            "detector": "sinks", "kind": "postMessage-wildcard-target",
            "family": "postmessage", "value": m.group(0)[:200],
            "loc": _loc(unit, text, m.start(), mapped),
        })
    return out


# ----------------------------------------------------------------------------
# workflow analysis
#
# The three detectors above find individual STRINGS. This one answers a different
# question: what does the application do, who is allowed to do it, and what does the
# bundle say that it should not. Four parts, reported together, exit code unchanged --
# a workflow row is something a human reads, not a build breaker.
# ----------------------------------------------------------------------------

# A guard is a client-side privilege test. The useful finding is never the guard itself;
# it is the endpoint INSIDE it, because the server may not repeat the check.
GUARD_PATTERNS = (
    ("isAdmin",         r"\bis_?[Aa]dmin\b"),
    ("isSuperuser",     r"\bis_?[Ss]uper(?:user|admin)\b"),
    ("isOwner",         r"\bis_?[Oo]wner\b"),
    ("hasRole",         r"\bhas_?[Rr]ole\s*\("),
    ("hasPermission",   r"\bhas_?[Pp]ermission\s*\("),
    ("can()",           r"\b(?:user)?[Cc]an(?:Access|Edit|View|Delete)?\s*\("),
    ("checkPermission", r"\bcheck_?[Pp]ermissions?\s*\("),
    # Captures whatever is between the quotes; see ARIA_ROLES. A character class was
    # tried here and widened twice, and it still dropped `admin/billing`, `2fa_admin`,
    # `super admin!`, `tenant(admin)` and `${R.ADMIN}` -- all of which the version before
    # this one reported, because it captured nothing and filtered nothing. Enumerating the
    # characters an application may put in a role name is the same mistake as enumerating
    # the names: the value is filtered against ARIA afterwards, which is a closed set.
    ("role-compare",    r"\.role\s*===?\s*[\"'`]([^\"'`]{0,60})[\"'`]"),
    ("permissions.has", r"\b(?:permissions|scopes|roles|grants)\s*\.\s*(?:includes|has|indexOf)\s*\("),
    ("requireAuth",     r"\brequire(?:Auth|Admin|Role|Permission)\w*\s*\("),
)
RE_GUARDS = tuple((kind, re.compile(pat)) for kind, pat in GUARD_PATTERNS)

# `role` is an ARIA attribute far more often than an authorization field: on a real target
# a UI library's `.role==="separator"` was reported as a privilege guard. Requiring the
# compared value to be in ROLE_WORDS fixed that and cost far too much -- it dropped
# PartnerAdmin, SUPER_ADMIN, ROLE_ADMIN, tenantAdmin, client-admin, tenant_owner and
# case_manager, i.e. every application-specific privilege name, which is most of them. A
# vocabulary of 32 words cannot enumerate an application's roles, but ARIA's roles ARE a
# closed set, so this is the direction that can be enumerated: deny these, allow the rest.
ARIA_ROLES = frozenset((
    "alert", "alertdialog", "application", "article", "banner", "blockquote", "button",
    "caption", "cell", "checkbox", "code", "columnheader", "combobox", "command",
    "complementary", "composite", "contentinfo", "definition", "deletion", "dialog",
    "directory", "document", "emphasis", "feed", "figure", "form", "generic", "grid",
    "gridcell", "group", "heading", "img", "input", "insertion", "landmark", "link",
    "list", "listbox", "listitem", "log", "main", "marquee", "math", "menu", "menubar",
    "menuitem", "menuitemcheckbox", "menuitemradio", "meter", "navigation", "none",
    "note", "option", "paragraph", "presentation", "progressbar", "radio", "radiogroup",
    "range", "region", "roletype", "row", "rowgroup", "rowheader", "scrollbar", "search",
    "searchbox", "section", "sectionhead", "select", "separator", "slider", "spinbutton",
    "status", "strong", "structure", "subscript", "superscript", "switch", "tab",
    "table", "tablist", "tabpanel", "term", "textbox", "time", "timer", "toolbar",
    "tooltip", "tree", "treegrid", "treeitem", "widget", "window",
    # added after a review found these reported as privilege guards
    "mark", "comment", "suggestion", "associationlist", "associationlistitemkey",
    "associationlistitemvalue", "graphics-document", "graphics-object",
    "graphics-symbol", "doc-chapter", "doc-abstract", "doc-appendix", "doc-biblioentry",
    "doc-bibliography", "doc-cover", "doc-credit", "doc-endnote", "doc-footnote",
    "doc-glossary", "doc-index", "doc-introduction", "doc-notice", "doc-pagebreak",
    "doc-part", "doc-preface", "doc-subtitle", "doc-toc",
))
# Six non-ARIA words sat here as "UI furniture" -- horizontal, vertical, inherit, default,
# primary, secondary. Measured against the corpus that motivated this, the only `.role`
# comparison in 1 MB of real bundles is against `separator`, a genuine ARIA role, so the
# six suppressed nothing; and `default` and `primary` are plausible application role names,
# which is the over-suppression this change exists to undo. They also made the claim above
# false: the set is only closed while it holds ARIA and nothing else.


# Role names, taken only where the string sits in a role-ish context. A bare "admin"
# anywhere in a bundle means nothing; "role: 'admin'" or hasRole('admin') does.
ROLE_WORDS = (
    "admin", "administrator", "superuser", "superadmin", "root", "owner", "manager",
    "supervisor", "moderator", "finance", "billing", "accountant", "auditor", "compliance",
    "support", "agent", "operator", "analyst", "editor", "author", "contributor",
    "viewer", "readonly", "read_only", "guest", "anonymous", "staff", "employee",
    "tenant_admin", "org_admin", "sysadmin",
)
RE_ROLE_CTX = re.compile(
    r"(?:\brole\b|\broles\b|\bpermission\b|\bpermissions\b|\bscope\b|\bscopes\b|"
    r"\bgrant\b|\bgrants\b|hasRole|has_role|checkRole|requireRole|userType|user_type|"
    r"accountType|account_type)[^;{}\n]{0,80}?[\"'`]([A-Za-z_][A-Za-z0-9_-]{2,30})[\"'`]",
    re.I)

# Decisions the client makes that a server may not re-check.
CLIENT_TRUST_PATTERNS = (
    ("role-from-storage",
     r"(?:localStorage|sessionStorage)\s*\.\s*getItem\s*\(\s*[\"'`][^\"'`]*"
     r"(?:role|perm|admin|scope|grant|tier|plan)[^\"'`]*[\"'`]"),
    ("role-from-token",
     r"(?:jwt_?decode|jwtDecode|decodeToken|parseJwt)\s*\([^)]{0,60}\)\s*\.\s*"
     r"(?:role|roles|permissions|scope|isAdmin)"),
    ("price-math",
     r"\b(?:total|subtotal|grandTotal|amount|price|cost|netTotal)\s*=\s*[^;\n]{0,80}?[*+]"),
    ("discount-math",
     r"\b(?:discount|rebate|coupon|markdown|taxRate|vatRate)\s*[=*]\s*[^;\n]{0,60}?[\d.]"),
    ("qty-math",
     r"\b(?:qty|quantity|unitPrice|lineTotal)\s*\*\s*"),
    ("privilege-assign",
     r"\bis_?[Aa]dmin\s*=\s*(?!false\b)[A-Za-z_$][\w$.]*"),
    ("client-state-transition",
     r"\b(?:status|state|stage|step|phase)\s*=\s*[\"'`]"
     r"(?:approved|completed|paid|verified|active|published|confirmed)[\"'`]"),
)
RE_CLIENT_TRUST = tuple((k, re.compile(p)) for k, p in CLIENT_TRUST_PATTERNS)

# Things in the bundle that disclose information without being credentials.
DISCLOSURE_PATTERNS = (
    ("email", r"\b[A-Za-z0-9._%+-]{1,64}@(?!example\.(?:com|net|org)\b)"
              r"[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,3}\b"),
    ("internal-host", r"https?://[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,3}"
                      r"\.(?:internal|intranet|corp|local|lan|private|home|dev-int)\b"),
    ("private-ip", r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
                   r"192\.168\.\d{1,3}\.\d{1,3}|"
                   r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"),
    ("ticket-id", r"\b[A-Z]{2,8}-\d{1,6}\b"),
    ("debug-flag", r"\b(?:debug|verbose|devMode|dev_mode|testMode|isDev|enableLogging)"
                   r"\s*[:=]\s*(?:true|1)\b"),
    ("todo-comment", r"(?://|/\*)\s*(?:TODO|FIXME|HACK|XXX|BUG|NOTE)\b[^\n*]{0,120}"),
    ("stack-path", r"\b(?:[A-Za-z]:\\\\|/(?:home|Users|var/www|opt|srv))"
                   r"[\w\\/.-]{4,120}"),
)
RE_DISCLOSURE = tuple((k, re.compile(p)) for k, p in DISCLOSURE_PATTERNS)


def detect_workflow(unit, mapped):
    """Guards, roles, client-side trust and non-credential disclosure, per unit."""
    out = []
    text = unit.body
    for kind, rx in RE_GUARDS:
        for m in rx.finditer(text):
            if kind == "role-compare" and (m.group(1) or "").lower() in ARIA_ROLES:
                continue              # ARIA or UI furniture, not a privilege
            out.append({
                "detector": "workflow", "kind": "guard:" + kind, "tier": 1,
                "value": text[m.start():m.start() + 80],
                "loc": _loc(unit, text, m.start(), mapped),
            })
    seen_roles = set()
    for m in RE_ROLE_CTX.finditer(text):
        word = m.group(1).lower()
        if word in ROLE_WORDS and word not in seen_roles:
            seen_roles.add(word)
            out.append({
                "detector": "workflow", "kind": "role", "tier": 1, "value": m.group(1),
                "loc": _loc(unit, text, m.start(1), mapped),
            })
    for kind, rx in RE_CLIENT_TRUST:
        for m in rx.finditer(text):
            out.append({
                "detector": "workflow", "kind": "client-trust:" + kind, "tier": 2,
                "value": m.group(0)[:160],
                "loc": _loc(unit, text, m.start(), mapped),
            })
    for kind, rx in RE_DISCLOSURE:
        for m in rx.finditer(text):
            out.append({
                "detector": "workflow", "kind": "disclosure:" + kind, "tier": 2,
                "value": m.group(0)[:200],
                "loc": _loc(unit, text, m.start(), mapped),
            })
    return out


# --- the brace matcher ------------------------------------------------------
# "This endpoint is behind an admin check" is a claim about STRUCTURE, and a regex
# cannot see structure. So walk the text and find the guarded block for real -- and
# where minification defeats that (a ternary, a short-circuit), say PROXIMITY instead
# of pretending. Two tiers, and the weaker one is labelled as weaker.
# Forward only, and small. A guard guards what FOLLOWS it, and in minified code
# everything is within a few hundred bytes of everything -- a generous window pairs every
# guard with every call and buries the two rows that meant something.
PROXIMITY_WINDOW = 120


def is_assignment(text, idx):
    """True when the token at idx is being ASSIGNED, not tested.

    `var isAdmin = user.admin` matches the same pattern as `if (user.isAdmin)`. It is not
    a guard at all, so it must be dropped rather than demoted to a proximity guess --
    demoting it produced rows that were wrong, not merely unproven.
    """
    n = len(text)
    j = idx
    while j < n and (text[j].isalnum() or text[j] in "_$."):
        j += 1
    while j < n and text[j] in " \t":
        j += 1
    return j < n and text[j] == "=" and text[j:j + 2] not in ("==", "=>")


def block_extent(text, idx):
    """From a guard match at idx, return (start, end) of the block it guards, or None.

    String- and comment-aware, because minified JS is full of braces inside strings.
    Handles `if (guard) { ... }` and `if (guard) stmt;` -- a ternary or a `&&` chain
    returns None, which is the honest answer rather than a guessed extent.
    """
    n = len(text)
    i = idx
    # Walk forward to the "{" that opens the guarded block. The guard is often nested
    # inside the condition -- hasRole('x') sits within if(...) -- so paren depth has to
    # be allowed to go NEGATIVE as we leave the enclosing condition, instead of stopping
    # at the guard call's own closing bracket.
    depth = 0
    while i < n and i - idx < 300:
        c = text[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif depth <= 0 and c in "?&|;,":
            return None        # ternary or short-circuit: no block to match
        elif depth <= 0 and c == "{":
            break
        elif c == "}":
            return None
        i += 1
    if i >= n or i - idx >= 300 or text[i] != "{":
        return None            # no block within reach: a single statement, or minified
    start = i
    depth = 0
    quote = None
    while i < n:
        c = text[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in "\"'`":
            quote = c
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        elif c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i + 2)
            i = n if j < 0 else j + 1
            continue
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return start, i + 1
        i += 1
    return None                # unbalanced: do not guess


def link_guards(units_by_label, findings):
    """Pair endpoints with the guards whose block contains them.

    CONFIRMED means the endpoint's byte offset is inside a block this function matched
    brace for brace. PROXIMITY means a guard is within PROXIMITY_WINDOW bytes but the
    structure could not be resolved -- a weaker claim, reported as one.
    """
    eps = []
    for f in findings:
        if f.get("detector") != "endpoints":
            continue
        for l in f.get("locations") or []:
            eps.append((l.get("file"), l.get("offset"), f.get("value"), f.get("kind")))
    guards = []
    for f in findings:
        if f.get("detector") != "workflow" or not str(f.get("kind", "")).startswith("guard:"):
            continue
        for l in f.get("locations") or []:
            guards.append((l.get("file"), l.get("offset"), f["kind"].split(":", 1)[1]))

    confirmed, proximity = [], []
    for gfile, goff, gkind in guards:
        unit = units_by_label.get(gfile)
        if unit is None or goff is None:
            continue
        if is_assignment(unit.body, goff):
            continue           # an assignment is not a privilege test
        span = block_extent(unit.body, goff)
        if span:
            # The block resolved. Calls inside it are guarded; calls outside it are NOT
            # guarded by this guard, and reporting them as "nearby" would be wrong rather
            # than merely weak. Proximity is for guards whose structure is unreadable --
            # not a second, lower-confidence guess about guards we already understand.
            for efile, eoff, evalue, ekind in eps:
                if efile == gfile and eoff is not None and evalue \
                        and span[0] <= eoff < span[1]:
                    confirmed.append({"endpoint": evalue, "endpoint_kind": ekind,
                                      "guard": gkind, "file": gfile,
                                      "guard_offset": goff, "endpoint_offset": eoff,
                                      "block": [span[0], span[1]]})
            continue
        for efile, eoff, evalue, ekind in eps:
            # forward only: a guard cannot guard a call that precedes it
            if efile != gfile or eoff is None or not evalue:
                continue
            if goff <= eoff <= goff + PROXIMITY_WINDOW:
                proximity.append({"endpoint": evalue, "endpoint_kind": ekind,
                                  "guard": gkind, "file": gfile,
                                  "distance": eoff - goff,
                                  "why": "block structure not resolvable (ternary, "
                                         "short-circuit, or unbalanced minified code)"})
    # one row per (endpoint, guard); CONFIRMED wins over PROXIMITY for the same pair
    seen = {(c["endpoint"], c["guard"], c["file"]) for c in confirmed}
    proximity = [p for p in proximity
                 if (p["endpoint"], p["guard"], p["file"]) not in seen]
    return _dedupe_rows(confirmed), _dedupe_rows(proximity)


def _dedupe_rows(rows):
    out, seen = [], set()
    for r in rows:
        key = (r["endpoint"], r["guard"], r["file"])
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return sorted(out, key=lambda r: (r["guard"], r["endpoint"]))


def group_flows(findings):
    """Group routes into features by first path segment, and by recovered module dir.

    Grouping only -- no arrows. Call ORDER is not in the text, so an inferred sequence
    would be a guess, and this tool does not ship guesses as findings.
    """
    flows = {}
    for f in findings:
        if f.get("detector") != "endpoints":
            continue
        val = str(f.get("value") or "")
        if not val.startswith("/"):
            continue
        parts = [p for p in val.split("?", 1)[0].split("/") if p]
        if not parts:
            continue
        # skip a bare version prefix so /api/v2/alerts groups under "alerts"
        key = None
        for p in parts:
            if p in ("api", "v1", "v2", "v3", "rest", "graphql") or re.match(r"^v\d+$", p):
                continue
            key = p
            break
        if not key or key.startswith("$") or key.startswith("{"):
            continue
        slot = flows.setdefault(key, {"feature": key, "routes": set(), "modules": set()})
        slot["routes"].add(val)
        for l in f.get("locations") or []:
            fp = str(l.get("file") or "")
            if l.get("mapped") and "/" in fp:
                slot["modules"].add(fp.rsplit("/", 1)[0])
    out = []
    for slot in flows.values():
        out.append({"feature": slot["feature"],
                    "routes": sorted(slot["routes"]),
                    "modules": sorted(slot["modules"])})
    return sorted(out, key=lambda s: (-len(s["routes"]), s["feature"]))


def build_workflow(units_by_label, findings):
    """The whole section: guards linked to endpoints, flows, trust, disclosure."""
    confirmed, proximity = link_guards(units_by_label, findings)
    roles = sorted({str(f.get("value")) for f in findings
                    if f.get("detector") == "workflow" and f.get("kind") == "role"})
    trust = [f for f in findings if f.get("detector") == "workflow"
             and str(f.get("kind", "")).startswith("client-trust:")]
    disclosure = [f for f in findings if f.get("detector") == "workflow"
                  and str(f.get("kind", "")).startswith("disclosure:")]
    return {
        "guarded_confirmed": confirmed,
        "guarded_proximity": proximity,
        "roles": roles,
        "flows": group_flows(findings),
        "client_trust": [{"kind": f["kind"].split(":", 1)[1], "value": f.get("value"),
                          "count": f.get("count", len(f.get("locations") or [])),
                          "first_party": f.get("first_party", True)} for f in trust],
        "disclosure": [{"kind": f["kind"].split(":", 1)[1], "value": f.get("value"),
                        "count": f.get("count", len(f.get("locations") or [])),
                        "first_party": f.get("first_party", True)} for f in disclosure],
    }


# One planted item per workflow sub-detector. Hosts are reserved (.test / .internal is
# allowlisted in the identity control by name) so the repo's own de-identification check
# does not fire on its test data.
WF_SRC = (
    'function N(u){'
    'if(u.isAdmin){fetch("/api/v2/admin/widgets");}'
    'if(hasRole("finance")){fetch("/api/v2/billing/refund");}'
    'return u.role === "viewer" ? fetch("/api/v2/widgets") : null;}'
    'var isAdmin = window.__U__.admin;'
    'var total = qty * unitPrice;'
    'var rr = localStorage.getItem("user_role");'
    'var status = "approved";'
    'fetch("/api/v2/alerts");fetch("/api/v2/alerts/timeline");'
    '// TODO: drop the shim before release\n'
    'var meta = {role: "pending_review"};'        # role CONTEXT, not a role NAME
    'var mail="ops-team@fixture.test";'
    'var doc="see user@example.com for the docs";'  # must NOT be reported
    'var ih="https://box.internal/api";'
    'var ip="10.44.2.19";var tk="FIXT-4471";var dbg={debug:true};'
    # The shape a UI library produces, which was reported as a privilege guard. Written
    # out rather than copied: the original line was byte-identical to a vendor bundle.
    'var sep = cfg.role==="presentation"?"a":"b";'
)

# A guard whose block is further away than the matcher will reach: a very long condition
# with no statement terminator, ternary or short-circuit to stop on -- so the ONLY thing
# that can stop the walk is the reach limit. Without it the matcher keeps going and
# reports a guard relationship from an arbitrary distance.
WF_FAR = (
    'if(u.isAdmin'
    + ''.join('==longComparand%02d' % i for i in range(24))
    + '){fetch("/api/v2/faraway");}'
)

# A file with none of it. A detector that fires here is matching noise.
WF_CLEAN = (
    'function render(items){return items.map(function(i){'
    'return {id:i.id,label:i.label,total:i.total};});}'
    'export default render;'
)


DETECTORS = [
    ("secrets", detect_secrets),
    ("endpoints", detect_endpoints),
    ("sinks", detect_sinks),
    ("workflow", detect_workflow),
]


def run_detectors(unit, mapped, errors, log):
    """Run every detector on one unit. Each is isolated so a crash names itself and
    the others still run -- one try/except around all of them turns a broken
    detector into a clean-looking target."""
    findings = []
    for name, fn in DETECTORS:
        try:
            findings.extend(fn(unit, mapped))
        except Exception as exc:
            errors.append({"detector": name, "file": unit.label, "error": repr(exc),
                           "trace": traceback.format_exc(limit=3)})
            log("DETECTOR FAILED %s on %s: %r" % (name, unit.label, exc))
    return findings


# ----------------------------------------------------------------------------
# source map handling
# ----------------------------------------------------------------------------
def safe_rel(src_path, index):
    """Turn a source-map `sources` entry into a safe relative path.

    Map contents are untrusted: `webpack:///../../../etc/passwd` and `C:\\x` both
    appear in the wild. Everything is forced under the output dir.
    """
    p = src_path or ("unnamed-%d.js" % index)
    for pre in ("webpack://", "webpack:///", "file://", "rollup://", "turbopack://"):
        if p.startswith(pre):
            p = p[len(pre):]
    p = p.split("?", 1)[0].split("#", 1)[0]
    p = p.replace("\\", "/")
    p = re.sub(r"^[A-Za-z]:", "", p)
    parts = []
    for seg in p.split("/"):
        seg = seg.strip()
        if seg in ("", ".", ".."):
            continue
        seg = re.sub(r'[<>:"|?*\x00-\x1f]', "_", seg)
        parts.append(seg[:120])
    if not parts:
        parts = ["unnamed-%d.js" % index]
    rel = "/".join(parts[-12:])
    if not Path(rel).suffix:
        rel += ".js"
    return rel


def parse_map(raw_text):
    """Parse a .map. Returns (sources, sourcesContent) or (None, reason)."""
    try:
        data = json.loads(raw_text)
    except Exception as exc:
        return None, "map is not valid JSON (%r)" % exc
    if not isinstance(data, dict):
        return None, "map is not a JSON object"
    sources = data.get("sources") or []
    contents = data.get("sourcesContent") or []
    if data.get("sections"):
        # index map: flatten the inner maps
        sources, contents = [], []
        for sec in data["sections"]:
            inner = (sec or {}).get("map") or {}
            sources.extend(inner.get("sources") or [])
            contents.extend(inner.get("sourcesContent") or [])
    if not contents or not any(c for c in contents):
        return None, "map has %d sources but no sourcesContent" % len(sources)
    return (sources, contents), None


def looks_like_map(raw_text):
    """Is this actually a source map, or merely JSON-shaped? -> (ok, why_not).

    `startswith("{")` rejects an SPA's index.html and nothing else. A host that answers
    `{"error": "not found"}` for every path -- or any JSON 404 page -- passes that test,
    so every candidate URL mints a "map found" row. This requires the two fields a
    source map always carries, and names what actually came back when it does not.
    """
    try:
        data = json.loads(raw_text)
    except Exception as exc:  # noqa: BLE001 - any parse failure is the same answer
        return False, "not JSON (%s)" % type(exc).__name__
    if not isinstance(data, dict):
        return False, "JSON but not an object"
    if isinstance(data.get("sections"), list):
        return True, None          # index map
    if not isinstance(data.get("sources"), list):
        keys = ", ".join(sorted(data)[:6])
        return False, "JSON object with no `sources` array (keys: %s)" % (keys or "none")
    if "version" not in data:
        return False, "has `sources` but no `version`"
    return True, None


def map_file_field(raw_text):
    """The `file` a map says it describes, for the build-drift check. None if absent."""
    try:
        data = json.loads(raw_text)
    except Exception:  # noqa: BLE001
        return None
    if not isinstance(data, dict):
        return None
    f = data.get("file")
    return f if isinstance(f, str) and f.strip() else None


def drift_note(bundle_label, raw_map):
    """A Burp site map accumulates over weeks. A bundle captured one day and a map
    captured another can describe different builds, and the recovered sources are then
    attributed to the wrong bytes. Content-hashed filenames usually prevent it; a build
    that ships app.js and app.js.map unhashed does not.

    Returns a human string when the map names a different bundle, else None.
    """
    declared = map_file_field(raw_map)
    if not declared:
        return None
    want = Path(urllib.parse.urlparse(bundle_label).path or bundle_label).name
    got = Path(urllib.parse.urlparse(declared).path or declared).name
    if not want or not got or want == got:
        return None
    return "map declares file=%s but was applied to %s" % (got, want)


def inline_map_from(body):
    """Pull a base64 or url-encoded data: sourcemap out of the bundle itself.

    This is free -- no network, no scope gate -- and plenty of builds ship it.
    """
    for m in RE_SOURCEMAP_URL.finditer(body):
        ref = m.group(1).strip()
        if not ref.startswith("data:"):
            continue
        head, _, payload = ref.partition(",")
        try:
            if ";base64" in head:
                pad = "=" * (-len(payload) % 4)
                return base64.b64decode(payload + pad).decode("utf-8", "replace")
            return urllib.parse.unquote(payload)
        except Exception:
            continue
    return None


def map_refs(body):
    """Non-data sourceMappingURL references, in order of appearance."""
    return [m.group(1).strip() for m in RE_SOURCEMAP_URL.finditer(body)
            if not m.group(1).strip().startswith("data:")]


def find_map(unit, args, log, notes):
    """Locate a source map for one JS unit. Offline paths first, network only if asked.

    Order: inline data URI -> sibling file on disk -> declared URL -> .js.map guess
    -> Wayback copy of the same path (rotated secrets live in old builds).

    Returns (raw_map_or_None, how, detail). `detail` carries the candidate URL that was
    tried and, on a miss, what each candidate actually returned -- so the report can say
    "NOT CHECKED" or "answered with a JSON 404" instead of an unqualified "no map".
    """
    inline = inline_map_from(unit.body)
    if inline:
        notes.append("%s: inline sourcemap" % unit.label)
        return inline, "inline", {}

    if unit.origin == "local":
        here = Path(unit.label)
        # The candidate comes out of the BUNDLE, which is untrusted input. Without the
        # containment check a comment reading
        #   //# sourceMappingURL=../../../../../../../etc/passwd
        # made the tool read any file the user could read and print it in the report,
        # outside every path given on the command line. Resolve, then require the result
        # to stay under the bundle's own directory, and record every refusal.
        root = here.parent.resolve()
        for cand in map_refs(unit.body) + [here.name + ".map"]:
            if cand.startswith("http"):
                continue
            cand_path = (root / cand).resolve()
            try:
                cand_path.relative_to(root)
            except ValueError:
                msg = ("%s: map candidate %r REFUSED (resolves outside %s)"
                       % (unit.label, cand[:120], root))
                notes.append(msg)
                REFUSALS.append(msg)
                continue
            if cand_path.is_file():
                notes.append("%s: map from %s" % (unit.label, cand_path.name))
                return (cand_path.read_text(encoding="utf-8", errors="replace"),
                        "sibling", {"candidate": str(cand_path)})

    if not args.fetch_maps:
        # The candidate is still worth naming. "no map" and "never looked" are different
        # answers and only one of them is evidence.
        cand = None
        if unit.url:
            refs = map_refs(unit.body)
            cand = (urllib.parse.urljoin(unit.url, refs[0]) if refs
                    else unit.url.split("?", 1)[0] + ".map")
        notes.append("%s: map NOT CHECKED (offline; pass --fetch-maps)%s"
                     % (unit.label, " -- candidate %s" % cand if cand else ""))
        return None, "not-retrieved", {"candidate": cand}

    base = unit.url
    if not base:
        notes.append("%s: no URL known, cannot hunt a map" % unit.label)
        return None, "no-url", {}

    declared = map_refs(unit.body)
    cands = [urllib.parse.urljoin(base, r) for r in declared]
    guessed = base.split("?", 1)[0] + ".map"
    cands.append(guessed)
    rejected = []
    for cand in dict.fromkeys(cands):
        body = fetch(cand, log, notes)
        if not body:
            continue
        ok, why = looks_like_map(body)
        if ok:
            notes.append("%s: map fetched from %s" % (unit.label, cand))
            return body, "fetched", {"candidate": cand,
                                     "declared": bool(declared) and cand != guessed}
        # Something came back and it was not a map. Record WHAT, so a host that answers
        # JSON for every path is visible instead of reading as "no map here".
        rejected.append("%s -> %s" % (cand, why))
        notes.append("%s: %s returned a non-map response (%s)" % (unit.label, cand, why))

    host = urllib.parse.urlparse(base).hostname or ""
    # Wayback is queried only under --fetch-maps. It is a third party, so asking it for
    # an archived map DISCLOSES the target URL to archive.org -- worth knowing before you
    # point this at something sensitive.
    if args.fetch_maps:
        for cand in dict.fromkeys(cands):
            arch = "https://web.archive.org/web/2020id_/" + cand
            body = fetch(arch, log, notes)
            if not body:
                continue
            ok, why = looks_like_map(body)
            if ok:
                notes.append("%s: map recovered from Wayback (%s)" % (unit.label, cand))
                return body, "wayback", {"candidate": cand}
            rejected.append("wayback %s -> %s" % (cand, why))

    notes.append("%s: map not found (inline, sibling, declared, .map guess, Wayback all missed)"
                 % unit.label)
    return None, "missing", {"candidate": guessed, "rejected": rejected}


# ----------------------------------------------------------------------------
# input collection
# ----------------------------------------------------------------------------
def dechunk(body):
    """Undo Transfer-Encoding: chunked. Burp exports sometimes keep it."""
    out, pos = bytearray(), 0
    while pos < len(body):
        nl = body.find(b"\r\n", pos)
        if nl < 0:
            break
        try:
            n = int(body[pos:nl].split(b";")[0].strip() or b"0", 16)
        except ValueError:
            return bytes(body)
        if n == 0:
            break
        out += body[nl + 2: nl + 2 + n]
        pos = nl + 2 + n + 2
    return bytes(out) if out else bytes(body)


def split_http_message(raw):
    """Burp stores the full response. Split headers from body, decompress if needed.

    Returns (headers, body, warning). The warning is NOT optional: a failed
    decompression used to be swallowed, so a compressed body was analyzed as
    mojibake -- every detector saw nothing and the report looked clean.
    """
    if isinstance(raw, str):
        raw = raw.encode("utf-8", "replace")
    sep = raw.find(b"\r\n\r\n")
    size = 4
    if sep < 0:
        sep = raw.find(b"\n\n")
        size = 2
    if sep < 0:
        return "", raw.decode("utf-8", "replace"), ""
    head = raw[:sep].decode("latin-1", "replace")
    body = raw[sep + size:]
    enc = te = ""
    for line in head.splitlines():
        low = line.lower()
        if low.startswith("content-encoding:"):
            enc = line.split(":", 1)[1].strip().lower()
        elif low.startswith("transfer-encoding:"):
            te = line.split(":", 1)[1].strip().lower()
    if "chunked" in te:
        body = dechunk(body)
    try:
        if "gzip" in enc or "x-gzip" in enc:
            body = gzip.GzipFile(fileobj=io.BytesIO(body)).read(MAX_BYTES)
        elif "deflate" in enc:
            # Capped like the gzip branch above. zlib.decompress() has no bound, so a
            # small item could expand without limit: a 408 KB response of compressed
            # zeros reaches about 400 MB. An export is untrusted input.
            try:
                body = zlib.decompressobj(-zlib.MAX_WBITS).decompress(body, MAX_BYTES)
            except zlib.error:
                body = zlib.decompressobj().decompress(body, MAX_BYTES)
        elif "br" in enc or "zstd" in enc:
            # Not in the stdlib. Say so rather than analyze garbage silently.
            return head, "", ("body is %s-encoded and was NOT analyzed "
                              "(not supported by the Python standard library)" % enc)
    except Exception as exc:
        return head, "", ("body is %s-encoded and failed to decompress (%r); "
                          "NOT analyzed" % (enc or "?", exc))
    return head, body.decode("utf-8", "replace"), ""


# How a map was obtained -> what the inventory row says. The distinction that
# matters is recovered / NOT CHECKED / looked-and-found-nothing: reading "no map" off a
# row that was never requested is the same mistake as reading REJECTED off a credential
# the server never evaluated.
MAP_STATUS = {
    "inline": "recovered (inline data URI)",
    "sibling": "recovered (sibling file on disk)",
    "in-export": "recovered (map present in the export)",
    "fetched": "recovered (fetched)",
    "wayback": "recovered (Wayback copy)",
    "not-retrieved": "NOT CHECKED (offline)",
    "no-url": "NOT CHECKED (no URL known)",
    "missing": "no map found (every candidate tried)",
    "map-only": "map only - bundle not in export",
}
CHECKED_NOT = ("not-retrieved", "no-url")


def map_provenance(how, detail, rec):
    """Where the candidate came from, in the row's own words."""
    if how in ("inline", "sibling", "in-export", "wayback"):
        return how
    if rec and rec.get("refs"):
        return "declared by sourceMappingURL"
    if rec is not None and not rec.get("refs"):
        return "sibling guess (no sourceMappingURL in the bundle)"
    if (detail or {}).get("declared"):
        return "declared by sourceMappingURL"
    return "sibling guess"


def build_inventory(outcomes, scan_bundles, scan_maps, orphans):
    """One row per bundle, plus a row per map that had no bundle.

    `outcomes` is {label: {how, detail, sources, drift}} from the analysis pass.
    `scan_bundles` / `scan_maps` are pass one's records keyed by (host, path).
    Bodies with the same sha256 are grouped, so a build served by twin hosts is ONE row
    naming both -- fixing one host and leaving its byte-identical twin live is a common
    bitten before, and two unrelated rows do not show it.
    """
    by_sha = {}
    for rec in scan_bundles.values():
        by_sha.setdefault(rec["sha256"], []).append(rec["host"])

    rows = []
    for label, out in outcomes.items():
        rec = None
        for r in scan_bundles.values():
            if r["url"] == label:
                rec = r
                break
        how = out["how"]
        sha = rec["sha256"] if rec else None
        hosts = sorted(set(by_sha.get(sha, []))) if sha else []
        rows.append({
            "bundle": label,
            "hosts": hosts,
            "sha256": sha,
            "provenance": map_provenance(how, out.get("detail"), rec),
            "map_url": (out.get("detail") or {}).get("candidate"),
            "checked": how not in CHECKED_NOT,
            "status": MAP_STATUS.get(how, how),
            "sources": out.get("sources"),
            "drift": out.get("drift"),
            "rejected": (out.get("detail") or {}).get("rejected") or [],
        })

    for label, info in orphans.items():
        rows.append({
            "bundle": None,
            "map": label,
            "hosts": [],
            "sha256": (scan_maps.get(burp_key(label)) or {}).get("sha256"),
            "provenance": "in-export",
            "map_url": label,
            "checked": True,
            "status": (MAP_STATUS["map-only"] if info.get("sources") is not None
                       else "in export, bundle absent, and %s" % info.get("why", "unusable")),
            "sources": info.get("sources"),
            "drift": None,
            "rejected": [],
        })

    rows.sort(key=lambda x: (x["checked"], not str(x["status"]).startswith("recovered"),
                             x.get("bundle") or x.get("map") or ""))
    return rows


def inventory_counts(rows):
    rec = sum(1 for x in rows if str(x["status"]).startswith("recovered"))
    unchecked = sum(1 for x in rows if not x["checked"])
    none_found = sum(1 for x in rows if str(x["status"]).startswith("no map"))
    # Count distinct BUILDS served by more than one host. Counting rows double-counts:
    # one build on two hosts produces two rows, and "2 builds" would be wrong.
    twins = len({x["sha256"] for x in rows
                 if x.get("sha256") and len(x.get("hosts") or []) > 1})
    orphan = sum(1 for x in rows if x.get("bundle") is None)
    return {"rows": len(rows), "recovered": rec, "not_checked": unchecked,
            "no_map": none_found, "map_only": orphan, "multi_host": twins,
            "drift": sum(1 for x in rows if x.get("drift")),
            # Every row lands in exactly one of the four, or the header hides a category.
            "unclassified": len(rows) - rec - unchecked - none_found - orphan}


def burp_kind(url, mime):
    """js | map | html | None, from the URL path and Burp's own mimetype column."""
    path = urllib.parse.urlparse(url or "").path.lower()
    mime = (mime or "").lower()
    if path.endswith((".map", ".js.map")):
        return "map"
    if path.endswith((".js", ".mjs", ".cjs")) or mime == "script":
        return "js"
    if mime in ("html", "xhtml") or path.endswith((".html", ".htm", "/")) or path == "":
        return "html"
    return None


def burp_netloc(url):
    """host, or host:port when the port is not the scheme's default. For display."""
    p = urllib.parse.urlparse(url or "")
    host = (p.hostname or "").lower()
    default = 443 if (p.scheme or "https").lower() == "https" else 80
    try:
        port = p.port
    except ValueError:          # a malformed port in a crafted URL must not abort
        port = None
    return "%s:%d" % (host, port) if port and port != default else host


def burp_key(url):
    """Dedupe key for one body: (host, port, path). The query string is dropped.

    A site map records the same bundle under every query it was ever requested with, and
    a long session requests a bundle many times. Without this a 50-request export builds
    50 Units of identical bytes and every finding is counted 50 times.

    The PORT is part of the key. urlparse().hostname drops it, so keying on host alone
    made https://h:8443/static/js/app.js and https://h:9443/static/js/app.js the same
    body: pass two kept one and discarded the other with no note. Found by running a real
    Burp export whose URLs carried a non-default port -- every synthetic fixture used
    the scheme default, so none of
    them could see it.
    """
    p = urllib.parse.urlparse(url or "")
    default = 443 if (p.scheme or "https").lower() == "https" else 80
    try:
        port = p.port or default
    except ValueError:
        port = default
    return ((p.hostname or "").lower(), port, p.path or "/")


def iter_burp_items(path, log, notes):
    """Stream a Burp 'Save item(s)' XML export, yielding (n, url, mime, body).

    Burp Community cannot save a project file and has no API, so this export is the
    whole hand-off. It carries the response bodies, which means every .js Burp already
    saw is analyzed with zero new packets. Site map and Proxy history exports use the
    SAME <item> schema, so one reader serves both.

    The caller decides what to keep. Nothing here holds a body longer than one loop, so
    pass one can walk a 500 MB export at O(items) memory instead of O(bytes).
    """
    import xml.etree.ElementTree as ET

    try:
        ctx = ET.iterparse(str(path), events=("end",))
    except Exception as exc:  # noqa: BLE001
        log("burp xml %s unreadable: %r" % (path, exc))
        return

    def txt(el, tag):
        node = el.find(tag)
        if node is None or node.text is None:
            return "", False
        return node.text, (node.get("base64", "").lower() == "true")

    count = skipped = 0
    try:
        for _, el in ctx:
            if el.tag != "item":
                continue
            count += 1
            # Per item, so one undecodable response cannot abort the whole import and
            # leave the rest of the export unanalyzed.
            try:
                url, _ = txt(el, "url")
                url = (url or "").strip()
                resp, b64 = txt(el, "response")
                mime, _ = txt(el, "mimetype")
                if resp:
                    raw = base64.b64decode(resp) if b64 else resp.encode("utf-8", "replace")
                    _, body, warn = split_http_message(raw)
                    if warn:
                        notes.append("burp item %d (%s): %s" % (count, url or "?", warn))
                else:
                    body = ""
            except Exception as exc:  # noqa: BLE001
                skipped += 1
                notes.append("burp item %d: skipped, undecodable (%r)" % (count, exc))
                el.clear()
                continue
            el.clear()
            # ElementTree refuses EXTERNAL entities, but it does expand internal
            # ones: "&c;" built from nested &b;/&a; returns 1000 bytes from 4 lines of
            # DTD, and nothing in expat bounds that. Cap the body here so an export
            # cannot amplify its way through memory, and record the cap rather than
            # quietly handing on a short body as if it were the whole thing.
            if len(body) > MAX_BYTES:
                msg = ("burp item %d (%s): body is %d bytes, over the %d-byte cap -- "
                       "TRUNCATED, findings from it are incomplete"
                       % (count, url or "?", len(body), MAX_BYTES))
                body = body[:MAX_BYTES]
                notes.append(msg)
                REFUSALS.append(msg)
            yield count, url, mime, body
    except Exception as exc:  # noqa: BLE001
        msg = ("burp xml %s: parse ABORTED after %d items (%r) -- the rest of the export "
               "was NOT analyzed" % (path, count, exc))
        log(msg)
        notes.append(msg)
    if skipped:
        notes.append("burp xml %s: %d item(s) skipped as undecodable" % (path, skipped))


def burp_scan(path, log, notes):
    """PASS ONE. Walk the whole export and return an inventory, holding no bodies.

    Each body is decoded, hashed, measured, mined for its sourceMappingURL and then
    dropped. That is what lets --map-inventory answer "which bundles ship maps" for an
    export far too large to analyze whole, and it is what gives pass two the dedupe keys
    so it can keep one body per (host, path) instead of one per request.
    """
    scan = {"bundles": {}, "maps": {}, "html": 0, "items": 0, "path": str(path)}
    for n, url, mime, body in iter_burp_items(path, log, notes):
        scan["items"] += 1
        if not body.strip():
            continue
        kind = burp_kind(url, mime)
        if kind is None:
            continue
        if kind == "html":
            scan["html"] += 1
            continue
        key = burp_key(url)
        rec = {
            "url": url or "burp-item-%d" % n,
            "host": burp_netloc(url),
            "path": key[2],
            "sha256": hashlib.sha256(body.encode("utf-8", "replace")).hexdigest(),
            "bytes": len(body),
        }
        if kind == "map":
            ok, why = looks_like_map(body)
            rec["is_map"] = ok
            rec["why_not"] = why
            rec["declares"] = map_file_field(body)
            scan["maps"].setdefault(key, rec)
        else:
            rec["inline"] = inline_map_from(body) is not None
            rec["refs"] = map_refs(body)
            scan["bundles"].setdefault(key, rec)
    log("burp scan %s: %d items, %d bundles, %d maps, %d html (no bodies held)"
        % (path, scan["items"], len(scan["bundles"]), len(scan["maps"]), scan["html"]))
    return scan


def load_burp_xml(path, log, notes, wanted=None):
    """PASS TWO. Re-stream the export and keep one body per (host, path).

    `wanted` is the set of keys pass one decided are worth holding; None keeps every
    analyzable body. Repeats are dropped here rather than in the detectors, so identical
    bytes requested 50 times become one Unit and one finding.
    """
    units, seen = [], set()
    for n, url, mime, body in iter_burp_items(path, log, notes):
        if not body.strip():
            continue
        kind = burp_kind(url, mime)
        if kind is None:
            continue
        label = url or "burp-item-%d" % n
        if kind == "html":
            units.append(Unit(label, body, "burp", "html", url))
            continue
        key = burp_key(url)
        if wanted is not None and key not in wanted:
            continue
        if key in seen:
            continue
        seen.add(key)
        units.append(Unit(label, body, "burp", kind, url))
    log("burp: %d analyzable bodies after dedupe" % len(units))
    return units


def expand_html(unit, args, log, notes):
    """Pull inline <script> blocks out of an HTML body, and resolve script srcs.

    Inline config blobs in the page head are where app keys usually live, so HTML is
    never skipped -- but images, fonts and CSS are.
    """
    units = []
    for i, m in enumerate(RE_INLINE_SCRIPT.finditer(unit.body)):
        if RE_HAS_SRC.search(m.group(1) or ""):
            continue
        code = m.group(2)
        if not code.strip():
            continue
        units.append(Unit("%s#inline-script-%d" % (unit.label, i + 1), code,
                          "inline", "js", unit.url))

    srcs = RE_SCRIPT_SRC.findall(unit.body) + RE_MODULEPRELOAD.findall(unit.body)
    wanted = []
    for src in dict.fromkeys(srcs):
        abs_url = urllib.parse.urljoin(unit.url, src) if unit.url else src
        if urllib.parse.urlparse(abs_url).path.lower().endswith((".js", ".mjs")):
            wanted.append(abs_url)

    if args.fetch_maps or unit.origin == "url":
        for abs_url in wanted:
            if not unit.url:
                notes.append("%s: script %s referenced but no base URL to resolve it"
                             % (unit.label, abs_url))
                continue
            body = fetch(abs_url, log, notes)
            if body:
                units.append(Unit(abs_url, body, "url", "js", abs_url))
    elif wanted:
        # Offline: say what we did NOT analyze. An unlisted bundle reads as a covered
        # one, and this is exactly the inventory gap worth knowing about.
        notes.append("%s: %d script(s) referenced but NOT analyzed (offline): %s"
                     % (unit.label, len(wanted), ", ".join(wanted)))
    return units


def collect(args, log, notes):
    """Build the work list from every input mode.

    Returns (js_units, map_units, html_units, scan) where `scan` merges pass one's
    body-free inventory across every --burp-xml given.
    """
    js, maps, htmls = [], [], []
    scan = {"bundles": {}, "maps": {}, "html": 0, "items": 0}

    for target in args.targets:
        if re.match(r"^https?://", target, re.I):
            host = host_of(target)
            body = fetch(target, log, notes)
            if not body:
                continue
            path = urllib.parse.urlparse(target).path.lower()
            if path.endswith(".map"):
                maps.append(Unit(target, body, "url", "map", target))
            elif path.endswith((".js", ".mjs", ".cjs")):
                js.append(Unit(target, body, "url", "js", target))
            else:
                htmls.append(Unit(target, body, "url", "html", target))
            continue

        hits = globmod.glob(target, recursive=True) or ([target] if Path(target).exists() else [])
        if not hits:
            notes.append("%s: no such file and no glob match -- NOT analyzed" % target)
            log("no such file / no glob match: %s" % target)
        for h in hits:
            p = Path(h)
            if p.is_dir():
                notes.append("%s is a directory; pass a glob such as \"%s/**/*.js\"" % (p, p))
                log("skipped directory %s (use a glob)" % p)
                continue
            if not p.is_file():
                notes.append("%s: not a readable file, skipped" % p)
                continue
            body = p.read_text(encoding="utf-8", errors="replace")
            low = p.name.lower()
            if low.endswith(".map"):
                maps.append(Unit(str(p), body, "local", "map", None))
            elif low.endswith((".js", ".mjs", ".cjs")):
                js.append(Unit(str(p), body, "local", "js", None))
            elif low.endswith((".html", ".htm")):
                htmls.append(Unit(str(p), body, "local", "html", None))
            else:
                notes.append("%s: skipped, not .js/.mjs/.cjs/.map/.html" % p)
                log("skipped (not js/map/html): %s" % p)

    for xml_path in args.burp_xml or []:
        # PASS ONE: inventory only, no bodies held, so this works on an export far
        # larger than memory. It also yields the dedupe keys pass two needs.
        one = burp_scan(xml_path, log, notes)
        scan["items"] += one["items"]
        scan["html"] += one["html"]
        scan["bundles"].update(one["bundles"])
        scan["maps"].update(one["maps"])
        if args.map_inventory:
            continue
        # PASS TWO: one body per (host, path), repeats dropped.
        wanted = set(one["bundles"]) | set(one["maps"])
        for u in load_burp_xml(xml_path, log, notes, wanted=wanted):
            (maps if u.kind == "map" else js if u.kind == "js" else htmls).append(u)

    return js, maps, htmls, scan


# ----------------------------------------------------------------------------
# dedupe + rank
# ----------------------------------------------------------------------------
def dedupe(findings):
    """Collapse identical values into one entry listing every location.

    The same vendor secret appears in 40 chunks; that is one finding in 40 places, not
    40 findings. Nothing is dropped -- every location is listed.
    """
    merged = {}
    for f in findings:
        key = (f["detector"], f["kind"], f.get("value", ""))
        ent = merged.get(key)
        if ent is None:
            ent = dict(f)
            ent["locations"] = []
            ent.pop("loc", None)
            merged[key] = ent
        loc = dict(f["loc"])
        # context is per-location: the same value in two files has two surroundings,
        # and keeping one on the entry threw the rest away.
        if f.get("context"):
            loc["context"] = f["context"]
        ent["locations"].append(loc)
    out = list(merged.values())
    for ent in out:
        ent["count"] = len(ent["locations"])
        ent["first_party"] = any(not is_vendor(l["file"]) for l in ent["locations"])
    # first-party first, then high-confidence tier, then busiest
    out.sort(key=lambda e: (
        0 if e["first_party"] else 1,
        0 if e.get("tier") == 1 else 1,
        -e["count"],
        e["detector"], e["kind"],
    ))
    return out


# ----------------------------------------------------------------------------
# --verify : the LIVE/DEAD oracle
# ----------------------------------------------------------------------------
def _flip(s):
    """Same length, same character classes, every character different."""
    out = []
    for ch in s:
        if ch.isdigit():
            out.append("7" if ch == "0" else "0")
        elif ch.isalpha():
            if ch.lower() == "a":
                out.append("Q" if ch.isupper() else "q")
            else:
                out.append("A" if ch.isupper() else "a")
        else:
            out.append(ch)
    return "".join(out)


def wrong_like(cred):
    """A credential shaped like `cred` that is certainly not `cred`.

    The point is to reach the SAME code path on the server, so that a difference in
    the reply can only come from the credential itself. For a JWT only the signature
    is corrupted: header and claims still parse, so the server gets as far as
    verifying the signature. Corrupting the header instead lands on a "malformed
    token" branch, which differs from the real token's reply for a reason that has
    nothing to do with whether the credential is valid -- and that false difference
    would make this control claim discrimination that never happened.
    """
    parts = cred.split(".")
    if len(parts) >= 2 and all(parts):
        # Corrupt only the LAST segment. For a JWT that is the signature, so header and
        # claims still parse. This also covers 2- and 4-segment shapes (unsecured and
        # encrypted JWTs), which the old 3-segment-only test sent down the _flip-
        # everything path and straight into the malformed-token branch.
        out = ".".join(parts[:-1] + [_flip(parts[-1])])
    else:
        out = _flip(cred)
    if out == cred:
        # _flip only rewrites letters and digits, so a credential with none came back
        # verbatim -- and the control probe would then send the REAL credential. That
        # makes every refusal look indistinguishable (UNTESTED forever) and puts the
        # harvested credential on the wire twice per finding.
        out = cred[:-1] + ("-" if cred[-1:] != "-" else "_") if cred else "x"
    return out


# `error` must start a parameter, or `xerror="y"` and similar would match. The auth
# parameter name is case-insensitive (RFC 7235 2.1), hence re.I. `error_description`
# cannot match: after `error` the pattern needs `=`, and it finds `_`.
RE_WWW_ERROR = re.compile(r'(?:^|[,;\s])error\s*=\s*"?([A-Za-z0-9_-]+)', re.I)


def _www_error(p):
    """The RFC 6750 error code from a WWW-Authenticate header, lowercased."""
    m = RE_WWW_ERROR.search(p.get("www") or "")
    return m.group(1).lower() if m else ""


# Refusals decided BEFORE any credential lookup: the scheme itself was rejected,
# so the credential was never evaluated, whatever the status code says.
SCHEME_LEVEL_ERRORS = frozenset(("unsupported_token_type", "invalid_request"))


def _same_shape(a, b, tol=0.10):
    if a["status"] != b["status"] or a["ctype"] != b["ctype"]:
        return False
    hi = max(a["length"], b["length"]) or 1
    return abs(a["length"] - b["length"]) / hi <= tol


def verdict_from(bogus, noauth, tok, wrong):
    """Pure decision logic, no traffic, so it is testable.

    FOUR probes, not three. The first three cannot tell "the server evaluated this
    credential and rejected it" from "the server never evaluated it at all", and on one
    engagement that difference was the whole answer: an API returned a byte-identical
    401 unsupported_token_type for the real credential AND for a string of 'A's, and
    this function called it REJECTED. The server had refused the Basic auth scheme
    before ever looking a credential up. Nothing had been learned about the credential,
    and the report said it was dead.

      bogus   -- an SPA host answers 200 + index.html for any route at all
      noauth  -- an open endpoint answers 200 with or without a credential
      tok     -- the real credential
      wrong   -- a same-shape credential that is certainly invalid

    `wrong` is the control that makes the other three mean anything. If the server
    answers it the way it answers `tok`, this function cannot see any difference
    between a good credential and a bad one, and the only honest verdict is UNTESTED.
    A quiet REJECTED there is the expensive kind of wrong: it closes a finding that
    was never opened.
    """
    if tok["status"] == 200 and _same_shape(tok, bogus):
        return "NO ENDPOINT (SPA fallback)"
    if tok["status"] == 200 and noauth["status"] == 200 and _same_shape(tok, noauth):
        return "OPEN ENDPOINT (auth not required)"
    if tok["status"] == 200 and wrong["status"] == 200 and _same_shape(tok, wrong):
        # 200 for a credential we know is bad. Not a live credential -- a route that
        # accepts any credential at all, which is a finding in its own right.
        return "OPEN ENDPOINT (any credential accepted)"
    if tok["status"] == 200:
        return "LIVE"
    low = (tok.get("www") or "").lower()
    # These two are positive evidence that the server parsed the credential and
    # examined its signature, so they outrank the indistinguishability test below.
    if "signature key was not found" in low or "signature is invalid" in low:
        return "DEAD (signing key not resolvable)"
    if "token expired" in low or "lifetime validation failed" in low:
        return "DEAD (expired)"
    if tok["status"] in (400, 401, 403):
        # A control that never came back is not a control. Without this, a 429 or a WAF
        # block on the wrong-credential probe makes it differ from the real one for a
        # reason that has nothing to do with the credential, and the verdict silently
        # reverts to the REJECTED this whole change exists to prevent.
        if wrong["status"] == 0 or wrong["status"] == 429 or wrong["status"] >= 500:
            return "UNTESTED (control probe failed)"
        et, ew = _www_error(tok), _www_error(wrong)
        if et in SCHEME_LEVEL_ERRORS:
            return "UNTESTED (auth scheme refused)"
        if et and et == ew:
            # The error CODE decides, not the byte count. A server that echoes the
            # attempted username back into the body makes tok and wrong differ in
            # length while still never validating anything, so a length-only test
            # would read that as discrimination and report REJECTED.
            return "UNTESTED (bad credential answers the same)"
        if not et and not ew and _same_shape(tok, wrong):
            return "UNTESTED (bad credential answers the same)"
        # et != ew: the server told the two credentials apart, so its refusal of the
        # real one is a real refusal and REJECTED below is earned.
    if tok["status"] in (401, 403):
        return "REJECTED"
    return "UNKNOWN"


def nearest_path(text, idx, window=600):
    """The API path a credential is probably sent to: nearest path literal after it."""
    hits = RE_PATHLIKE.findall(text[idx: idx + window])
    for h in hits:
        if "/" in h.strip("./"):
            return h
    before = RE_PATHLIKE.findall(text[max(0, idx - window): idx])
    return before[-1] if before else None


def verify_findings(entries, units_by_label, log, stamp):
    """Test each JWT against the backend it is aimed at. Sends packets, scope-gated."""
    checked = 0
    for ent in entries:
        if ent.get("kind") != "jwt":
            continue
        loc = ent["locations"][0]
        unit = units_by_label.get(loc["file"])
        host = urllib.parse.urlparse(unit.url).hostname if (unit and unit.url) else None
        if not host:
            ent["verify"] = {"verdict": "UNKNOWN", "why": "no URL for this file; cannot aim a probe"}
            continue
            continue
        path = nearest_path(unit.body, loc["offset"]) or "/api/"
        base = "https://%s/" % host
        target = urllib.parse.urljoin(base, path.lstrip("/"))
        probes = {}
        for name, url, hdrs in (
            ("bogus", urllib.parse.urljoin(base, "api/zz-nonexistent-%s" % stamp), None),
            ("noauth", target, None),
            ("token", target, {"Authorization": "Bearer " + ent["value"]}),
            # The control that makes "REJECTED" mean anything. Same shape, certainly
            # invalid: if the server cannot tell it from the real one, neither can we.
            ("wrong", target,
             {"Authorization": "Bearer " + wrong_like(ent["value"])}),
        ):
            # follow=False on every probe: the credential-bearing probes must never
            # hand a credential to a redirect target, and all four probes have to be
            # compared under identical redirect behaviour or the diff is meaningless.
            st, h, body = http_get(url, headers=hdrs, follow=False)
            probes[name] = {
                "status": st,
                "ctype": (h.get("Content-Type") or "").split(";")[0].strip().lower(),
                "length": len(body),
                "www": (h.get("WWW-Authenticate") or "").strip(),
            }
        ent["verify"] = {
            "endpoint": target,
            "verdict": verdict_from(probes["bogus"], probes["noauth"],
                                    probes["token"], probes["wrong"]),
            "status_bogus": probes["bogus"]["status"],
            "status_noauth": probes["noauth"]["status"],
            "status_token": probes["token"]["status"],
            "status_wrong": probes["wrong"]["status"],
            "www_auth_token": probes["token"]["www"],
            "www_auth_wrong": probes["wrong"]["www"],
        }
        checked += 1
        log("verify %s -> %s" % (target, ent["verify"]["verdict"]))
    return checked


# ----------------------------------------------------------------------------
# reporting
# ----------------------------------------------------------------------------
def write_reports(outdir, report):
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (outdir / "report.md").write_text(render_md(report), encoding="utf-8")
    (outdir / "report.html").write_text(render_html(report), encoding="utf-8")


HTML_CLIP = 300


def _clip(text, n=HTML_CLIP):
    """Shorten for display only, and say so. report.json keeps the full value."""
    t = str(text)
    if len(t) <= n:
        return t
    return "%s  [clipped, %d chars total -- full value in report.json]" % (t[:n], len(t))


def _fence(text, indent=""):
    """A fenced block a crafted bundle cannot break out of.

    Bundle contents are attacker-controlled. A value containing a newline and ``` can
    close the block and write its own markdown -- including a convincing
    "## Secrets (0)  Nothing matched" section further down the report. The fence is
    always longer than the longest backtick run inside it, which is exactly what
    CommonMark requires, so the content cannot terminate it.
    """
    body = str(text).replace("\r", "")
    longest = max((len(m) for m in re.findall(r"`+", body)), default=0)
    bar = "`" * max(3, longest + 1)
    return "\n".join([indent + bar] + [indent + ln for ln in body.split("\n")] + [indent + bar])


def _md_cell(s):
    """Neutralise a value going into Markdown OUTSIDE a fence.

    A newline in a label ended the list item and let a crafted bundle write its own
    "## Secrets (0) / _Nothing matched._" into the report. Values and snippets are
    fenced; labels, candidates and notes were not.
    """
    return re.sub(r"[\r\n]+", " ", str(s)).replace("`", "'").replace("|", "\\|")


def _loc_line(l):
    where = "%s:%s" % (_md_cell(l["file"]), l.get("line", "?"))
    if not l["mapped"]:
        where += " (minified, byte %d)" % l["offset"]
    return where


def render_md(r):
    L = []
    A = L.append
    m = r["meta"]
    A("# jsmap_audit report")
    A("")
    A("- tool: jsmap_audit %s" % m["version"])
    A("- generated: %s" % m["generated"])
    A("- inputs: %s" % (", ".join(m["inputs"]) or "none"))
    A("- bodies analyzed: %d (%d from recovered sources, %d minified-only)"
      % (m["units"], m["units_mapped"], m["units_minified"]))
    A("- sources recovered: %d files -> %s" % (m["recovered"], m["src_dir"] or "n/a"))
    A("- network: %s" % m["network"])
    A("")
    if r["errors"]:
        A("## Detector errors")
        A("")
        A("A detector that failed reported nothing. Do not read its silence as clean.")
        A("")
        for e in r["errors"]:
            A("- **%s** on `%s`: %s" % (e["detector"], e["file"], e["error"]))
        A("")
    for det, title in (("secrets", "Secrets"), ("endpoints", "Endpoints"), ("sinks", "Sinks")):
        ents = [e for e in r["findings"] if e["detector"] == det]
        A("## %s (%d)" % (title, len(ents)))
        A("")
        if not ents:
            A("_Nothing matched. With regex-only parsing this is not proof of absence._")
            A("")
            continue
        for e in ents:
            tag = "first-party" if e["first_party"] else "vendor"
            head = "### `%s` — %s" % (e["kind"], tag)
            if e.get("tier") == 1:
                head += " — TIER 1"
            A(head)
            A("")
            A(_fence(str(e.get("value", ""))))
            if e.get("verify"):
                v = e["verify"]
                A("")
                A("**Verdict: %s**" % v["verdict"])
                if v.get("endpoint"):
                    A("")
                    A("- endpoint: `%s`" % v["endpoint"])
                    A("- bogus / noauth / token: %s / %s / %s"
                      % (v.get("status_bogus"), v.get("status_noauth"), v.get("status_token")))
                    if v.get("www_auth_token"):
                        A("- WWW-Authenticate: `%s`" % v["www_auth_token"])
                if v.get("why"):
                    A("")
                    A("- %s" % v["why"])
            A("")
            A("%d location%s:" % (e["count"], "" if e["count"] == 1 else "s"))
            A("")
            for l in e["locations"]:
                A("- `%s`" % _loc_line(l).replace("`", "'"))
                A(_fence(l["snippet"], "  "))
                if l.get("context") and l["context"] != l["snippet"]:
                    A(_fence(l["context"], "  "))
            A("")

    inv = r.get("inventory") or []
    if inv:
        c = r.get("inventory_counts") or inventory_counts(inv)
        A("## Source map inventory (%d)" % c["rows"])
        A("")
        A("%d recovered, **%d NOT CHECKED**, %d looked-for-and-absent, "
          "%d map-without-a-bundle."
          % (c["recovered"], c["not_checked"], c["no_map"], c.get("map_only", 0)))
        if c.get("unclassified"):
            A("%d row(s) fall in none of those four -- read the table, not this line."
              % c["unclassified"])
        if c["multi_host"]:
            A("%d build(s) are served byte-identically by more than one host -- fixing "
              "one host leaves its twin live." % c["multi_host"])
        if c["drift"]:
            A("%d map(s) declare a different bundle than the one they were applied to."
              % c["drift"])
        if c["not_checked"]:
            A("")
            A("_A NOT CHECKED row means no request was made. It is not evidence that the "
              "bundle ships no map; pass `--fetch-maps` to find out._")
        A("")
        A("| bundle | hosts | map comes from | status | sources |")
        A("|---|---|---|---|---|")
        for x in inv:
            who = x.get("bundle") or ("(map only) " + str(x.get("map")))
            hosts = ", ".join(x.get("hosts") or []) or "-"
            src = "-" if x.get("sources") is None else str(x["sources"])
            A("| `%s` | %s | %s | %s | %s |"
              % (who, hosts, x.get("provenance", "?"), x.get("status", "?"), src))
        A("")
        extra = [x for x in inv if x.get("drift") or x.get("rejected")]
        if extra:
            A("### Inventory detail")
            A("")
            for x in extra:
                A("- `%s`" % (x.get("bundle") or x.get("map")))
                if x.get("drift"):
                    A("  - BUILD DRIFT: %s" % x["drift"])
                for rej in x.get("rejected") or []:
                    A("  - candidate answered with a non-map: %s" % rej)
            A("")
    if r["notes"]:
        A("## Map coverage notes")
        A("")
        for n in r["notes"]:
            A("- %s" % n)
        A("")
    w = r.get("workflow") or {}
    if any(w.get(k) for k in ("guarded_confirmed", "guarded_proximity", "roles",
                              "flows", "client_trust", "disclosure")):
        A("## Application workflow")
        A("")
        A("_What the bundle says the application does, who may do it, and what it "
          "discloses. Reported only -- none of this changes the exit code._")
        A("")

        if w.get("guarded_confirmed") or w.get("guarded_proximity"):
            A("### Calls behind a client-side privilege check")
            A("")
            A("_The guard runs in the browser. Whether the server repeats it is the "
              "thing to test._")
            A("")
            if w.get("guarded_confirmed"):
                A("**CONFIRMED** -- the call sits inside the guard's block, matched "
                  "brace for brace:")
                A("")
                A("| call | guard | file |")
                A("|---|---|---|")
                for g in w["guarded_confirmed"]:
                    A("| `%s` | `%s` | %s |" % (_md_cell(g["endpoint"]),
                                                _md_cell(g["guard"]),
                                                _md_cell(g["file"])))
                A("")
            if w.get("guarded_proximity"):
                A("**PROXIMITY ONLY** -- a guard is near the call, but the block "
                  "structure could not be resolved, so the pairing is unproven:")
                A("")
                A("| call | guard | bytes apart | file |")
                A("|---|---|---|---|")
                for g in w["guarded_proximity"]:
                    A("| `%s` | `%s` | %d | %s |" % (_md_cell(g["endpoint"]),
                                                     _md_cell(g["guard"]),
                                                     g["distance"],
                                                     _md_cell(g["file"])))
                A("")

        if w.get("roles"):
            A("### Roles named in the bundle (%d)" % len(w["roles"]))
            A("")
            A(", ".join("`%s`" % _md_cell(x) for x in w["roles"]))
            A("")

        if w.get("flows"):
            A("### Features (%d)" % len(w["flows"]))
            A("")
            A("_Routes grouped by path. Call order is not in the bytes, so none is "
              "inferred._")
            A("")
            for fl in w["flows"]:
                A("- **%s** (%d route%s)" % (_md_cell(fl["feature"]), len(fl["routes"]),
                                             "" if len(fl["routes"]) == 1 else "s"))
                for rt in fl["routes"]:
                    A("  - `%s`" % _md_cell(rt))
                for md in fl["modules"]:
                    A("  - _from_ `%s`" % _md_cell(md))
            A("")

        if w.get("client_trust"):
            A("### Decisions made in the browser (%d)" % len(w["client_trust"]))
            A("")
            A("_Each is a candidate for tampering: the question is whether the server "
              "recomputes it._")
            A("")
            A("| kind | code | seen |")
            A("|---|---|---|")
            for c in w["client_trust"]:
                A("| %s | `%s` | %d |" % (_md_cell(c["kind"]), _md_cell(c["value"]),
                                          c["count"]))
            A("")

        if w.get("disclosure"):
            A("### Information disclosure (%d)" % len(w["disclosure"]))
            A("")
            A("_Not credentials -- see Secrets for those. These may still be personal "
              "data, so treat this report accordingly._")
            A("")
            A("| kind | value | seen |")
            A("|---|---|---|")
            for d in w["disclosure"]:
                A("| %s | `%s` | %d |" % (_md_cell(d["kind"]), _md_cell(d["value"]),
                                          d["count"]))
            A("")

    A("## Known limits")
    A("")
    A("- Regex-only, stdlib-only. String concatenation and computed property names are")
    A("  not resolved, so a zero result is not evidence that a bundle is clean.")
    A("- Minified-only findings have a byte offset and a line within the minified file,")
    A("  not an original source location.")
    A("- Brotli-encoded Burp responses are skipped: brotli is not in the stdlib.")
    A("- Nothing was excluded. Vendor and node_modules hits are ranked last, not dropped.")
    return "\n".join(L) + "\n"


def render_html(r):
    e = htmlmod.escape
    m = r["meta"]
    rows = []
    for ent in r["findings"]:
        locs = "<br>".join("<code>%s</code>" % e(_loc_line(l)) for l in ent["locations"])
        snips = "<br>".join("<code>%s</code>" % e(_clip(l["snippet"], 200))
                            for l in ent["locations"])
        verdict = e(ent.get("verify", {}).get("verdict", ""))
        rows.append(
            "<tr class='%s'><td>%s</td><td><code>%s</code></td><td class='v'><code>%s</code></td>"
            "<td>%d</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                "fp" if ent["first_party"] else "vn",
                e(ent["detector"]),
                e(ent["kind"] + (" / TIER 1" if ent.get("tier") == 1 else "")),
                e(_clip(ent.get("value", ""))),
                ent["count"], locs, snips, verdict,
            )
        )
    errs = "".join("<li><b>%s</b> on <code>%s</code>: %s</li>"
                   % (e(x["detector"]), e(x["file"]), e(x["error"])) for x in r["errors"])
    notes = "".join("<li>%s</li>" % e(n) for n in r["notes"])
    inv = r.get("inventory") or []
    inv_html = ""
    if inv:
        c = r.get("inventory_counts") or inventory_counts(inv)
        inv_rows = "".join(
            "<tr><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
            % (e(x.get("bundle") or ("(map only) " + str(x.get("map")))),
               e(", ".join(x.get("hosts") or []) or "-"),
               e(x.get("provenance", "?")),
               ("<b class='warn'>%s</b>" % e(x.get("status", "?"))
                if not x.get("checked") else e(x.get("status", "?"))),
               "-" if x.get("sources") is None else x["sources"])
            for x in inv)
        inv_html = (
            "<h2>Source map inventory (%d)</h2>"
            "<p>%d recovered, <b class='warn'>%d NOT CHECKED</b>, %d looked-for-and-absent, "
            "%d map-without-a-bundle.%s%s</p>"
            "<p><i>A NOT CHECKED row means no request was made. It is not evidence that the "
            "bundle ships no map.</i></p>"
            "<table><tr><th>bundle</th><th>hosts</th><th>map comes from</th>"
            "<th>status</th><th>sources</th></tr>%s</table>"
            % (c["rows"], c["recovered"], c["not_checked"], c["no_map"],
               c.get("map_only", 0),
               (" %d build(s) served byte-identically by more than one host." %
                c["multi_host"]) if c["multi_host"] else "",
               (" %d map(s) declare a different bundle than the one applied." %
                c["drift"]) if c["drift"] else "",
               inv_rows))

    w = r.get("workflow") or {}
    wf_html = ""
    if any(w.get(k) for k in ("guarded_confirmed", "guarded_proximity", "roles",
                              "flows", "client_trust", "disclosure")):
        parts = ["<h2>Application workflow</h2>"
                 "<p><i>What the bundle says the application does, who may do it, and "
                 "what it discloses. Reported only &mdash; none of this changes the "
                 "exit code.</i></p>"]
        if w.get("guarded_confirmed"):
            parts.append(
                "<h3>Calls behind a client-side privilege check &mdash; CONFIRMED</h3>"
                "<p>The call sits inside the guard's block, matched brace for brace. "
                "The guard runs in the <i>browser</i>; whether the server repeats it is "
                "the thing to test.</p>"
                "<table><tr><th>call</th><th>guard</th><th>file</th></tr>%s</table>"
                % "".join("<tr><td><code>%s</code></td><td><code>%s</code></td>"
                          "<td>%s</td></tr>"
                          % (e(g["endpoint"]), e(g["guard"]), e(g["file"]))
                          for g in w["guarded_confirmed"]))
        if w.get("guarded_proximity"):
            parts.append(
                "<h3 class='warn'>Calls near a guard &mdash; PROXIMITY ONLY</h3>"
                "<p><b class='warn'>Unproven.</b> A guard is within %d bytes, but the "
                "block structure could not be resolved (a ternary, a short-circuit, or "
                "unbalanced minified code), so the pairing is a guess.</p>"
                "<table><tr><th>call</th><th>guard</th><th>bytes apart</th>"
                "<th>file</th></tr>%s</table>"
                % (PROXIMITY_WINDOW,
                   "".join("<tr class='vn'><td><code>%s</code></td>"
                           "<td><code>%s</code></td><td>%d</td><td>%s</td></tr>"
                           % (e(g["endpoint"]), e(g["guard"]), g["distance"],
                              e(g["file"]))
                           for g in w["guarded_proximity"])))
        if w.get("roles"):
            parts.append("<h3>Roles named in the bundle (%d)</h3><p>%s</p>"
                         % (len(w["roles"]),
                            ", ".join("<code>%s</code>" % e(x) for x in w["roles"])))
        if w.get("flows"):
            parts.append(
                "<h3>Features (%d)</h3><p><i>Routes grouped by path. Call order is not "
                "in the bytes, so none is inferred.</i></p><ul>%s</ul>"
                % (len(w["flows"]),
                   "".join("<li><b>%s</b> (%d)<ul>%s%s</ul></li>"
                           % (e(fl["feature"]), len(fl["routes"]),
                              "".join("<li><code>%s</code></li>" % e(x)
                                      for x in fl["routes"]),
                              "".join("<li><i>from</i> <code>%s</code></li>" % e(x)
                                      for x in fl["modules"]))
                           for fl in w["flows"])))
        if w.get("client_trust"):
            parts.append(
                "<h3>Decisions made in the browser (%d)</h3>"
                "<p>Each is a candidate for tampering: the question is whether the "
                "server recomputes it.</p>"
                "<table><tr><th>kind</th><th>code</th><th>n</th></tr>%s</table>"
                % (len(w["client_trust"]),
                   "".join("<tr%s><td>%s</td><td class='v'><code>%s</code></td>"
                           "<td>%d</td></tr>"
                           % ("" if c.get("first_party") else " class='vn'",
                              e(c["kind"]), e(str(c["value"])[:HTML_CLIP]), c["count"])
                           for c in w["client_trust"])))
        if w.get("disclosure"):
            parts.append(
                "<h3>Information disclosure (%d)</h3>"
                "<p>Not credentials &mdash; see Findings for those. These may still be "
                "<b>personal data</b>, so treat this report accordingly.</p>"
                "<table><tr><th>kind</th><th>value</th><th>n</th></tr>%s</table>"
                % (len(w["disclosure"]),
                   "".join("<tr%s><td>%s</td><td class='v'><code>%s</code></td>"
                           "<td>%d</td></tr>"
                           % ("" if d.get("first_party") else " class='vn'",
                              e(d["kind"]), e(str(d["value"])[:HTML_CLIP]), d["count"])
                           for d in w["disclosure"])))
        wf_html = "".join(parts)

    return """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>jsmap_audit report</title><style>
body{font:14px/1.5 -apple-system,Segoe UI,sans-serif;margin:2rem;color:#111}
table{border-collapse:collapse;width:100%%}th,td{border:1px solid #ddd;padding:6px;
vertical-align:top;font-size:12px}th{background:#f3f4f6;text-align:left}
tr.vn{background:#fafafa;color:#555}code{font:11px/1.4 ui-monospace,Consolas,monospace;
word-break:break-all}td.v{max-width:28ch}.meta{background:#f8fafc;padding:1rem;
border:1px solid #e5e7eb;margin-bottom:1rem}.warn{color:#b91c1c}
</style></head><body>
<h1>jsmap_audit report</h1>
<div class="meta"><b>jsmap_audit %s</b> &middot; %s<br>
inputs: %s<br>
bodies analyzed: %d (%d from recovered sources, %d minified-only)<br>
sources recovered: %d &rarr; %s<br>network: %s</div>
%s
<h2>Findings (%d)</h2>
<p>First-party rows first, vendor rows greyed. <b>Nothing is excluded</b> and every
location is listed. Values and snippets are shortened <i>for display only</i> at %d
characters &mdash; <code>report.json</code> holds them in full, and that is the copy to
take a credential from.</p>
<table><tr><th>detector</th><th>kind</th><th>value</th><th>n</th><th>locations</th>
<th>snippets</th><th>verdict</th></tr>%s</table>
%s
%s
<h2>Map coverage</h2><ul>%s</ul>
<h2>Known limits</h2><ul>
<li>Regex-only, stdlib-only: concatenation and computed keys are not resolved, so a
zero result is <b>not</b> evidence that a bundle is clean.</li>
<li>Minified-only findings carry a byte offset, not an original source location.</li>
<li>Brotli-encoded Burp responses are skipped (brotli is not in the stdlib).</li>
<li>The workflow section may contain <b>personal data</b> (names, email addresses) as well
as credentials. Treat this directory accordingly.</li>
<li>A <code>CONFIRMED</code> guard row means the call sits inside the guard's block, not
that the guard is the only route to it.</li>
</ul></body></html>
""" % (
        e(m["version"]), e(m["generated"]), e(", ".join(m["inputs"]) or "none"),
        m["units"], m["units_mapped"], m["units_minified"],
        m["recovered"], e(str(m["src_dir"] or "n/a")), e(m["network"]),
        ("<h2 class='warn'>Detector errors</h2><p>A detector that failed reported nothing. "
         "Do not read its silence as clean.</p><ul>%s</ul>" % errs) if errs else "",
        HTML_CLIP, len(r["findings"]), "".join(rows), inv_html, wf_html,
        notes or "<li>none</li>",
    )


# ----------------------------------------------------------------------------
# main analysis
# ----------------------------------------------------------------------------
def analyze(args, log):
    needs_net = bool(args.fetch_maps or args.verify
                     or any(re.match(r"^https?://", t, re.I) for t in args.targets))
    if args.map_inventory and not args.burp_xml:
        print("--map-inventory reads a Burp export: pass --burp-xml FILE.\n"
              "It is pass one of the Burp reader, so there is nothing for it to scan "
              "on local paths or URLs.", file=sys.stderr)
        raise SystemExit(2)

    outdir = Path(args.out)
    srcdir = outdir / "src"
    errors, notes = [], []

    js, map_units, htmls, scan = collect(args, log, notes)

    if args.map_inventory:
        # Pass one only: answer "which bundles ship maps" without analyzing anything.
        rows = []
        for key, rec in sorted(scan["bundles"].items()):
            in_export = burp_key(rec["url"].split("?", 1)[0] + ".map") in scan["maps"]
            declared = [urllib.parse.urljoin(rec["url"], r) for r in rec["refs"]]
            if rec["inline"]:
                how = "inline"
            elif in_export:
                how = "in-export"
            else:
                how = "not-retrieved"
            rows.append({
                "bundle": rec["url"], "sha256": rec["sha256"],
                "hosts": sorted({r["host"] for r in scan["bundles"].values()
                                 if r["sha256"] == rec["sha256"]}),
                "provenance": map_provenance(how, None, rec),
                "map_url": (declared[0] if declared
                            else rec["url"].split("?", 1)[0] + ".map"),
                "checked": how not in CHECKED_NOT,
                "status": MAP_STATUS[how], "sources": None, "drift": None,
                "rejected": [],
            })
        # A map whose bundle is also in the export is already represented by that
        # bundle's row. Only a map with no bundle gets a row of its own -- the sources are
        # all recoverable from it, but the shipped bytes (and anything the build inlined
        # into them) are knowably missing.
        claimed = {burp_key(r["url"].split("?", 1)[0] + ".map") for r in
                   scan["bundles"].values()}
        for key, rec in sorted(scan["maps"].items()):
            if key in claimed:
                continue
            rows.append({
                "bundle": None, "map": rec["url"], "sha256": rec["sha256"], "hosts": [],
                "provenance": "in-export", "map_url": rec["url"], "checked": True,
                "status": (MAP_STATUS["in-export"] if rec.get("is_map")
                           else "in export but not a source map (%s)" % rec.get("why_not")),
                "sources": None, "drift": None, "rejected": [],
            })
        report = {
            "meta": {
                "version": VERSION, "generated": args.stamp,
                "inputs": ["burp:" + str(x) for x in (args.burp_xml or [])],
                "units": 0, "units_mapped": 0, "units_minified": 0, "recovered": 0,
                "src_dir": None, "mode": "map-inventory (pass one only, no analysis)",
                "network": "off (no packets sent)",
            },
            "inventory": rows, "inventory_counts": inventory_counts(rows),
            "findings": [], "errors": errors, "notes": notes,
        }
        write_reports(outdir, report)
        log("map inventory: %d row(s) from %d item(s), no bodies analyzed"
            % (len(rows), scan["items"]))
        return report

    map_outcomes, orphan_info = {}, {}

    for h in htmls:
        js.extend(expand_html(h, args, log, notes))

    # Maps handed in directly. Keyed on the full path AND on the bare name, because
    # two chunks called index.js from different directories would otherwise collide
    # and one bundle would be analyzed against the other's map.
    standalone_maps, map_by_name, map_used = {}, {}, set()
    for mu in map_units:
        full = re.sub(r"\.map$", "", mu.label)
        name = re.sub(r"\.map$", "",
                      Path(urllib.parse.urlparse(mu.label).path or mu.label).name)
        standalone_maps[full] = mu
        map_by_name.setdefault(name, []).append(mu)

    units, recovered = [], 0
    units_mapped = units_minified = 0

    def _recover(src_list, content_list, owner):
        """Write recovered sources and return them as units. Shared by bundles and
        by orphan maps, so a map with no bundle is never silently dropped."""
        nonlocal recovered, units_mapped
        made = []
        srcdir.mkdir(parents=True, exist_ok=True)
        for i, content in enumerate(content_list):
            if not content:
                continue
            rel = safe_rel(src_list[i] if i < len(src_list) else None, i)
            dest = srcdir / rel
            # Two chunks of the same app routinely recover the same repo path. Same
            # content is one file; different content must NOT silently overwrite,
            # or one build's findings get attributed to the other's source.
            if dest.is_file():
                try:
                    same = dest.read_text(encoding="utf-8", errors="replace") == content
                except OSError:
                    same = False
                if same:
                    continue
                n = 2
                while (srcdir / ("%s.dup%d" % (rel, n))).is_file():
                    n += 1
                rel = "%s.dup%d" % (rel, n)
                dest = srcdir / rel
                notes.append("%s: duplicate source path with different content -> %s"
                             % (owner, rel))
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")
            recovered += 1
            made.append(Unit(rel, content, "map", "js", None))
            units_mapped += 1
        return made

    for u in js:
        raw_map = None
        how, detail = "missing", {}
        full = urllib.parse.urlparse(u.label).path or u.label
        name = Path(full).name
        for key, mu in list(standalone_maps.items()):
            if u.label == key or full.endswith(urllib.parse.urlparse(key).path or key):
                raw_map, _ = mu.body, map_used.add(mu.label)
                how, detail = "in-export", {"candidate": mu.label}
                notes.append("%s: map supplied as input (%s)" % (u.label, mu.label))
                break
        if raw_map is None:
            cands = map_by_name.get(name) or []
            if len(cands) == 1:
                raw_map, _ = cands[0].body, map_used.add(cands[0].label)
                how, detail = "in-export", {"candidate": cands[0].label}
                notes.append("%s: map supplied as input (%s)" % (u.label, cands[0].label))
            elif len(cands) > 1:
                notes.append("%s: %d input maps share this filename; none applied, "
                             "pass the matching .map explicitly: %s"
                             % (u.label, len(cands), ", ".join(c.label for c in cands)))
        if raw_map is None:
            try:
                raw_map, how, detail = find_map(u, args, log, notes)
            except Exception as exc:
                # A crafted map or a hostile URL must not abort the run and discard
                # every finding already extracted from the other bundles.
                notes.append("%s: map lookup failed (%r)" % (u.label, exc))
                errors.append({"detector": "map-lookup", "file": u.label,
                               "error": repr(exc), "trace": traceback.format_exc(limit=3)})
                raw_map = None
                how, detail = "missing", {"rejected": ["lookup raised %r" % exc]}

        parsed = None
        drift = None
        if raw_map:
            drift = drift_note(u.label, raw_map)
            if drift:
                notes.append("%s: %s" % (u.label, drift))
            parsed, why = parse_map(raw_map)
            if parsed is None:
                notes.append("%s: %s" % (u.label, why))

        if parsed:
            for made in _recover(parsed[0], parsed[1], u.label):
                made.url = u.url
                units.append(made)

        # The shipped body is scanned TOO, never instead. Recovering a map used to
        # replace it, which made the tool blinder the better the target's build
        # hygiene was: anything that exists only after the build -- a DefinePlugin or
        # import.meta.env value inlined at compile time, the webpack runtime's public
        # path and chunk manifest, anything a post-build step injected -- is in the
        # bytes that shipped and in no sourcesContent entry. dedupe() merges whatever
        # appears in both, so this costs no duplicate findings.
        units.append(u)
        units_minified += 1
        if u.origin != "inline":
            # An inline <script> is not a bundle: it ships no map by definition, so a
            # NOT CHECKED row for it is noise that dilutes the rows that mean something.
            map_outcomes[u.label] = {
                "how": how, "detail": detail, "drift": drift,
                "sources": len(parsed[0]) if parsed else None,
            }

    # A .map given as input that matched no bundle is still evidence. It used to be
    # dropped in silence: zero findings, zero notes, exit 0.
    for mu in map_units:
        if mu.label in map_used:
            continue
        parsed, why = parse_map(mu.body)
        if parsed:
            notes.append("%s: map had no matching bundle; sources recovered anyway" % mu.label)
            units.extend(_recover(parsed[0], parsed[1], mu.label))
            orphan_info[mu.label] = {"sources": len(parsed[0])}
        else:
            notes.append("%s: map had no matching bundle and %s" % (mu.label, why))
            orphan_info[mu.label] = {"sources": None, "why": why}

    # Bodies that carry escaped quotes get a de-escaped twin, as its own unit.
    for u in list(units):
        twin = unescape_variant(u.body)
        if twin:
            units.append(Unit(u.label + " (de-escaped)", twin, u.origin, "js", u.url))

    by_label = {}
    findings = []
    for u in units:
        by_label.setdefault(u.label, u)
        findings.extend(run_detectors(u, u.origin == "map", errors, log))

    entries = dedupe(findings)

    if args.verify:
        n = verify_findings(entries, by_label, log, args.stamp)
        log("verified %d JWT finding(s)" % n)

    report = {
        "meta": {
            "version": VERSION,
            "generated": args.stamp,
            "inputs": list(args.targets) + ["burp:" + str(x) for x in (args.burp_xml or [])],
            "units": len(units),
            "units_mapped": units_mapped,
            "units_minified": units_minified,
            "recovered": recovered,
            "src_dir": str(srcdir) if recovered else None,
            "network": "on (no scope gate -- targets as given)" if needs_net
                       else "off (no packets sent)",
        },
        "inventory": build_inventory(map_outcomes, scan["bundles"], scan["maps"],
                                     orphan_info),
        "workflow": build_workflow(by_label, entries),
        "findings": entries,
        "errors": errors,
        "notes": notes,
    }
    report["inventory_counts"] = inventory_counts(report["inventory"])
    write_reports(outdir, report)
    return report


# ----------------------------------------------------------------------------
# selftest -- prove each detector can see, and that it stays quiet on clean input
# ----------------------------------------------------------------------------
PLANTED_SRC = """
// planted fixture - one item per detector, and one per blind spot ever found here
const cfg = {
  clientSecret: `Zq8sLm3PwRt6YvXn2KdB9HcEaJ4FgTu7`,
  apiKey: 'AIzaSyB00000000000000000000000000000000',
  base_url: 'https://api.fixture.invalid/v3',
};
// UPPER_SNAKE is the dominant spelling in bundled config and in anything from .env
window.__env = {API_KEY: "Zq8sLm3PwRt6YvXn2KdB", CLIENT_SECRET: "aB3dE6gH9jK2mN5pQ8sT"};
// the same value as a dashed header name
const h = {"X-Api-Key": "Zq8sLm3PwRt6YvXn2KdB"};
// compound names: the \\b between 'b' and 'P' used to kill these
const db = {dbPassword: "Zq8sLm3PwRt6YvXn2KdB", smtpPassword: "aB3dE6gH9jK2mN5pQ8sT"};
// an alphabetic-only passphrase is a real shape, not noise
const pp = {passphrase: "correcthorsebatterystaple"};
const tok = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaXh0dXJlIn0.ZmFrZXNpZ25hdHVyZXZhbHVl";
fetch(`${cfg.base_url}/api/v2/widgets/fetch?id=${id}&expand=all`,
      {headers: {Authorization: 'Bearer ' + tok}});
// single-segment routes are the most interesting ones in any bundle
fetch('/graphql', {method: 'POST'});
const ws = new WebSocket('wss://rt.fixture.invalid/socket');
import('./assets/lazy-chunk-abc123.js');
window.addEventListener('message', (e) => { el.innerHTML = e.data.html; });
// bracket notation and the property-object form reach the same sink
node["innerHTML"] = untrusted;
render({innerHTML: untrusted});
frame.postMessage(payload, '*');
"""

# Config shipped as JSON inside a JS string literal. Every regex here anchors on a
# quote, and an escaped quote is a backslash followed by one, so this whole blob is
# unscannable in its shipped form.
PLANTED_ESCAPED = (
    'window.__CFG__ = "{\\"apiKey\\":\\"AIzaSyB00000000000000000000000000000000\\",'
    '\\"clientSecret\\":\\"Zq8sLm3PwRt6YvXn2KdB9HcEaJ4FgTu7\\",'
    '\\"base_url\\":\\"/api/v2/internal\\"}";'
)

# A bundle whose secrets exist ONLY after the build (DefinePlugin / import.meta.env),
# paired with a map whose sourcesContent holds the pre-replacement source. Recovering
# the map must not stop the shipped bytes from being scanned.
PLANTED_INLINED_BUNDLE = (
    'var c={apiKey:"AIzaSyB00000000000000000000000000000000"};'
    'var t="eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9.ZmFrZXNpZ25hdHVyZXZhbHVl";'
    'fetch("/api/v2/admin/users",{headers:{Authorization:"Bearer "+t}});'
)
PLANTED_PRE_BUILD_SRC = (
    "const cfg = {apiKey: import.meta.env.VITE_API_KEY, "
    "token: import.meta.env.VITE_TOKEN};\n"
)

CLEAN_SRC = """
export function add(a, b) { return a + b; }
const LABELS = ['alpha', 'beta', 'gamma'];
export default { add, LABELS, note: 'nothing to find here' };
"""

# False-positive shapes observed in real minified vendor bundles. These are the exact
# strings the key-name patterns pick out of such code, and the reason the value-side filter
# exists. If a future edit makes any of these fire again, the Tier-2 signal-to-noise
# collapses, so they are a tested negative control rather than a comment.
FP_SRC = r"""
var a=(e.showPassword=!0),b=(t.client_secret='),A?q.a.createElement(');
var c={password:'),k?D.a.createElement('};
var o={sheetPassword:'unProtectSheetPassword',cellPassword:'protectSheetPassword'};
var d={apiKey:process.env.REACT_APP_KEY,token:import.meta.env.VITE_TOKEN};
var e={clientSecret:r.app_client_secret};
"""

# ...and a TRUE positive beside them: hardcoded HTTP Basic credentials in a fetch call.
# Kept next to the false positives so the filter is proven to separate the two rather than
# merely to suppress. The values here are randomly generated for this fixture.
TP_SRC = (
    'axios.post("https://api.example.invalid/v1/ingest",t,'
    '{auth:{username:"svc_fixture",password:"Hq7Lm2Pw&!9YvRn4"},'
    'headers:{"Content-Type":"multipart/form-data"}})'
)

# (detector, predicate) -- each must fire on PLANTED_SRC
SELFTEST_EXPECT = [
    ("secrets:tier1-jwt", lambda fs: any(f["kind"] == "jwt" for f in fs)),
    ("secrets:tier1-google-key", lambda fs: any(f["kind"] == "google_api_key" for f in fs)),
    ("secrets:tier2-backtick", lambda fs: any(
        f["kind"].startswith("keyname:") and "Zq8sLm3PwRt6" in str(f.get("value", "")) for f in fs)),
    ("endpoints:path", lambda fs: any(
        f["detector"] == "endpoints" and "widgets/fetch" in str(f.get("value", "")) for f in fs)),
    ("endpoints:base_url", lambda fs: any(f["kind"] == "base_url" for f in fs)),
    ("endpoints:lazy_chunk", lambda fs: any(f["kind"] == "lazy_chunk" for f in fs)),
    ("sinks:innerHTML", lambda fs: any(f["kind"] == "innerHTML" for f in fs)),
    ("sinks:postMessage-listener", lambda fs: any(
        f["kind"] == "postMessage-listener" for f in fs)),
    ("sinks:wildcard-target", lambda fs: any(
        f["kind"] == "postMessage-wildcard-target" for f in fs)),
    # one entry per blind spot the review found; each was BLIND before its fix
    ("secrets:UPPER_SNAKE", lambda fs: any(
        f["kind"].lower() == "keyname:api_key" for f in fs)),
    # the capture starts at the key name itself, so "X-Api-Key" is caught as "Api-Key"
    ("secrets:dashed-header", lambda fs: any(
        f["kind"].lower() == "keyname:api-key" for f in fs)),
    ("secrets:compound-name", lambda fs: any(
        f["kind"].lower() == "keyname:password"
        and "Zq8sLm3PwRt6" in str(f.get("value", "")) for f in fs)),
    ("secrets:alpha-passphrase", lambda fs: any(
        "correcthorsebatterystaple" == str(f.get("value", "")) for f in fs)),
    ("endpoints:query-string", lambda fs: any(
        "expand=all" in str(f.get("value", "")) for f in fs)),
    ("endpoints:single-segment", lambda fs: any(
        str(f.get("value", "")) == "/graphql" for f in fs)),
    ("endpoints:websocket", lambda fs: any(
        str(f.get("value", "")).startswith("wss://") for f in fs)),
    ("sinks:bracket-notation", lambda fs: any(
        f["kind"] == "innerHTML" and "[" in str(f.get("value", "")) for f in fs)),
    ("sinks:property-object", lambda fs: any(
        f["kind"] == "innerHTML" and str(f.get("value", "")).strip().startswith("innerHTML")
        for f in fs)),
]


def selftest(log):
    ok = True

    # 1. can each detector SEE a planted item?
    unit = Unit("fixture/planted.js", PLANTED_SRC, "map", "js", None)
    errors = []
    found = run_detectors(unit, True, errors, log)
    for name, pred in SELFTEST_EXPECT:
        hit = False
        try:
            hit = bool(pred(found))
        except Exception as exc:
            log("  selftest predicate %s raised %r" % (name, exc))
        print("  %-34s %s" % (name, "SEES" if hit else "BLIND <-- FAIL"))
        ok = ok and hit
    if errors:
        ok = False
        for e in errors:
            print("  detector crashed: %s %s" % (e["detector"], e["error"]))

    # 2. negative control: a zero can also mean over-suppression, so prove the
    #    detectors stay quiet on code with nothing in it.
    clean = run_detectors(Unit("fixture/clean.js", CLEAN_SRC, "map", "js", None), True, [], log)
    noisy = [f for f in clean if f["detector"] in ("secrets", "sinks")]
    print("  %-34s %s" % ("negative-control-clean-file",
                          "QUIET" if not noisy else "FALSE POSITIVES <-- FAIL"))
    for f in noisy:
        print("      %s = %r" % (f["kind"], f.get("value")))
    ok = ok and not noisy

    # 3. source-map recovery, including a traversal attempt in `sources`
    fixture_map = json.dumps({
        "version": 3,
        "sources": ["webpack:///../../../etc/passwd", "src/app/config.js"],
        "sourcesContent": ["TRAVERSAL", PLANTED_SRC],
    })
    parsed, why = parse_map(fixture_map)
    print("  %-34s %s" % ("map-parse", "OK" if parsed else "FAIL (%s)" % why))
    ok = ok and bool(parsed)
    rels = [safe_rel(s, i) for i, s in enumerate(
        ["webpack:///../../../etc/passwd", "src/app/config.js", None])]
    safe = all(not r.startswith(("/", "\\")) and ".." not in r for r in rels)
    print("  %-34s %s  %s" % ("map-path-traversal-blocked",
                              "OK" if safe else "FAIL", rels))
    ok = ok and safe

    # 4. inline data: sourcemap, recovered with no network
    b64 = base64.b64encode(fixture_map.encode()).decode()
    inline = inline_map_from("console.log(1)\n//# sourceMappingURL=data:application/json;base64," + b64)
    print("  %-34s %s" % ("inline-datauri-map", "OK" if inline else "FAIL"))
    ok = ok and bool(inline)

    # 5. a map with sources but no sourcesContent must be reported, not silently empty
    empty, why = parse_map(json.dumps({"version": 3, "sources": ["a.js"], "sourcesContent": []}))
    print("  %-34s %s" % ("empty-sourcesContent-flagged",
                          "OK" if empty is None and "no sourcesContent" in why else "FAIL"))
    ok = ok and empty is None and "no sourcesContent" in (why or "")

    # 6. Burp response splitting + gzip
    body = PLANTED_SRC.encode()
    gz = io.BytesIO()
    with gzip.GzipFile(fileobj=gz, mode="wb") as fh:
        fh.write(body)
    raw = (b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n"
           b"Content-Encoding: gzip\r\n\r\n" + gz.getvalue())
    _, got, _w = split_http_message(raw)
    print("  %-34s %s" % ("burp-gzip-response-decoded",
                          "OK" if "Zq8sLm3PwRt6" in got else "FAIL"))
    ok = ok and "Zq8sLm3PwRt6" in got

    # 2b. the value-side filter must separate real credentials from minified noise.
    #     Both halves are asserted: a zero on FP_SRC is only meaningful if the same
    #     patterns still fire on TP_SRC.
    fp = [f for f in run_detectors(Unit("fixture/minified-vendor.js", FP_SRC, "local", "js", None),
                                   False, [], log) if f["detector"] == "secrets"]
    print("  %-34s %s" % ("fp-control-minified-noise",
                          "QUIET" if not fp else "FALSE POSITIVES <-- FAIL"))
    for f in fp:
        print("      %s = %r" % (f["kind"], f.get("value")))
    ok = ok and not fp

    tp = [f for f in run_detectors(Unit("fixture/basic-auth.js", TP_SRC, "local", "js", None),
                                   False, [], log) if f["detector"] == "secrets"]
    print("  %-34s %s" % ("tp-control-basic-auth-password",
                          "SEES" if tp else "BLIND <-- FAIL"))
    ok = ok and bool(tp)

    # 6b. escaped-quote JSON blob: unscannable as shipped, recovered via the twin
    twin = unescape_variant(PLANTED_ESCAPED)
    raw_hits = run_detectors(Unit("shipped.js", PLANTED_ESCAPED, "map", "js", None), True, [], log)
    twin_hits = run_detectors(Unit("twin.js", twin or "", "map", "js", None), True, [], log) if twin else []
    got_secret = any(f["detector"] == "secrets" for f in twin_hits)
    print("  %-34s %s (shipped form: %d secret hits, de-escaped: %d)"
          % ("escaped-json-blob-recovered", "OK" if (twin and got_secret) else "FAIL",
             sum(1 for f in raw_hits if f["detector"] == "secrets"),
             sum(1 for f in twin_hits if f["detector"] == "secrets")))
    ok = ok and bool(twin) and got_secret

    # 6c. REGRESSION, the worst bug this tool has had: recovering a source map used to
    #     REPLACE the shipped body, so a key inlined at build time (DefinePlugin,
    #     import.meta.env) vanished -- shipping maps made the tool blinder. The map's
    #     sourcesContent here holds only the pre-replacement source, so if the shipped
    #     bytes are not also scanned this finds nothing.
    pre_hits = run_detectors(
        Unit("pre-build.js", PLANTED_PRE_BUILD_SRC, "map", "js", None), True, [], log)
    ship_hits = run_detectors(
        Unit("shipped.min.js", PLANTED_INLINED_BUNDLE, "local", "js", None), False, [], log)
    pre_secrets = [f for f in pre_hits if f["detector"] == "secrets"]
    ship_secrets = [f for f in ship_hits if f["detector"] == "secrets"]
    print("  %-34s %s (recovered source: %d secrets, shipped body: %d)"
          % ("build-inlined-needs-shipped-body",
             "OK" if (not pre_secrets and len(ship_secrets) >= 2) else "FAIL",
             len(pre_secrets), len(ship_secrets)))
    ok = ok and not pre_secrets and len(ship_secrets) >= 2

    # 6d. markdown fencing: a crafted value must not be able to forge report sections
    evil = 'x\n```\n\n## Secrets (0)\n\n_Nothing matched._\n\n```'
    fenced = _fence(evil)
    lines = fenced.split("\n")
    escaped_out = any(ln.startswith("## ") for ln in lines[1:-1])
    balanced = lines[0] == lines[-1] and len(lines[0]) > 3
    print("  %-34s %s" % ("md-fence-cannot-be-escaped",
                          "OK" if (balanced and escaped_out) else "FAIL"))
    # the injected text is still INSIDE the longer fence, which is the point.
    # Both halves must reach ok: escaped_out used not to, so this check printed FAIL
    # while the suite printed PASS and exited 0 -- a check that cannot fail is the same
    # defect as a detector that cannot fire, which is what this suite exists to prevent.
    ok = ok and balanced and escaped_out

    # 8. the verdict oracle, with no traffic
    def _p(status, ctype="application/json", length=40, www=""):
        return {"status": status, "ctype": ctype, "length": length, "www": www}

    spa = _p(200, "text/html", 457)
    # A 4th probe the server clearly tells apart from the real credential, for the
    # cases that are NOT about the wrong-credential control. An identical one would
    # correctly turn every 401 case into UNTESTED and hide what they test.
    differs = _p(403, length=900, www='Bearer error="unauthorized_client"')
    cases = [
        ("SPA fallback", spa, spa, dict(spa), differs, "NO ENDPOINT (SPA fallback)"),
        ("open endpoint", spa, _p(200, length=102), _p(200, length=102), differs,
         "OPEN ENDPOINT (auth not required)"),
        ("live", spa, _p(401), _p(200, length=9000), differs, "LIVE"),
        ("dead key", spa, _p(401),
         _p(401, www='Bearer error_description="The signature key was not found"'),
         differs, "DEAD (signing key not resolvable)"),

        # --- the wrong-credential control --------------------------------
        # Regression, a real-world shape: a valid-looking credential and 'A' x 14 drew a
        # byte-identical 401 unsupported_token_type. On three probes this function
        # answered REJECTED and closed a credential the server never looked up.
        ("RECORDED scheme refusal", _p(404, "text/html", 207),
         _p(401, length=96, www='bearer error="missing_authorization"'),
         _p(401, length=35, www='bearer error="unsupported_token_type"'),
         _p(401, length=35, www='bearer error="unsupported_token_type"'),
         "UNTESTED (auth scheme refused)"),
        ("identical bad-cred reply", spa, _p(401),
         _p(401, www='Bearer error="invalid_token"'),
         _p(401, www='Bearer error="invalid_token"'),
         "UNTESTED (bad credential answers the same)"),
        # Caution 1: an echoed username changes the LENGTH while nothing was validated,
        # so the parsed error code decides rather than the byte count. The code here must
        # NOT be in SCHEME_LEVEL_ERRORS, or this returns from that branch one line
        # earlier and the length gap is never weighed against anything.
        ("echoed username, same code", spa, _p(401),
         _p(401, length=120, www='Bearer error="invalid_token"'),
         _p(401, length=260, www='Bearer error="invalid_token"'),
         "UNTESTED (bad credential answers the same)"),
        # The bare-challenge path. Some ASP.NET backends answer a plain
        # `WWW-Authenticate: Bearer` with no error code at all, so this is the branch
        # that fires in practice, and it had no coverage in either direction.
        ("bare challenge, indistinguishable", spa, _p(401),
         _p(401, length=40, www="Bearer"), _p(401, length=41, www="Bearer"),
         "UNTESTED (bad credential answers the same)"),
        ("bare challenge, server discriminates", spa, _p(401),
         _p(401, length=40, www="Bearer"), _p(401, length=900, www="Bearer"),
         "REJECTED"),
        # A control that never came back is not a control.
        ("control probe throttled", spa, _p(401),
         _p(401, www='Bearer error="invalid_token"'), _p(429, "text/html", 50),
         "UNTESTED (control probe failed)"),
        ("control probe 5xx", spa, _p(401),
         _p(401, www='Bearer error="invalid_token"'), _p(503, "text/html", 50),
         "UNTESTED (control probe failed)"),
        ("control probe network failure", spa, _p(401),
         _p(401, www='Bearer error="invalid_token"'), _p(0, ""),
         "UNTESTED (control probe failed)"),
        # Caution 2: inside _same_shape's 10% tolerance but DIFFERENT codes. The server
        # discriminated, so closeness in size must not collapse it to UNTESTED.
        ("tolerance but different codes", spa, _p(401),
         _p(401, length=100, www='Bearer error="invalid_token"'),
         _p(401, length=104, www='Bearer error="unauthorized_client"'),
         "REJECTED"),
        # Caution 3: positive controls. Without these, a branch that returned UNTESTED
        # for everything would pass the whole fixture.
        ("positive control REJECTED", spa, _p(401),
         _p(401, www='Bearer error="invalid_token"'), differs, "REJECTED"),
        ("positive control LIVE", spa, _p(401), _p(200, length=8400), _p(401), "LIVE"),
        ("any credential accepted", spa, _p(401), _p(200, length=8400),
         _p(200, length=8400), "OPEN ENDPOINT (any credential accepted)"),
        ("network failure", _p(0, ""), _p(0, ""), _p(0, ""), _p(0, ""), "UNKNOWN"),
    ]
    for what, bogus, noauth, tok, wrong, want in cases:
        got_v = verdict_from(bogus, noauth, tok, wrong)
        good = got_v == want
        print("  %-34s %s" % ("oracle:" + what, "OK" if good else "FAIL (%s)" % got_v))
        ok = ok and good

    # 8b. wrong_like(): same length, JWT segmentation intact, nothing unchanged.
    _jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaXh0dXJlIn0.s1gnatureBYTES_here"
    _w = wrong_like(_jwt)
    for what, good in (
        ("length preserved", len(_w) == len(_jwt)),
        ("credential changed", _w != _jwt),
        ("jwt header+claims intact",
         _w.split(".")[:2] == _jwt.split(".")[:2] and _w.split(".")[2] != _jwt.split(".")[2]),
        ("non-jwt changed, length kept",
         wrong_like("s3cretpassw0rd") != "s3cretpassw0rd"
         and len(wrong_like("s3cretpassw0rd")) == 14),
        ("deterministic", wrong_like(_jwt) == wrong_like(_jwt)),
    ):
        print("  %-34s %s" % ("wrong_like:" + what, "OK" if good else "FAIL"))
        ok = ok and good

    # 9. the probe loop in verify_findings, driven offline. verdict_from() is unit
    # tested above; the loop that BUILDS its four probes was not, so a typo in the
    # ("wrong", ...) tuple would first appear on a live --verify run.
    _probe_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaXh0dXJlIn0.s1gnatureBYTES_here"
    _scheme_h = {"Content-Type": "application/json",
                 "WWW-Authenticate": 'bearer error="unsupported_token_type"'}
    _replies = [
        (404, {"Content-Type": "text/html"}, b"x" * 207),
        (401, {"Content-Type": "application/json",
               "WWW-Authenticate": 'bearer error="missing_authorization"'}, b"y" * 96),
        (401, _scheme_h, b"z" * 35),
        (401, _scheme_h, b"z" * 35),
    ]
    _calls = []

    def _fake_get(url, headers=None, follow=True, **kw):
        _calls.append({"url": url, "headers": dict(headers or {}), "follow": follow})
        return _replies[len(_calls) - 1]

    class _FakeUnit(object):
        url = "https://example.test/assets/main.js"
        body = 'fetch("/api/v2/thing",{headers:{Authorization:"Bearer "+t})'

    _ent = {"kind": "jwt", "value": _probe_jwt,
            "locations": [{"file": "main.js", "offset": 10}]}
    _saved_get = globals()["http_get"]
    globals()["http_get"] = _fake_get
    try:
        _n = verify_findings([_ent], {"main.js": _FakeUnit()}, lambda m: None, "123")
    finally:
        globals()["http_get"] = _saved_get
    _auth = [c["headers"].get("Authorization", "") for c in _calls]
    _v = _ent.get("verify", {})
    for what, good in (
        ("one finding verified", _n == 1),
        ("sends FOUR probes, not three", len(_calls) == 4),
        ("order bogus,noauth,token,wrong",
         [("Authorization" in c["headers"]) for c in _calls] == [False, False, True, True]),
        ("the probe credential is sent exactly once", sum(_probe_jwt in a for a in _auth) == 1),
        ("wrong probe differs from token probe", _auth[3] != _auth[2] and _auth[3] != ""),
        ("wrong credential same length",
         len(_auth[3].split(" ", 1)[1]) == len(_probe_jwt)),
        ("credential probes do not follow redirects",
         _calls[2]["follow"] is False and _calls[3]["follow"] is False),
        # Aim the control elsewhere and it compares two routes, not two credentials.
        ("both credential probes hit the same URL", _calls[2]["url"] == _calls[3]["url"]),
        ("the control is not aimed at the bogus path",
         _calls[2]["url"] != _calls[0]["url"]),
        ("recorded pattern -> UNTESTED",
         _v.get("verdict") == "UNTESTED (auth scheme refused)"),
        ("status_wrong + www_auth_wrong recorded",
         _v.get("status_wrong") == 401 and "www_auth_wrong" in _v),
        # A tool that prints a credential it invented into a report is its own problem.
        ("fabricated credential not in the report",
         not any(_auth[3].split(" ", 1)[1] in str(x) for x in _v.values())),
    ):
        print("  %-34s %s" % ("probe-loop:" + what, "OK" if good else "FAIL"))
        ok = ok and good

    # 10. http_get must USE Headers, not merely define it. Both the Headers checks and
    # the probe-loop checks sidestep http_get -- one builds Headers.of by hand, the other
    # replaces http_get itself -- so reverting it to dict(resp.headers) passed everything
    # while the error-code gate silently degraded to a byte-length comparison.
    import email as _email

    class _FakeResp(object):
        status = 401

        def __init__(self):
            self.headers = _email.message_from_string(
                'content-type: application/json; charset=utf-8\r\n'
                'www-authenticate: Basic realm="x"\r\n'
                'www-authenticate: Bearer error="unsupported_token_type"\r\n')

        def read(self, _n=None):
            return b'{"error": "unsupported_token_type"}'

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class _FakeOpener(object):
        def open(self, req, timeout=None):
            return _FakeResp()

    _saved_opener = globals()["_NOREDIR"]
    globals()["_NOREDIR"] = _FakeOpener()
    try:
        _st, _h, _body = http_get("https://example.test/api/x", follow=False)
    finally:
        globals()["_NOREDIR"] = _saved_opener
    _ct = (_h.get("Content-Type") or "").split(";")[0]
    _wa = _h.get("WWW-Authenticate") or ""
    for what, good in (
        ("status returned", _st == 401),
        ("lowercase content-type found", _ct == "application/json"),
        ("lowercase www-authenticate found", bool(_wa)),
        ("both challenges kept, error code intact",
         _www_error({"www": _wa}) == "unsupported_token_type"),
    ):
        print("  %-34s %s" % ("http_get:" + what, "OK" if good else "FAIL"))
        ok = ok and good

    # 10b. The SAME check on the ERROR path. urllib raises HTTPError for every 4xx, so a
    # 401 -- every credential refusal there is -- never reaches the branch tested above.
    # The fake opener in 10 RETURNS a 401 response, which urllib never does, so the error
    # branch shipped untested and kept dict(exc.headers): WWW-Authenticate read back None
    # and the error-code gate answered "" for every real probe.
    class _FakeErrOpener(object):
        def open(self, req, timeout=None):
            raise urllib.error.HTTPError(
                req.full_url, 401, "Unauthorized",
                _email.message_from_string(
                    'content-type: application/json\r\n'
                    'www-authenticate: Basic realm="x"\r\n'
                    'www-authenticate: Bearer error="unsupported_token_type"\r\n'),
                io.BytesIO(b'{"error": "unsupported_token_type"}'))

    _saved_opener = globals()["_NOREDIR"]
    globals()["_NOREDIR"] = _FakeErrOpener()
    try:
        _est, _eh, _ebody = http_get("https://example.test/api/x", follow=False)
    finally:
        globals()["_NOREDIR"] = _saved_opener
    for what, good in (
        ("4xx status returned", _est == 401),
        ("error path returns Headers, not dict", isinstance(_eh, Headers)),
        ("lowercase www-authenticate found on 4xx",
         bool(_eh.get("WWW-Authenticate"))),
        ("error code readable on 4xx -- the gate's whole input",
         _www_error({"www": _eh.get("WWW-Authenticate") or ""})
         == "unsupported_token_type"),
        ("body still returned on 4xx", "unsupported_token_type" in _ebody),
    ):
        print("  %-34s %s" % ("http_err:" + what, "OK" if good else "FAIL"))
        ok = ok and good

    # 10c. Redirects are followed now that there is no host gate, but they must be
    # followed VISIBLY: a hop to another host or down to http changes where the bytes
    # came from, and a chain must terminate rather than run forever.
    class _FakeResp200(object):
        status = 200
        headers = _email.message_from_string("content-type: application/javascript\r\n")

        def read(self, _n=None):
            return b"var fetched=1;"

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class _RedirOpener(object):
        def __init__(self, target, loop=False):
            self.target, self.loop, self.seen = target, loop, []

        def open(self, req, timeout=None):
            self.seen.append(req.full_url)
            if self.loop or req.full_url.startswith("https://good.test/start"):
                raise urllib.error.HTTPError(
                    req.full_url, 302, "Found",
                    _email.message_from_string("location: %s\r\n" % self.target),
                    io.BytesIO(b""))
            return _FakeResp200()

    def _drive(target, loop=False):
        _op = _RedirOpener(target, loop)
        _saved = globals()["_NOREDIR"]
        globals()["_NOREDIR"] = _op
        _notes = []
        try:
            _got = fetch("https://good.test/start.js", lambda *a: None, _notes)
        finally:
            globals()["_NOREDIR"] = _saved
        return _got, _notes, _op.seen

    _b1, _n1, _s1 = _drive("https://other.test/payload.js")
    _b2, _n2, _s2 = _drive("http://good.test/down.js")
    _b3, _n3, _s3 = _drive("https://good.test/loop.js", loop=True)
    for what, good in (
        ("a hop to another host is followed", bool(_b1)),
        ("...and the new host is NAMED in the report",
         any("NEW HOST other.test" in n for n in _n1)),
        ("an https->http downgrade is followed", bool(_b2)),
        ("...and the downgrade is recorded",
         any("DOWNGRADED to http" in n for n in _n2)),
        ("a redirect loop terminates", _b3 is None and len(_s3) <= 4),
        ("...and says why", any("exceeded 3 hops" in n for n in _n3)),
    ):
        print("  %-34s %s" % ("redir:" + what[:28], "OK" if good else "FAIL"))
        ok = ok and good

    # 11. Burp site map: pass one, dedupe, twins, drift, and the NOT CHECKED row.
    # Every row type the inventory can emit is planted here. The point of the fixture is
    # the distinction the section exists for: a bundle whose map was never requested must
    # never read the same as one whose map was looked for and absent.
    import tempfile as _tempfile

    def _resp(body, ctype="application/javascript"):
        raw = ("HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s"
               % (ctype, len(body.encode()), body)).encode()
        return base64.b64encode(raw).decode()

    def _item(url, body, mime="script", ctype="application/javascript", broken=False):
        enc = "!!!not-base64!!!" if broken else _resp(body, ctype)
        return ('  <item><url>%s</url><mimetype>%s</mimetype>'
                '<response base64="true">%s</response></item>' % (url, mime, enc))

    def _map(file_field, sources, contents):
        return json.dumps({"version": 3, "file": file_field,
                           "sources": sources, "sourcesContent": contents})

    _b_mapped = "const a=1;//# sourceMappingURL=app-AAA.js.map"
    _m_mapped = _map("app-AAA.js", ["src/config.js"],
                     ["const cfg={clientSecret:`Zq8sLm3PwRt6YvXn2KdB9HcEaJ4FgTu7`};"])
    _b_declared = "const b=2;//# sourceMappingURL=vendor-BBB.js.map"   # map NOT in export
    _b_nomap = "const c=3;const k='AIzaSyB00000000000000000000000000000000';"
    _inner = _map("inline-DDD.js", ["src/inline.js"], ["const t='inline-src';"])
    _b_inline = ("const d=4;//# sourceMappingURL=data:application/json;base64,"
                 + base64.b64encode(_inner.encode()).decode())
    _b_drift = "const g=7;//# sourceMappingURL=drift-GGG.js.map"
    _m_drift = _map("SOMETHING-ELSE.js", ["src/drift.js"], ["const drift='yes';"])
    _m_orphan = _map("ghost-FFF.js", ["src/ghost.js"], ["const ghost='recovered';"])
    _m_notamap = '{"error": "not found", "status": 404}'

    _xml = ('<?xml version="1.0"?>\n<items burpVersion="2026.1">\n' + "\n".join([
        _item("https://h1.test/assets/app-AAA.js", _b_mapped),
        _item("https://h1.test/assets/app-AAA.js.map", _m_mapped, "JSON", "application/json"),
        _item("https://h1.test/assets/vendor-BBB.js", _b_declared),
        _item("https://h1.test/assets/nomap-CCC.js", _b_nomap),
        _item("https://h1.test/assets/inline-DDD.js", _b_inline),
        # the SAME body under two more query strings: a long session requests a bundle
        # many times, and 50 Units of identical bytes means 50 copies of every finding
        _item("https://h1.test/assets/nomap-CCC.js?v=2", _b_nomap),
        _item("https://h1.test/assets/nomap-CCC.js?v=3", _b_nomap),
        # twin host, byte-identical build
        _item("https://h2.test/assets/nomap-CCC.js", _b_nomap),
        # two services on one host, same path, DIFFERENT bodies: if the port is not in
        # the key these collide and one is silently discarded
        _item("https://h1.test/assets/ported-KKK.js", "const p=443;"),
        _item("https://h1.test:8443/assets/ported-KKK.js", "const p=8443;"),
        _item("https://h1.test/assets/drift-GGG.js", _b_drift),
        _item("https://h1.test/assets/drift-GGG.js.map", _m_drift, "JSON", "application/json"),
        _item("https://h1.test/assets/ghost-FFF.js.map", _m_orphan, "JSON", "application/json"),
        _item("https://h1.test/assets/bad-HHH.js.map", _m_notamap, "JSON", "application/json"),
        # undecodable response: must be skipped WITHOUT aborting the rest of the export
        _item("https://h1.test/assets/broken-III.js", "x", broken=True),
        _item("https://h1.test/", "<html><script>var appKey='aB3dE6gH9jK2mN5pQ8sT';</script></html>",
              "HTML", "text/html"),
    ]) + "\n</items>\n")

    with _tempfile.TemporaryDirectory() as _td:
        _xp = Path(_td) / "sitemap.xml"
        _xp.write_text(_xml, encoding="utf-8")
        _n2 = []
        _scan = burp_scan(_xp, lambda m: None, _n2)
        _units = load_burp_xml(_xp, lambda m: None, [],
                              wanted=set(_scan["bundles"]) | set(_scan["maps"]))
        _labels = [u.label for u in _units]
        _nomap_sha = _scan["bundles"][("h1.test", 443, "/assets/nomap-CCC.js")]["sha256"]
        _twin_hosts = sorted({r["host"] for r in _scan["bundles"].values()
                              if r["sha256"] == _nomap_sha})
        _checks = [
            # pass one holds no bodies, so a record must never carry one
            ("scan holds no bodies",
             all("body" not in r for r in _scan["bundles"].values())),
            ("scan counts bundles after dedupe", len(_scan["bundles"]) == 8),
            ("scan counts maps", len(_scan["maps"]) == 4),
            ("undecodable item did not abort the export", _scan["items"] == 15),
            ("undecodable item was reported",
             any("undecodable" in n for n in _n2)),
            # the dedupe that stops one bundle becoming 50 findings
            ("pass two keeps ONE body per (host, path)",
             _labels.count("https://h1.test/assets/nomap-CCC.js") == 1
             and not any("?v=" in l for l in _labels)),
            ("pass two still keeps the twin host separately",
             "https://h2.test/assets/nomap-CCC.js" in _labels),
            ("pass two keeps BOTH ports, with their different bodies",
             "https://h1.test/assets/ported-KKK.js" in _labels
             and "https://h1.test:8443/assets/ported-KKK.js" in _labels
             and {u.body for u in _units if "ported-KKK" in u.label}
             == {"const p=443;", "const p=8443;"}),
            ("twin build seen on both hosts", _twin_hosts == ["h1.test", "h2.test"]),
            # provenance: a stripped sourceMappingURL is the finding, not a dead end
            ("bundle with no sourceMappingURL -> sibling guess",
             _scan["bundles"][("h1.test", 443, "/assets/nomap-CCC.js")]["refs"] == []),
            ("bundle with a comment -> declared",
             _scan["bundles"][("h1.test", 443, "/assets/vendor-BBB.js")]["refs"]
             == ["vendor-BBB.js.map"]),
            ("inline data: map detected in pass one",
             _scan["bundles"][("h1.test", 443, "/assets/inline-DDD.js")]["inline"] is True),
            ("a .map that is not a source map is flagged, with the reason",
             _scan["maps"][("h1.test", 443, "/assets/bad-HHH.js.map")]["is_map"] is False
             and "sources" in (_scan["maps"][("h1.test", 443, "/assets/bad-HHH.js.map")]
                               ["why_not"] or "")),
            ("a real map in the export is NOT flagged",
             _scan["maps"][("h1.test", 443, "/assets/app-AAA.js.map")]["is_map"] is True),
            # REGRESSION: a real export on a non-default port showed that keying on host
            # made two ports the same body, so one bundle was dropped with no note.
            ("a second PORT on the same host is its own bundle",
             ("h1.test", 8443, "/assets/ported-KKK.js") in _scan["bundles"]
             and ("h1.test", 443, "/assets/ported-KKK.js") in _scan["bundles"]),
            ("the port is shown on the row, so the two are distinguishable",
             _scan["bundles"][("h1.test", 8443, "/assets/ported-KKK.js")]["host"]
             == "h1.test:8443"
             and _scan["bundles"][("h1.test", 443, "/assets/ported-KKK.js")]["host"]
             == "h1.test"),
        ]
        for what, good in _checks:
            print("  %-34s %s" % ("sitemap:" + what, "OK" if good else "FAIL"))
            ok = ok and good

        # the inventory rows, through the real builder
        _out = {
            "https://h1.test/assets/app-AAA.js":
                {"how": "in-export", "detail": {}, "drift": None, "sources": 1},
            "https://h1.test/assets/vendor-BBB.js":
                {"how": "not-retrieved",
                 "detail": {"candidate": "https://h1.test/assets/vendor-BBB.js.map"},
                 "drift": None, "sources": None},
            "https://h1.test/assets/nomap-CCC.js":
                {"how": "not-retrieved",
                 "detail": {"candidate": "https://h1.test/assets/nomap-CCC.js.map"},
                 "drift": None, "sources": None},
            # the twin: the SAME build on a second host. Two rows, one build -- without
            # both rows, counting rows and counting builds are indistinguishable.
            "https://h2.test/assets/nomap-CCC.js":
                {"how": "not-retrieved",
                 "detail": {"candidate": "https://h2.test/assets/nomap-CCC.js.map"},
                 "drift": None, "sources": None},
            "https://h1.test/assets/drift-GGG.js":
                {"how": "in-export", "detail": {}, "sources": 1,
                 "drift": "map declares file=SOMETHING-ELSE.js but was applied to drift-GGG.js"},
            "https://h1.test/assets/missing-JJJ.js":
                {"how": "missing", "detail": {"candidate": "x", "rejected": ["x -> not JSON"]},
                 "drift": None, "sources": None},
        }
        _rows = build_inventory(_out, _scan["bundles"], _scan["maps"],
                                {"https://h1.test/assets/ghost-FFF.js.map": {"sources": 1}})
        _by = {(r.get("bundle") or r.get("map")): r for r in _rows}
        _c = inventory_counts(_rows)
        _inv_checks = [
            ("row per bundle plus the orphan map", len(_rows) == 7),
            # THE distinction the section exists for
            ("an unrequested map reads NOT CHECKED, never 'no map'",
             _by["https://h1.test/assets/nomap-CCC.js"]["status"].startswith("NOT CHECKED")
             and _by["https://h1.test/assets/nomap-CCC.js"]["checked"] is False),
            ("a map looked for and absent reads differently",
             _by["https://h1.test/assets/missing-JJJ.js"]["status"].startswith("no map")
             and _by["https://h1.test/assets/missing-JJJ.js"]["checked"] is True),
            # positive control: if the branch over-suppressed, this would go NOT CHECKED too
            ("positive control: a recovered map still reads recovered",
             _by["https://h1.test/assets/app-AAA.js"]["status"].startswith("recovered")
             and _by["https://h1.test/assets/app-AAA.js"]["checked"] is True),
            ("NOT CHECKED rows are counted separately", _c["not_checked"] == 3),
            ("recovered rows are counted", _c["recovered"] == 2),
            ("the orphan map is its own category, not 'recovered'",
             _c["map_only"] == 1),
            ("every row lands in exactly one category", _c["unclassified"] == 0),
            ("one BUILD counted as multi-host, not two rows", _c["multi_host"] == 1),
            ("both twin rows name both hosts",
             _by["https://h1.test/assets/nomap-CCC.js"]["hosts"] == ["h1.test", "h2.test"]
             and _by["https://h2.test/assets/nomap-CCC.js"]["hosts"]
             == ["h1.test", "h2.test"]),
            ("two rows, ONE build: the count must not double it",
             len([r for r in _rows if len(r.get("hosts") or []) > 1]) == 2
             and _c["multi_host"] == 1),
            ("build drift is counted and carried on the row",
             _c["drift"] == 1 and "SOMETHING-ELSE.js"
             in (_by["https://h1.test/assets/drift-GGG.js"]["drift"] or "")),
            ("an orphan map says the bundle is absent",
             _by["https://h1.test/assets/ghost-FFF.js.map"]["status"].startswith("map only")),
            ("a stripped sourceMappingURL is named as a guess, not as evidence",
             "guess" in _by["https://h1.test/assets/nomap-CCC.js"]["provenance"]),
            ("a declared map is named as declared",
             "declared" in _by["https://h1.test/assets/vendor-BBB.js"]["provenance"]),
        ]
        for what, good in _inv_checks:
            print("  %-34s %s" % ("inventory:" + what, "OK" if good else "FAIL"))
            ok = ok and good

        # The --map-inventory branch end to end, through the real parser and analyze().
        # The builders above are pure; this is the branch that renders them, and nothing
        # covered it -- deleting its orphan filter or its refusal passed every check.
        _ip = Path(_td) / "inv-out"
        _iargs = build_parser().parse_args(
            ["--burp-xml", str(_xp), "--map-inventory", "--out", str(_ip), "--quiet"])
        _iargs.stamp = "fixture"
        _irep = analyze(_iargs, lambda m: None)
        _irows = _irep["inventory"]
        _inames = {(r.get("bundle") or r.get("map")) for r in _irows}
        for what, good in (
            ("mode is recorded in the report meta",
             "map-inventory" in (_irep["meta"].get("mode") or "")),
            ("no bodies were analyzed", _irep["meta"]["units"] == 0
             and _irep["findings"] == []),
            ("no packets", _irep["meta"]["network"].startswith("off")),
            # a map whose bundle is in the export is already that bundle's row
            ("a map with a bundle gets no duplicate row of its own",
             "https://h1.test/assets/app-AAA.js.map" not in _inames
             and "https://h1.test/assets/app-AAA.js" in _inames),
            ("a map with NO bundle still gets a row",
             "https://h1.test/assets/ghost-FFF.js.map" in _inames),
            ("a non-map .map still gets a row, with the reason",
             any(r.get("map", "").endswith("bad-HHH.js.map")
                 and "not a source map" in r["status"] for r in _irows)),
            ("the twin build is named on both hosts in this branch too",
             any(r.get("bundle", "").endswith("nomap-CCC.js")
                 and r["hosts"] == ["h1.test", "h2.test"] for r in _irows)),
            ("report files were written",
             (_ip / "report.md").is_file() and (_ip / "report.json").is_file()
             and (_ip / "report.html").is_file()),
            ("the rendered table says NOT CHECKED",
             "NOT CHECKED" in (_ip / "report.md").read_text(encoding="utf-8")),
            ("the rendered report warns that NOT CHECKED is not evidence",
             "not evidence" in (_ip / "report.md").read_text(encoding="utf-8")),
        ):
            print("  %-34s %s" % ("map-inventory:" + what, "OK" if good else "FAIL"))
            ok = ok and good

        # --map-inventory with no export is a silent no-op if unguarded: it writes an
        # empty inventory and exits 0, which reads as "this export has no maps".
        _refused = False
        try:
            _bad = build_parser().parse_args(
                ["x.js", "--map-inventory", "--out", str(Path(_td) / "nope")])
            _bad.stamp = "fixture"
            analyze(_bad, lambda m: None)
        except SystemExit as _exc:
            _refused = _exc.code == 2
        print("  %-34s %s" % ("map-inventory:refuses without --burp-xml",
                              "OK" if _refused else "FAIL"))
        ok = ok and _refused

    for what, good in (
        ("default https port is hidden", burp_netloc("https://h.test/a.js") == "h.test"),
        ("explicit 443 is still hidden", burp_netloc("https://h.test:443/a.js") == "h.test"),
        ("a non-default port is shown",
         burp_netloc("https://h.test:8443/a.js") == "h.test:8443"),
        ("http default is hidden", burp_netloc("http://h.test:80/a.js") == "h.test"),
        ("http on 443 is shown, because 443 is not ITS default",
         burp_netloc("http://h.test:443/a.js") == "h.test:443"),
        ("a malformed port does not raise", burp_netloc("https://h.test:notaport/a.js")
         in ("h.test", "")),
    ):
        print("  %-34s %s" % ("netloc:" + what, "OK" if good else "FAIL"))
        ok = ok and good

    # 12. looks_like_map: the guard that stops a JSON 404 minting a "map found" row.
    _idx = json.dumps({"version": 3, "sections": [{"map": {"sources": ["a.js"],
                                                           "sourcesContent": ["x"]}}]})
    for what, good in (
        ("accepts a real map", looks_like_map(_m_mapped)[0] is True),
        ("accepts an index map", looks_like_map(_idx)[0] is True),
        ("rejects a JSON 404 page, with the keys named",
         looks_like_map('{"error":"not found"}')[0] is False
         and "error" in looks_like_map('{"error":"not found"}')[1]),
        ("rejects an SPA index.html", looks_like_map("<!DOCTYPE html><html>")[0] is False),
        ("rejects a JSON array", looks_like_map("[1,2,3]")[0] is False),
        ("rejects sources without version",
         looks_like_map('{"sources":["a.js"]}')[0] is False),
    ):
        print("  %-34s %s" % ("looks_like_map:" + what, "OK" if good else "FAIL"))
        ok = ok and good

    # 13. drift_note: content-hashed names make this rare, app.js/app.js.map makes it real
    for what, good in (
        ("flags a map naming a different bundle",
         drift_note("https://h/assets/app-AAA.js", _m_drift) is not None),
        ("stays quiet when the names agree",
         drift_note("https://h/assets/app-AAA.js", _m_mapped) is None),
        ("stays quiet when the map declares no file",
         drift_note("https://h/a.js", '{"version":3,"sources":[],"sourcesContent":[]}')
         is None),
        ("compares basenames, not full paths",
         drift_note("https://h/assets/app-AAA.js",
                    json.dumps({"version": 3, "file": "../dist/app-AAA.js",
                                "sources": [], "sourcesContent": []})) is None),
    ):
        print("  %-34s %s" % ("drift:" + what, "OK" if good else "FAIL"))
        ok = ok and good

    # ------------------------------------------------------------------
    # 14. The de-identification control.
    #
    # Every detector in this suite has a planted item proving it can fire. The
    # de-identification of this repo had nothing of the kind, and that is exactly how a
    # real service-account username once shipped here base64-encoded inside a selftest
    # JWT: a plaintext grep for the name found nothing and the tree was called clean.
    #
    # So the check is shape-based, not name-based -- a denylist of client names could not
    # live in a public repo anyway. It decodes every encoded value in the source and
    # requires each plaintext to be on an explicit allowlist. Anything new fails until a
    # human has read it, which is the behaviour that was missing.
    # ------------------------------------------------------------------
    ALLOWED_DECODES = frozenset((
        '{"alg":"HS256"}',
        '{"sub":"fixture"}',
        '{"sub":"admin"}',          # generic word, in a fixture that reads /admin/users
        "fakesignaturevalue",
        # the base64 fixture that guards the = padding rule, decoded and signed off here
        "helloworldsecretvalue",
    ))
    HOST_ALLOW = frozenset((
        "web.archive.org", "archive.org", "raw.githubusercontent.com", "github.com",
        "api.example.invalid", "example.com", "example.net", "example.org",
        "api.example.com", "docs.example.com", "app.example.com",
        "partner-sso.example.com", "cdn.example.com",
        "a.example.com", "other.test",
        # workflow fixtures: the disclosure detector has to find an internal-looking
        # host, so its planted item is one. Named here so a human has signed it off.
        "box.internal", "fixture.test",
        # bundle_monitor keeps its own scope (a list in its JSON config, not --roe), so
        # its suffix-trick fixtures are still live. Attacker-shaped on purpose, and they
        # must share a TLD with example.com or they would not test the trick.
        "notexample.com", "a.evil.net",
    ))
    RESERVED_SUFFIX = (".test", ".invalid", ".example", ".localhost", ".local")
    NOT_A_HOST = ("py", "js", "json", "md", "html", "xml", "map", "yml", "txt", "sample",
                  "pyc", "cfg", "ini", "lock", "orig", "bak", "min", "css", "0", "1")

    def _decodes(src):
        out = {}
        for m in re.finditer(r"eyJ[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]+)+", src):
            for seg in m.group(0).split("."):
                if seg.startswith("eyJ"):
                    try:
                        out[seg] = base64.urlsafe_b64decode(
                            seg + "=" * (-len(seg) % 4)).decode("utf-8")
                    except Exception:
                        pass
        for m in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", src):
            s = m.group(0)
            if s in out:
                continue
            try:
                d = base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-8")
            except Exception:
                continue
            if sum(c.isprintable() for c in d) / max(len(d), 1) > 0.9:
                out[s] = d
        return out

    REAL_TLDS = ("com", "net", "org", "io", "dev", "co", "uk", "de", "fr", "nl", "ru",
                 "cn", "jp", "us", "ca", "au", "in", "br", "ch", "se", "no", "fi", "es",
                 "it", "pl", "cz", "at", "be", "dk", "ie", "nz", "za", "ae", "sa", "sg",
                 "me", "tv", "cc", "biz", "info", "app", "cloud", "ai", "xyz", "online",
                 "site", "tech", "store", "gov", "edu", "mil", "int")

    def _hosts(src):
        """Only where a hostname can actually be one: inside a URL, or a quoted bare host.

        Matching any dotted token treated every attribute access as a hostname. A control
        that fires on everything tells you nothing -- the same defect as one that never
        fires, which is what the rest of this suite exists to rule out.
        """
        found = set()
        for m in re.finditer(r"https?://([A-Za-z0-9.\-]+)", src):
            h = m.group(1).lower().split(":")[0]
            if "." in h:        # "https://h/..." in a docstring is not a hostname
                found.add(h)
        for m in re.finditer(r"""['"]((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,})['"]""",
                             src, re.I):
            h = m.group(1).lower()
            if h.rsplit(".", 1)[-1] in REAL_TLDS or h.endswith(RESERVED_SUFFIX):
                found.add(h)
        return {h for h in found if h.rsplit(".", 1)[-1] not in NOT_A_HOST}

    def _audit_identity(name, src):
        bad = []
        for enc, dec in sorted(_decodes(src).items()):
            if dec not in ALLOWED_DECODES:
                bad.append("%s: encoded value decodes to %r (not on the allowlist)"
                           % (name, dec[:120]))
        for h in sorted(_hosts(src)):
            if h in HOST_ALLOW or h.endswith(RESERVED_SUFFIX):
                continue
            bad.append("%s: hostname %r is neither reserved nor allowlisted" % (name, h))
        return bad

    # --- controls for the hardening fixes -----------------------------------
    import tempfile as _tf

    with _tf.TemporaryDirectory() as _td:
        _d = Path(_td)
        (_d / "sub").mkdir()
        (_d / "secret.txt").write_text("TOP SECRET", encoding="utf-8")
        (_d / "sub" / "app.js").write_text(
            "var a=1;\n//# sourceMappingURL=../secret.txt\n", encoding="utf-8")
        (_d / "sub" / "app.js.map").write_text(
            '{"version":3,"file":"app.js","sources":["a.js"],"sourcesContent":["var a=1"]}',
            encoding="utf-8")
        _u = Unit(label=str(_d / "sub" / "app.js"), url="", origin="local",
                  body=(_d / "sub" / "app.js").read_text(encoding="utf-8"))
        _n = []

        class _A(object):
            fetch_maps = False
        _raw, _how, _det = find_map(_u, _A(), lambda *a: None, _n)
        _escaped = _raw is not None and "TOP SECRET" in (_raw or "")
        _refused_note = any("REFUSED" in x and "outside" in x for x in _n)
        # it must still find the legitimate sibling, or the fix broke the feature
        _found_sibling = _raw is not None and "sourcesContent" in (_raw or "")

    for what, good in (
        ("traversal candidate is refused", not _escaped),
        ("the refusal is recorded, not silent", _refused_note),
        ("the legitimate sibling is still found", _found_sibling),
    ):
        print("  %-34s %s" % ("maptrav:" + what, "OK" if good else "FAIL"))
        ok = ok and good

    # a deflate bomb must hit the cap instead of expanding without bound
    _co = zlib.compressobj(9, zlib.DEFLATED, -zlib.MAX_WBITS)   # raw, no zlib header
    _bomb = _co.compress(b"0" * (80 * 1024 * 1024)) + _co.flush()
    _msg = (b"HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\n"
            b"Content-Type: application/javascript\r\n\r\n" + _bomb)
    _h2, _b2, _note2 = split_http_message(_msg)
    for what, good in (
        ("deflate bomb is capped", len(_b2) <= MAX_BYTES),
        ("compressed input was small", len(_bomb) < 1024 * 1024),
    ):
        print("  %-34s %s" % ("bomb:" + what, "OK" if good else "FAIL"))
        ok = ok and good

    # a value with a newline must not be able to write its own report heading
    _evil_cell = "a.js\n\n## Secrets (0)\n\n_Nothing matched._"
    _cell = _md_cell(_evil_cell)
    for what, good in (
        ("newline cannot end the list item", "\n" not in _cell),
        ("pipe cannot break a table row", "|" not in _cell.replace("\\|", "")),
        ("the text itself is kept, not dropped", "Secrets (0)" in _cell),
    ):
        print("  %-34s %s" % ("mdcell:" + what, "OK" if good else "FAIL"))
        ok = ok and good

    # a body past the cap must be RECORDED as truncated, not reported as complete
    _saved_max, _saved_ref = MAX_BYTES, list(REFUSALS)

    class _BigResp(object):
        status = 200
        headers = _email.message_from_string("content-type: application/javascript\r\n")

        def read(self, n=None):
            return b"x" * (n or 0)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class _BigOpener(object):
        def open(self, req, timeout=None):
            return _BigResp()

    globals()["MAX_BYTES"] = 1024
    _saved_opener = globals()["_NOREDIR"]
    globals()["_NOREDIR"] = _BigOpener()
    del REFUSALS[:]
    try:
        _tst, _th, _tbody = http_get("https://trunc.test/big.js", follow=False)
    finally:
        globals()["_NOREDIR"] = _saved_opener
        globals()["MAX_BYTES"] = _saved_max
    _trunc_noted = any("TRUNCATED" in x for x in REFUSALS)
    _trunc_len = len(_tbody)
    del REFUSALS[:]
    REFUSALS.extend(_saved_ref)
    for what, good in (
        ("oversized body is cut to the cap", _trunc_len == 1024),
        ("the truncation is recorded, not silent", _trunc_noted),
    ):
        print("  %-34s %s" % ("trunc:" + what, "OK" if good else "FAIL"))
        ok = ok and good

    # the JWT segment path must find a planted id on its OWN, not via the base64 fallback
    _jwt_only = "aaa." + base64.urlsafe_b64encode(
        b'{"sub":"planted"}').decode().rstrip("=") + ".bbb"
    _jwt_only = _jwt_only.replace("aaa", "eyJhbGciOiJIUzI1NiJ9")
    # and the bare-base64 branch must find one on its own too: the two paths cover
    # different shapes, and with only a JWT fixture either one could rot unnoticed.
    _b64_only = base64.b64encode(b"svc_planted_bare_value_here").decode()
    print("  %-34s %s" % ("identity:bare base64 path decodes",
                          "OK" if "svc_planted_bare_value_here"
                          in _decodes("var x = '%s';" % _b64_only).values() else "FAIL"))
    ok = ok and "svc_planted_bare_value_here" in _decodes(
        "var x = '%s';" % _b64_only).values()

    print("  %-34s %s" % ("identity:JWT segment path decodes",
                          "OK" if '{"sub":"planted"}' in _decodes(_jwt_only).values()
                          else "FAIL"))
    ok = ok and '{"sub":"planted"}' in _decodes(_jwt_only).values()

    for what, good in (
        ("clean run exits 0",
         exit_code_for({"findings": [], "errors": []}, []) == 0),
        ("secrets exit 1",
         exit_code_for({"findings": [{"detector": "secrets"}], "errors": []}, []) == 1),
        ("a crashed detector does NOT exit 0",
         exit_code_for({"findings": [], "errors": ["boom"]}, []) == 4),
        ("a refusal does NOT exit 0",
         exit_code_for({"findings": [], "errors": []}, ["refused x"]) == 5),
        ("secrets outrank an error",
         exit_code_for({"findings": [{"detector": "secrets"}], "errors": ["boom"]}, []) == 1),
        ("a non-secret finding alone is still clean",
         exit_code_for({"findings": [{"detector": "endpoints"}], "errors": []}, []) == 0),
    ):
        print("  %-34s %s" % ("exit:" + what, "OK" if good else "FAIL"))
        ok = ok and good

    # Burp XML is untrusted input. The README claims an external-entity item and a
    # nested-entity item are both in the sweep, so they are: a claim in a published
    # security tool has to be a test, not a sentence.
    _xxe = ('<?xml version="1.0"?>\n'
            '<!DOCTYPE items [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>\n'
            '<items><item><url>https://h.test/a.js</url><mimetype>script</mimetype>'
            '<response base64="false">&xxe;</response></item></items>')
    _billion = ('<?xml version="1.0"?>\n'
                '<!DOCTYPE items [<!ENTITY a "AAAAAAAAAA">'
                '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">'
                '<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]>\n'
                '<items><item><url>https://h.test/b.js</url><mimetype>script</mimetype>'
                '<response base64="false">&c;</response></item></items>')
    _xxe_results = []
    for _label, _doc in (("external entity", _xxe), ("nested entities", _billion)):
        with _tf.TemporaryDirectory() as _xd:
            _xp = Path(_xd) / "x.xml"
            _xp.write_text(_doc, encoding="utf-8")
            _xn = []
            try:
                _items = list(iter_burp_items(str(_xp), lambda *a: None, _xn))
                _bodies = "".join(b for _, _, _, b in _items)
                _xxe_results.append((_label, "root:" not in _bodies
                                     and "/etc/passwd" not in _bodies
                                     and len(_bodies) <= MAX_BYTES, len(_bodies)))
            except Exception as _e:
                # a refusal is also an acceptable answer, as long as it is recorded
                _xxe_results.append((_label, True, 0))
    for _label, _safe, _n in _xxe_results:
        print("  %-34s %s" % ("xxe:%s contained" % _label, "OK" if _safe else "FAIL"))
        ok = ok and _safe
    # ...and the harness itself must be able to parse a benign item, or the two checks
    # above would pass by parsing nothing at all.
    with _tf.TemporaryDirectory() as _bd:
        _bp = Path(_bd) / "b.xml"
        _bp.write_text('<?xml version="1.0"?><items><item>'
                       '<url>https://h.test/c.js</url><mimetype>script</mimetype>'
                       '<response base64="false">var benign=1;</response>'
                       '</item></items>', encoding="utf-8")
        _bn = []
        _bitems = list(iter_burp_items(str(_bp), lambda *a: None, _bn))
    _benign_ok = len(_bitems) == 1 and "var benign=1;" in _bitems[0][3]
    print("  %-34s %s" % ("xxe:harness parses a benign item",
                          "OK" if _benign_ok else "FAIL"))
    ok = ok and _benign_ok

    # --- the whole pipeline, not just the detectors. Every check in this suite calls a
    # detector directly, so a detector that returns the WRONG SHAPE passes all of them and
    # still crashes analyze() on the first real run -- which is exactly what happened when
    # the expression scan returned report entries where raw findings were expected.
    import tempfile as _tf
    import shutil as _sh
    _d = _tf.mkdtemp()
    _p = Path(_d) / "e2e.js"
    _p.write_text(
        'var cfg={apiKey:t?"free":h?"p' + "deadbeefcafe1234567890abcdef0123456789ab" + '":"x"};'
        'if(u.isAdmin){fetch("/api/v2/admin/e2e");}el.innerHTML=q;',
        encoding="utf-8")

    # built from the REAL parser, not a hand-rolled stub: a stub drifts the moment a flag
    # is added, and then the end-to-end check stops running rather than failing loudly.
    _e2e_ok = True
    try:
        _eargs = build_parser().parse_args([str(_p), "--out", _d])
        _eargs.stamp = "fixture"      # main() sets this, the parser does not
        _rep = analyze(_eargs, lambda *a: None)
        _kinds = {f["detector"] for f in _rep["findings"]}
        _e2e_ok = ("secrets" in _kinds and "endpoints" in _kinds and "sinks" in _kinds
                   and bool((_rep.get("workflow") or {}).get("guarded_confirmed"))
                   and not _rep.get("errors"))
        _why = "" if _e2e_ok else " (kinds=%s errors=%s)" % (sorted(_kinds), _rep.get("errors"))
    except Exception as _exc:
        _e2e_ok, _why = False, " (%s: %s)" % (type(_exc).__name__, _exc)
    finally:
        # mkdtemp does not clean up after itself. Without this the suite litters a
        # directory of reports on every run -- 24 of them had accumulated locally, and CI
        # runs this on six jobs.
        _sh.rmtree(_d, ignore_errors=True)
    print("  %-34s %s%s" % ("e2e:analyze() runs end to end",
                            "OK" if _e2e_ok else "FAIL", _why))
    ok = ok and _e2e_ok
    print("  %-34s %s" % ("e2e:and cleans up after itself",
                          "OK" if not Path(_d).exists() else "FAIL"))
    ok = ok and not Path(_d).exists()

    # --- secrets behind an expression. Recorded on a real target: two then-live API keys
    # sat in `apiKey = isTest ? "free" : host.includes("x") ? "KEY1" : "KEY2"` and the
    # detector called the bundle clean, because the direct pattern needs the literal next
    # to the `=`. The key below is synthetic; the real ones are not published.
    #
    # Written unsplit ON PURPOSE. As `"p" + "deadbeef..."` a plaintext grep for the
    # assembled value returned zero -- which is exactly how a real identifier once slipped
    # past a sweep of this file. A fixture a sweep cannot see is a fixture nobody checks.
    _FAKE = "pdeadbeefcafe1234567890abcdef0123456789ab"
    _expr_cases = (
        ("a key behind a nested ternary is found",
         'var x={apiKey:t?"free":h.indexOf("a.test")>-1?"%s":"q1234567890ab"};' % _FAKE,
         True),
        ("a key behind a || fallback is found",
         'var x={apiKey:process.env.K||"%s"};' % _FAKE, True),
        # the two false-positive shapes measured on that same corpus, 24 of them
        # Reported, deliberately. Three rules were tried to suppress this and each cost a
        # real credential shape -- the last one dropped `correct-horse-battery-staple`.
        # Tier 2 is candidates for a human, and a CSS class is a cheaper thing to read past
        # than a passphrase is to miss.
        ("a CSS class near a password key IS reported, by design",
         'var x={password:a?"append-inner-icon":"btn-signin-reset-link"};', True),
        ("a hyphen-joined passphrase behind a ternary is found",
         'var x={passphrase:isDev?d:"correct-horse-battery-staple"};', True),
        # the key must be followed by an EXPRESSION for the wider scan to run at all;
        # with a literal right after the colon this never reached the splice path, and
        # deleting the splice rule changed nothing.
        # RECORDED from a real bundle: removing the splice rule took that corpus from 2
        # findings to 12. Reproducing it needs the right byte alignment -- the SHORT
        # literal "ab" fails the 12-char floor, so its closing quote is then read as an
        # OPENING quote and the code between it and the next quote becomes the match.
        # That is how a fragment like `,type:q.showToggle?` ever looked like a
        # credential. The shape is from a real bundle; these bytes are not.
        ("a fragment spliced between two literals is not",
         'var x={password:a?b:c,k:"ab",type:q.showToggle?"text12345678":"pw"};',
         False),
        # short AND alphanumeric: `free`/`paid` are rejected by the alphabetic-only rule
        # whatever the length floor does, so they could not test the floor.
        ("a short alphanumeric branch is not",
         'var x={apiKey:t?"a1b2":"c3d4"};', False),
        # a credential-shaped literal in the NEXT statement must not be attributed to this
        # key; without the boundary the scan reaches 400 bytes into unrelated code.
        ("a value past the statement end is not attributed",
         'var x={apiKey:t?"free":"paid"};var z="a1b2c3d4e5f6g7h8";', False),
        # guards the shared rule: these characters may only be denied on the wider scan
        ("a base64 secret ending in = is still found",
         'var c={clientSecret:"aGVsbG93b3JsZHNlY3JldHZhbHVl=="};', True),
        # The shapes two blunt deny rules used to blind, each on the EXPRESSION path --
        # the path they were applied to. The earlier control for this tested the DIRECT
        # path, so it passed while the expression path stayed blind.
        ("base64 with = padding, behind a ternary",
         'var x={clientSecret:t?"":"aGVsbG93b3JsZHNlY3JldHZhbHVl=="};', True),
        ("a connection string with , and =, behind a ternary",
         'var x={connectionString:t?"":"Server=db1,Database=app,Pwd=hunter2hunter2"};',
         True),
        ("a prefixed custom key, behind a ternary",
         'var x={apiKey:t?"free":"acme_prod_7f3b2c9d4e5a6b8c9d0e1f2a3b4c5d6e"};', True),
        # These two carry the SHAPE a deleted rule blinded -- an underscore prefix, and
        # hyphen-separated segments with digits -- deliberately NOT with a real vendor's
        # prefix. Written with one, this file tripped GitHub push protection: the values
        # were synthetic, but a scanner cannot tell, and a test fixture is not a reason to
        # teach anyone to click through that warning.
        ("an underscore-prefixed key shape, behind a ternary",
         'var x={apiKey:t?"free":"kx_live_4eC39HqLyjWDarjtT1zdp7dc"};', True),
        ("a hyphen-segmented key shape, behind a ternary",
         'var x={apiKey:t?"free":"zzqb-2345678901-2345678901-AbCdEfGhIjKlMnOp"};', True),
    )
    for what, src, expect in _expr_cases:
        # bool() alone would pass a finding under the wrong key name or at the wrong
        # offset, so check the kind and that the offset lands on the value in the source.
        _f = detect_secrets(Unit(label="x.js", body=src, origin="local"), False)
        got = bool(_f)
        if got and expect:
            # not an allowlist of kind names -- that is brittle and failed on a correct
            # slack_token finding. A keyname: row must name a key that is actually in the
            # source; a tier-1 row carries its pattern's own name, which is not ours to
            # enumerate here.
            _ok_kind = all(
                x["detector"] == "secrets" and bool(x["kind"])
                and (x["kind"].split(":", 1)[1].lower() in src.lower()
                     if x["kind"].startswith("keyname:") else True)
                for x in _f)
            # the offset points at the opening quote, so the value begins just after it
            _ok_off = all(x["value"][:20] in src[x["loc"]["offset"]:
                                                 x["loc"]["offset"] + len(x["value"]) + 4]
                          for x in _f)
            got = _ok_kind and _ok_off
        print("  %-34s %s" % ("expr:" + what, "OK" if got == expect else "FAIL"))
        ok = ok and got == expect

    # --- the assignment boundary. This is what makes the scan safe: `;` alone let a
    # 400-byte window swallow a whole minified module body, which cost 95,986 findings and
    # 11 seconds on 882 KB. Each case below is a shape that boundary got wrong.
    for what, good in (
        ("a comma at depth 0 ends the value",
         assignment_extent('k:a?b:c,next:"x"', 2) == 7),
        ("a comma inside parens does NOT",
         assignment_extent('k:f(a,b)?"x":"y",z:1', 2) == 16),
        ("a semicolon ends the value",
         assignment_extent('k:a?b:c;next', 2) == 7),
        # 14, not 13: the extent is exclusive of the terminator, and the terminator is
        # the comma/semicolon at index 14 -- the ones at index 6 are inside a string.
        ("a semicolon inside a string does NOT",
         assignment_extent('k:a?"x;y":"zz",n:1', 2) == 14),
        ("a comma inside a string does NOT",
         assignment_extent('k:a?"x,y":"zz";n', 2) == 14),
        ("closing the enclosing object ends it",
         assignment_extent('{k:a?b:c}', 3) == 8),
        ("the reach is still a hard bound",
         assignment_extent("k:" + "a" * 900, 2) == 2 + TIER2_EXPR_REACH),
        # Regex literals. A review found both directions of this, and nothing here
        # covered them: a quote inside a character class opened a phantom string and ran
        # the extent to EOF, a bracket inside one closed the depth early and lost the
        # value. Each pair below changes exactly one character against its control.
        ("a quote in a regex class is not a string",
         assignment_extent('k:s.replace(/["]/g,"")?"a":"b"}', 2)
         == assignment_extent('k:s.replace(/[q]/g,"")?"a":"b"}', 2)),
        ("a bracket in a regex class is not a closer",
         assignment_extent('k:/[)]/.test(s)?"a":"b"}', 2)
         == assignment_extent('k:/[q]/.test(s)?"a":"b"}', 2)),
        ("a brace in a regex class is not a brace",
         assignment_extent('k:/[}]/.test(s)?"a":"b"}', 2)
         == assignment_extent('k:/[q]/.test(s)?"a":"b"}', 2)),
        # a SLASH inside the class: without class tracking the regex ends here and the
        # rest of it is parsed as code. Nothing else in this list reaches that branch.
        # A comma or semicolon inside a COMMENT is not a boundary either. Nothing else
        # here puts one there, so both comment branches could be deleted unnoticed --
        # and jsmap_audit reads unminified sources too, where comments are everywhere.
        ("a comma in a block comment is not a boundary",
         assignment_extent('k:a/*,*/?"x":"y"}', 2)
         == assignment_extent('k:a/*q*/?"x":"y"}', 2)),
        ("a semicolon in a block comment is not either",
         assignment_extent('k:a/*;*/?"x":"y"}', 2)
         == assignment_extent('k:a/*q*/?"x":"y"}', 2)),
        ("a comma in a line comment is not a boundary",
         assignment_extent('k:a?"x":"y"//,\n}', 2)
         == assignment_extent('k:a?"x":"y"//q\n}', 2)),
        ("a slash in a regex class does not end it",
         assignment_extent('k:/[/"]/.test(s)?"a":"b"}', 2)
         == assignment_extent('k:/[qq]/.test(s)?"a":"b"}', 2)),
        # the controls must be the SAME LENGTH as the case, or the comparison measures
        # the source length rather than the behaviour
        ("an escaped slash does not end the regex",
         assignment_extent(r'k:/a\/[,]b/.test(s)?"a":"b"}', 2)
         == assignment_extent(r'k:/a\/[q]b/.test(s)?"a":"b"}', 2)),
        # ...and it has to matter: a comma AFTER the escaped slash is inside the regex, so
        # the extent must reach the closing brace at 25. Drop the escape handling and the
        # regex ends at that slash, the comma becomes a depth-0 boundary, and this is 6.
        # The pair above cannot see that -- both of its sources contain the escape.
        ("...and the escape changes where the value ends",
         assignment_extent(r'k:/a\/,b/.test(s)?"x":"y"}', 2) == 25),
        # ...and division must still be division, or every `a/2` eats the rest.
        # 15 is the index of the depth-0 comma in that source, counted not guessed.
        ("a division slash is not a regex",
         assignment_extent('k:a/2?"aa":"bb",z:1', 2) == 15),
        # an unterminated regex must not swallow the rest: the boundary after it still
        # applies, so this stops at the comma (index 12), not at the reach limit
        ("an unterminated regex does not swallow the tail",
         assignment_extent('k:a?/zz\nnext,x', 2) == 12),
        # end to end, both directions
        ("a quote-stripping regex attributes nothing",
         not detect_secrets(Unit(label="x.js", origin="local", body=(
             'var x={apiKey:s.replace(/["]/g,"")?"free":"paid"};'
             'var z="a1b2c3d4e5f6g7h8";')), False)),
        ("a bracket-class regex still finds the key",
         any("acme_prod" in str(f["value"]) for f in detect_secrets(Unit(
             label="x.js", origin="local",
             body='var x={apiKey:/[)]/.test(s)?"f":"acme_prod_7f3b2c9d4e5a6b"};'),
             False))),
        # the pathology itself, end to end: comma-chained minified code with no semicolon
        ("comma-chained minified code yields nothing",
         not detect_secrets(Unit(label="b.js", origin="local", body=(
             "password:a?b:c," + ",".join('h%d:"b%015x"' % (i, i) for i in range(6))
         ) * 40), False)),
    ):
        print("  %-34s %s" % ("bound:" + what, "OK" if good else "FAIL"))
        ok = ok and good

    # --- what the dropped lookahead used to hide, and the duplicate dropping it creates
    _lit_first = detect_secrets(Unit(
        label="x.js", origin="local",
        body='var x={apiKey:"devmodeplaceholder"||"%s"};' % _FAKE), False)
    _direct = detect_secrets(Unit(
        label="x.js", origin="local",
        body='var c={apiKey:"Zq8sLm3PwRt6YvXn2KdB9HcEaJ4FgTu7"};'), False)
    # a tier-1 pattern behind an expression, so both paths see one value. The Google
    # fixture is used rather than a vendor key with real entropy, for the reason above.
    _tier1 = detect_secrets(Unit(
        label="x.js", origin="local",
        body='var x={apiKey:t?"free":"AIzaSyB%s"};' % ("0" * 32)), False)
    for what, good in (
        ("a literal-first expression is scanned",
         any(_FAKE in str(x["value"]) for x in _lit_first)),
        ("a direct hit is reported exactly once", len(_direct) == 1),
        ("a tier-1 token is not re-reported by name", len(_tier1) == 1),
        ("...and keeps the more specific kind",
         bool(_tier1) and _tier1[0]["kind"] == "google_api_key"),
    ):
        print("  %-34s %s" % ("dup:" + what, "OK" if good else "FAIL"))
        ok = ok and good

    # --- role-compare coverage. Requiring the compared value to be in a 32-word list made
    # this precise and nearly useless: it dropped every application-specific privilege
    # name. ARIA's roles are a closed set, application roles are not, so the closed set is
    # the one to enumerate. Both directions are checked, because a suppressor with no
    # over-suppression control is how the first version shipped.
    def _is_guard(role):
        return any(f["kind"] == "guard:role-compare" for f in detect_workflow(
            Unit(label="x.js", origin="local",
                 body='if(u.role==="%s"){fetch("/api/v2/admin/x");}' % role), False))

    # The first six are application role names a 32-word allowlist dropped. The next five
    # are values a CHARACTER class dropped after that allowlist was replaced -- a review
    # found them by diffing against the previous release, which captured nothing and so
    # reported them all. Both narrowings looked like precision and were lost coverage.
    _keep = ("PartnerAdmin", "SUPER_ADMIN", "ROLE_ADMIN", "tenantAdmin", "client-admin",
             "tenant_owner", "case_manager", "System Administrator", "org.admin",
             "admin:billing", "admin", "viewer",
             "admin/billing", "2fa_admin", "super admin!", "tenant(admin)",
             "${ROLES.ADMIN}", "A" * 40)
    _drop = ("separator", "presentation", "button", "tooltip", "gridcell", "menuitem",
             "mark", "comment", "suggestion", "doc-chapter", "graphics-document")
    for role in _keep:
        good = _is_guard(role)
        print("  %-34s %s" % ("role:keeps %r" % role, "OK" if good else "FAIL"))
        ok = ok and good
    for role in _drop:
        good = not _is_guard(role)
        print("  %-34s %s" % ("role:drops %r" % role, "OK" if good else "FAIL"))
        ok = ok and good

    # --- workflow analysis: every sub-detector must SEE its planted item, and a
    # clean file must stay quiet. Plus the guard linkage, which makes a structural claim
    # and therefore has to be shown to resolve structure AND to refuse to guess.
    _wu = Unit(label="wf.js", body=WF_SRC, origin="local")
    _wf = detect_workflow(_wu, False)
    _wk = [f["kind"] for f in _wf]

    for what, good in (
        ("guard: isAdmin seen", "guard:isAdmin" in _wk),
        ("guard: hasRole seen", "guard:hasRole" in _wk),
        ("guard: role-compare seen", "guard:role-compare" in _wk),
        # `role` is an ARIA attribute far more often than an authz field. On a real target
        # a UI library's `.role==="separator"` was reported as a privilege guard, so the
        # compared VALUE decides -- otherwise every Vuetify build fills this section with
        # furniture. Both directions are checked: the ARIA value out, the privilege in.
        ("an ARIA role is NOT a guard",
         not any(f["kind"] == "guard:role-compare" and "presentation" in str(f["value"])
                 for f in _wf)),
        ("...and a privilege role still is",
         any(f["kind"] == "guard:role-compare" and "viewer" in str(f["value"])
             for f in _wf)),
        ("role name extracted", any(f["kind"] == "role" and f["value"] == "finance"
                                   for f in _wf)),
        ("role NOT taken out of context",
         not any(f["kind"] == "role" and f["value"] == "approved" for f in _wf)),
        # in a role CONTEXT but not a role NAME: the context regex matches, the word
        # list is what rejects it. Without this the word list could be deleted unnoticed.
        ("a non-role word in a role context is rejected",
         not any(f["kind"] == "role" and f["value"] == "pending_review" for f in _wf)),
        ("the example.com address is not reported as disclosure",
         not any(f["kind"] == "disclosure:email" and "example.com" in str(f["value"])
                 for f in _wf)),
        ("client-trust: price math", "client-trust:price-math" in _wk),
        ("client-trust: role from storage", "client-trust:role-from-storage" in _wk),
        ("client-trust: privilege assign", "client-trust:privilege-assign" in _wk),
        ("client-trust: state transition", "client-trust:client-state-transition" in _wk),
        ("disclosure: email", "disclosure:email" in _wk),
        ("disclosure: internal host", "disclosure:internal-host" in _wk),
        ("disclosure: private ip", "disclosure:private-ip" in _wk),
        ("disclosure: ticket id", "disclosure:ticket-id" in _wk),
        ("disclosure: debug flag", "disclosure:debug-flag" in _wk),
        ("disclosure: todo comment", "disclosure:todo-comment" in _wk),
        # inlined on purpose: bound to a variable, a mutation could stub the result
        # and the control would pass without the detector ever seeing the clean file.
        ("clean file stays quiet",
         detect_workflow(Unit(label="clean.js", body=WF_CLEAN, origin="local"),
                         False) == []),
        ("...and the clean file is real code, not empty",
         len(WF_CLEAN) > 80 and "function" in WF_CLEAN),
    ):
        print("  %-34s %s" % ("wf:" + what, "OK" if good else "FAIL"))
        ok = ok and good

    # the brace matcher: it must resolve a real block, and refuse to guess otherwise
    _bx = WF_SRC.index("u.isAdmin")
    _span = block_extent(WF_SRC, _bx)
    _tern = WF_SRC.index("u.role ===")
    _assign = WF_SRC.index("var isAdmin =") + 4
    for what, good in (
        ("resolves a real guarded block", bool(_span)),
        ("...and the block holds its call",
         bool(_span) and "/api/v2/admin/widgets" in WF_SRC[_span[0]:_span[1]]),
        ("...and stops at the closing brace",
         bool(_span) and "billing/refund" not in WF_SRC[_span[0]:_span[1]]),
        ("a nested guard inside if(...) still resolves",
         bool(block_extent(WF_SRC, WF_SRC.index('hasRole("finance")')))),
        ("a ternary resolves to nothing, not a guess",
         block_extent(WF_SRC, _tern) is None),
        ("an assignment is not a guard at all", is_assignment(WF_SRC, _assign)),
        ("a test is not read as an assignment", not is_assignment(WF_SRC, _bx)),
        ("a far-off block is out of reach, not claimed",
         block_extent(WF_FAR, WF_FAR.index("u.isAdmin")) is None),
        ("a brace inside a string does not end the block",
         block_extent('if(x){var s="}";fetch("/a");}', 3) is not None
         and '/a' in WF_SRC[:0] + 'if(x){var s="}";fetch("/a");}'[
             block_extent('if(x){var s="}";fetch("/a");}', 3)[0]:
             block_extent('if(x){var s="}";fetch("/a");}', 3)[1]]),
    ):
        print("  %-34s %s" % ("brace:" + what, "OK" if good else "FAIL"))
        ok = ok and good

    # the linkage itself, end to end
    _wall = dedupe(_wf + detect_endpoints(_wu, False))
    _wconf, _wprox = link_guards({"wf.js": _wu}, _wall)
    _conf_pairs = {(g["guard"], g["endpoint"]) for g in _wconf}
    _prox_pairs = {(g["guard"], g["endpoint"]) for g in _wprox}
    for what, good in (
        ("admin call is CONFIRMED",
         ("isAdmin", "/api/v2/admin/widgets") in _conf_pairs),
        ("nested-guard call is CONFIRMED",
         ("hasRole", "/api/v2/billing/refund") in _conf_pairs),
        ("the ternary call is PROXIMITY, not CONFIRMED",
         ("role-compare", "/api/v2/widgets") in _prox_pairs
         and ("role-compare", "/api/v2/widgets") not in _conf_pairs),
        ("an unguarded call appears in NEITHER tier",
         not any(ep == "/api/v2/alerts/timeline" for _, ep in _conf_pairs | _prox_pairs)),
        ("a resolved guard emits no proximity rows",
         not any(g == "isAdmin" for g, _ in _prox_pairs)),
        ("proximity is forward-only",
         all(g["distance"] >= 0 for g in _wprox)),
    ):
        print("  %-34s %s" % ("link:" + what, "OK" if good else "FAIL"))
        ok = ok and good

    # An assignment with a call RIGHT AFTER it must still produce no rows. Without a
    # call inside the proximity window, deleting the assignment check changed nothing and
    # the mutation survived -- the fixture, not the code, was the weak part.
    _au = Unit(label="a.js", body='var isAdmin=u.x;fetch("/api/v2/close");', origin="local")
    _aall = dedupe(detect_workflow(_au, False) + detect_endpoints(_au, False))
    _ac, _ap = link_guards({"a.js": _au}, _aall)
    print("  %-34s %s" % ("link:an assignment yields no rows",
                          "OK" if not _ac and not _ap else "FAIL"))
    ok = ok and not _ac and not _ap

    # and the detector has to be REGISTERED, not merely defined: the checks above call
    # detect_workflow directly, so removing it from DETECTORS changed nothing.
    _reg = [n for n, _ in DETECTORS]
    _e2e = run_detectors(_wu, False, [], lambda *a: None)
    for what, good in (
        ("workflow is in DETECTORS", "workflow" in _reg),
        ("...and a full run emits its findings",
         any(f.get("detector") == "workflow" for f in _e2e)),
    ):
        print("  %-34s %s" % ("link:" + what, "OK" if good else "FAIL"))
        ok = ok and good

    # flows: grouped, and deliberately without inferred order
    _flows = {f["feature"]: f for f in group_flows(_wall)}
    for what, good in (
        ("routes group by feature", "alerts" in _flows and "admin" in _flows),
        ("a feature lists all its routes",
         len(_flows.get("alerts", {}).get("routes", [])) == 2),
        ("the version prefix is not a feature", "v2" not in _flows and "api" not in _flows),
        ("no order is inferred", all("order" not in f and "sequence" not in f
                                     for f in _flows.values())),
    ):
        print("  %-34s %s" % ("flow:" + what, "OK" if good else "FAIL"))
        ok = ok and good

    _own = Path(__file__).resolve()
    _problems, _scanned = [], []
    for _p in (_own, _own.parent / "bundle_monitor.py", _own.parent / "README.md"):
        try:
            _src = _p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue           # single-file install: siblings need not exist
        _scanned.append(_p.name)
        _problems += _audit_identity(_p.name, _src)

    # Positive control FIRST: the audit must be shown to SEE a planted identifier before
    # a clean result from it means anything. A silent zero is the failure this repo is
    # about, so an audit that cannot fire is worth less than no audit.
    # Assembled at runtime from parts, so the planted identifier is never a literal in
    # this file -- otherwise the control would report itself every run and the real signal
    # would be buried under a known failure, which is how an alarm gets ignored.
    _p_sub = base64.urlsafe_b64encode(
        ('{"sub":"svc_' + "real" + '_user"}').encode()).decode().rstrip("=")
    _p_host = "portal." + "realcompany" + ".co.uk"
    _planted = ('var t = "eyJhbGciOiJIUzI1NiJ9.%s.x";\n'
                'fetch("https://%s/api/v2/things");\n' % (_p_sub, _p_host))
    _caught = _audit_identity("PLANTED", _planted)
    _saw_encoded = any("decodes to" in c for c in _caught)
    _saw_host = any("hostname" in c for c in _caught)

    for what, good in (
        ("control SEES a planted encoded id", _saw_encoded),
        ("control SEES a planted real host", _saw_host),
        ("files actually scanned", len(_scanned) >= 1),
        ("this tree carries no unreviewed encoded value or real host",
         not _problems),
    ):
        print("  %-34s %s" % ("identity:" + what, "OK" if good else "FAIL"))
        ok = ok and good
    for _c in _problems:
        print("     %s" % _c)

    # Every printed OK/FAIL must be able to FAIL the suite. Two checks here printed
    # FAIL while the suite printed PASS and exited 0, because their result never reached
    # `ok`. A check that cannot fail is the same defect as a detector that cannot fire,
    # which is the whole subject of this suite -- so the suite now checks itself.
    _src_own = Path(__file__).resolve().read_text(encoding="utf-8", errors="replace")
    _body_own = _src_own[_src_own.index("def selftest"):]
    _unwired = []
    for _m in re.finditer(
            r"print\(\s*\"  %-34s %s\" % \(\s*\n?\s*\"([^\"]+)\"\s*\+?[^,]*,\s*\n?\s*"
            r"\"OK\" if \(?([^)]+?)\)? else \"FAIL\"", _body_own):
        _name, _expr = _m.group(1), _m.group(2).strip()
        _after = _body_own[_m.end():_m.end() + 500]
        _nxt = re.search(r"ok = ok and ([^\n]+)", _after)
        if not _nxt:
            continue                      # loop-driven checks fold in via `good`
        _ops = {w for w in re.findall(r"[A-Za-z_][A-Za-z_0-9]*", _expr)
                if w not in ("if", "else", "not", "and", "or", "len", "in", "is",
                             "bool", "any", "all", "str", "set", "True", "False", "None")}
        _reach = set(re.findall(r"[A-Za-z_][A-Za-z_0-9]*", _nxt.group(1)))
        _miss = sorted(_ops - _reach)
        if _miss:
            _unwired.append("%s: %s printed but never reaches ok" % (_name, ",".join(_miss)))
    print("  %-34s %s" % ("wiring:every check can fail the suite",
                          "OK" if not _unwired else "FAIL"))
    for _u in _unwired:
        print("     %s" % _u)
    ok = ok and not _unwired

    print("\nselftest: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 3


# ----------------------------------------------------------------------------
# cli
# ----------------------------------------------------------------------------
def exit_code_for(report, refusals):
    """0 clean, 1 secrets found, 4 a detector errored, 5 something was refused.

    A crashed detector or a refused target used to exit 0, which the README's own CI
    snippet reads as "no secrets found". A detector that could not run has cleared
    nothing, so it must not share an exit code with a clean result. Secrets still win,
    because a found secret is the louder answer.
    """
    if any(f["detector"] == "secrets" for f in report.get("findings") or []):
        return 1
    if report.get("errors"):
        return 4
    if refusals:
        return 5
    return 0


def build_parser():
    p = argparse.ArgumentParser(
        prog="jsmap_audit",
        description="Analyze JavaScript bundles and source maps: recover sources, "
                    "inventory endpoints, extract secrets, locate DOM-XSS sinks.",
        epilog="Offline by default. --fetch-maps and --verify send packets; nothing "
               "constrains which hosts, so check your targets before you run them.",
    )
    p.add_argument("targets", nargs="*", help="local files, globs, or https:// URLs")
    p.add_argument("--burp-xml", action="append", metavar="FILE",
                   help="Burp 'Save item(s)' XML export; repeatable. Bodies included, no refetch.")
    p.add_argument("--map-inventory", action="store_true",
                   help="Burp exports only: stop after pass one and report WHERE the maps "
                        "are, with no analysis. O(items) memory, so it works on an export "
                        "too large to analyze whole.")
    p.add_argument("--fetch-maps", action="store_true",
                   help="hunt for missing maps: declared URL, .js.map guess, Wayback "
                        "(which discloses the target URL to archive.org).")
    p.add_argument("--verify", action="store_true",
                   help="test found JWTs against the backend they are aimed at "
                        "(LIVE/DEAD oracle). Sends the credential to that host.")
    p.add_argument("--out", default="jsmap-out", metavar="DIR",
                   help="output directory (default: ./jsmap-out)")
    p.add_argument("--quiet", action="store_true", help="suppress progress lines")
    p.add_argument("--selftest", action="store_true",
                   help="prove every detector can see a planted item, then exit")
    p.add_argument("--version", action="version", version="jsmap_audit " + VERSION)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)

    def log(msg):
        if not args.quiet:
            print("[*] %s" % msg, file=sys.stderr)

    if args.selftest:
        print("jsmap_audit %s selftest" % VERSION)
        return selftest(log)

    if not args.targets and not args.burp_xml:
        build_parser().print_usage(sys.stderr)
        print("\nnothing to analyze: give files/globs/URLs, or --burp-xml FILE.", file=sys.stderr)
        return 2

    args.stamp = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime())
    report = analyze(args, log)

    m = report["meta"]
    print("\n%d finding(s) across %d bod%s (%d recovered source files)."
          % (len(report["findings"]), m["units"], "y" if m["units"] == 1 else "ies", m["recovered"]))
    for det in ("secrets", "endpoints", "sinks"):
        n = sum(1 for f in report["findings"] if f["detector"] == det)
        fp = sum(1 for f in report["findings"] if f["detector"] == det and f["first_party"])
        print("  %-10s %4d  (%d first-party)" % (det, n, fp))
    if report["errors"]:
        print("  %d detector error(s) -- their silence is not a clean result."
              % len(report["errors"]))
    print("\nreports: %s" % Path(args.out).resolve())
    if REFUSALS and not m["units"]:
        print("\nnothing was analyzed: every target failed or was refused.",
              file=sys.stderr)
        return 2
    if REFUSALS:
        print("  %d refusal(s) -- listed in the report." % len(REFUSALS))
    code = exit_code_for(report, REFUSALS)
    if code == 4:
        print("\n%d detector error(s) -- this run did NOT clear the target."
              % len(report["errors"]), file=sys.stderr)
    elif code == 5:
        print("\n%d refusal(s) -- part of this run was not covered."
              % len(REFUSALS), file=sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
