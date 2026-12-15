#!/usr/bin/env python3
"""bundle_monitor — watch a list of hosts for NEW secrets in their JavaScript bundles.

Where `jsmap_audit.py` answers "what is in this bundle, right now", this answers "what
appeared since yesterday". It walks each host's chunk graph, diffs what it finds against
a stored snapshot, and reports only what is new -- so it can run unattended on a timer
without producing the same alert every day.

It imports its detectors from jsmap_audit rather than keeping its own copy. That is the
whole point: the scanner this was generalised from went blind for months precisely
because it carried a second, drifting copy of the same regexes, and nobody re-ran a
control over it. One corpus, one selftest, two front ends.

Everything site-specific lives in a JSON config, so this file carries no hostnames:

    cp bundle_monitor.config.sample.json bundle_monitor.config.json
    $EDITOR bundle_monitor.config.json
    python3 bundle_monitor.py --config bundle_monitor.config.json --dry-run

Two scope gates, deliberately different
---------------------------------------
    scope        : hosts whose static assets may be FETCHED. Fetching a public .js is
                   what any browser does on page load.
    passive_only : a subset that must never have a credential REPLAYED at it. Suffixes
                   of hosts you may read but not interact with -- a partner SSO
                   endpoint, a vendor portal, anything outside your engagement's active
                   authorisation. A token found on one of these is decoded offline,
                   reported, and marked UNKNOWN for manual review. It is never sent.

A host that is not in `scope` is not touched at all. There is no wildcard.

Everything here is read-only: GET requests only, no writes, no state change at the
target. The only thing that leaves the machine, besides those GETs, is the webhook post.

Usage
-----
    bundle_monitor.py --config c.json --dry-run    # print the plan, no traffic, no post
    bundle_monitor.py --config c.json --seed       # first run: establish the baseline
    bundle_monitor.py --config c.json              # steady state: report only new
    bundle_monitor.py --config c.json --host app.example.com --no-post
    bundle_monitor.py --config c.json --no-validate   # decode tokens, never replay
    bundle_monitor.py --selftest                   # prove the detectors fire, then exit

Exit codes: 0 nothing new, 1 new findings, 2 bad usage / config, 3 selftest failed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
try:
    import jsmap_audit as ja
except ImportError:
    sys.exit("bundle_monitor needs jsmap_audit.py beside it (same directory).")

VERSION = "1.0.0"
SNAPSHOT_VERSION = 1
MAX_CHUNKS_PER_HOST = 300
MAX_POST_ITEMS = 15


# ----------------------------------------------------------------------------
# config
# ----------------------------------------------------------------------------
DEFAULTS = {
    "scope": [],
    "passive_only": [],
    "hosts": [],
    "state_dir": "./bundle-monitor-state",
    "webhook_env": "BUNDLE_MONITOR_WEBHOOK",
    "user_agent": "bundle-monitor/%s" % VERSION,
    "throttle_seconds": 0.3,
    "max_chunks_per_host": MAX_CHUNKS_PER_HOST,
}


def _refuse(msg):
    """Config refusals exit 2, as documented; a bare sys.exit(str) would exit 1."""
    print(msg, file=sys.stderr)
    raise SystemExit(2)


def load_config(path):
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        _refuse("config %s not found. Copy bundle_monitor.config.sample.json to start." % path)
    except ValueError as exc:
        _refuse("config %s is not valid JSON: %s" % (path, exc))
    if not isinstance(raw, dict):
        _refuse("config %s must be a JSON object" % path)
    cfg = dict(DEFAULTS)
    cfg.update(raw)
    if not cfg["scope"]:
        _refuse("config has an empty `scope`: refusing to run. "
                 "List the hosts whose assets you are authorized to fetch.")
    if not cfg["hosts"]:
        _refuse("config has an empty `hosts`: nothing to monitor.")
    unscoped = [h for h in cfg["hosts"] if not Scope(cfg["scope"]).allows(h)]
    if unscoped:
        _refuse("these `hosts` are not covered by `scope`, which is almost certainly a "
                 "mistake: %s"% ", ".join(unscoped))
    return cfg


def in_passive_only(host, cfg):
    """True when this host may be read but never have a credential replayed at it."""
    h = (host or "").lower()
    return any(p.lower() in h for p in cfg["passive_only"])


# ----------------------------------------------------------------------------
# chunk discovery
# ----------------------------------------------------------------------------
RE_IMPORT = re.compile(r"""['"](\.{0,2}/[^'"]*?\.m?js)['"]""")


def same_host(url, host):
    return (ja.host_of(url) or host) == host


def discover_chunks(host, scope, cfg, log, notes):
    """Return the asset URLs reachable from a host's index page.

    Root HTML -> <script src> and modulepreload -> the import and asset-path literals
    inside those bundles. One level of fan-out, capped: a lazy-loaded app can otherwise
    name thousands of chunks and the walk never ends.
    """
    base = "https://%s/" % host
    body = fetch_in_scope(base, scope, log, notes)
    if body is None:
        return []

    found, queue = [], []
    for src in ja.RE_SCRIPT_SRC.findall(body) + ja.RE_MODULEPRELOAD.findall(body):
        url = urllib.parse.urljoin(base, src)
        if url.lower().split("?")[0].endswith((".js", ".mjs")) and same_host(url, host):
            queue.append(url)

    seen = set()
    cap = int(cfg["max_chunks_per_host"])
    while queue and len(found) < cap:
        url = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        chunk = fetch_in_scope(url, scope, log, notes)
        if chunk is None:
            continue
        found.append((url, chunk))
        for rel in set(RE_IMPORT.findall(chunk)) | set(ja.RE_CHUNK.findall(chunk)):
            nxt = urllib.parse.urljoin(url, rel)
            if nxt not in seen and same_host(nxt, host) and len(seen) + len(queue) < cap:
                queue.append(nxt)

    if queue:
        notes.append("%s: chunk cap of %d reached, %d URL(s) left unwalked"
                     % (host, cap, len(queue)))
    return found


# ----------------------------------------------------------------------------
# snapshot + diff
# ----------------------------------------------------------------------------
def finding_key(host, f):
    """Stable identity for a finding.

    Keyed on the SECRET, not on the bundle URL. Bundlers emit content-hashed filenames,
    so every routine redeploy changes every URL; keying on the URL would re-alert the
    whole estate on each deploy and the alerts would be ignored within a week.
    """
    digest = hashlib.sha256(str(f.get("value", "")).encode()).hexdigest()[:16]
    return "%s::%s::%s" % (host, f.get("kind"), digest)


def snap_path(cfg, host):
    return Path(cfg["state_dir"]) / host / "latest.json"


def load_prev(cfg, host):
    p = snap_path(cfg, host)
    if not p.is_file():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except ValueError:
        return {}


def save_snapshot(cfg, host, findings, diff, meta, stamp):
    p = snap_path(cfg, host)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({
        "_warning": "MAY CONTAIN LIVE CREDENTIALS -- do not commit this directory",
        "snapshot_version": SNAPSHOT_VERSION,
        "host": host, "generated": stamp, "meta": meta,
        "counts": diff["counts"], "findings": findings,
    }, indent=2), encoding="utf-8")


def diff_findings(prev, cur, host):
    prev_keys = {finding_key(host, f) for f in prev}
    cur_keys = {finding_key(host, f) for f in cur}
    new = [f for f in cur if finding_key(host, f) not in prev_keys]
    gone = [f for f in prev if finding_key(host, f) not in cur_keys]
    return {"new": new, "removed": gone, "counts": {
        "total": len(cur), "new": len(new), "removed": len(gone),
        "tier1": len([f for f in cur if f.get("tier") == 1]),
        "tier1_new": len([f for f in new if f.get("tier") == 1]),
    }}


# ----------------------------------------------------------------------------
# scope gate
#
# jsmap_audit dropped its --roe requirement, so this class lives here now: the monitor is
# its only remaining user. It keeps the gate because this tool REPLAYS CREDENTIALS at the
# hosts it finds them on, and a typo in `hosts` would spray a found JWT at a stranger.
# ----------------------------------------------------------------------------
class Scope:
    """Hosts we are allowed to send packets to.

    Loaded from a file, one host per line, # comments ignored. A bare host matches
    itself and its subdomains. Absent file == no network, by design: the tool must
    never be one typo away from scanning out of bounds.
    """

    def __init__(self, hosts=None):
        self.hosts = [self._norm(h) for h in (hosts or []) if h.strip()]

    @staticmethod
    def _norm(h):
        """Normalise one entry, and refuse a glob instead of ignoring it.

        "*.example.com" is the first thing most people type. It used to survive
        normalisation with the "*" intact, so it matched no host at all and nothing said
        so -- a scope file that looked right and gated nothing.
        """
        h = h.strip().lower().lstrip(".")
        if h.startswith("*."):
            h = h[2:]                 # a bare host already covers its subdomains
        if "*" in h:
            raise SystemExit("scope entries are bare hosts, not globs: %r matches nothing"
                             % h)
        return h

    @classmethod
    def from_file(cls, path):
        lines = []
        for raw in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.split("#", 1)[0].strip()
            if line:
                lines.append(line)
        if not lines:
            print("scope file %s is empty -- refusing to run with network on" % path,
                  file=sys.stderr)
            raise SystemExit(2)
        return cls(lines)

    def allows(self, host):
        host = (host or "").lower().strip().rstrip(".")
        if not host or not self.hosts:
            return False
        for h in self.hosts:
            if host == h or host.endswith("." + h):
                return True
        return False


def fetch_in_scope(url, scope, log, notes=None):
    """GET only if the URL's host is in scope. Returns the body, or None, recorded."""
    host = ja.host_of(url)
    if not scope.allows(host):
        msg = "SCOPE REFUSED %s (host %r not in scope)" % (url, host)
        log(msg)
        if notes is not None:
            notes.append(msg)
        return None
    return ja.fetch(url, log, notes)


# ----------------------------------------------------------------------------
# the LIVE / DEAD oracle, borrowed from jsmap_audit
# ----------------------------------------------------------------------------
def classify(host, path, token, stamp):
    """Four read-only GETs, then diff. See jsmap_audit.verdict_from for why all three
    controls are mandatory: without the bogus-path probe an SPA's catch-all 200 reads
    as success, without the no-token probe an open endpoint does, and without the
    wrong-credential probe a server that refuses the auth scheme outright reads as a
    credential that was evaluated and rejected."""
    base = "https://%s/" % host
    target = urllib.parse.urljoin(base, path.lstrip("/"))
    probes = {}
    for name, url, hdrs in (
        ("bogus", urllib.parse.urljoin(base, "api/zz-nonexistent-%s" % stamp), None),
        ("noauth", target, None),
        ("token", target, {"Authorization": "Bearer " + token}),
        # The control that makes "REJECTED" mean anything. Same shape, certainly
        # invalid: if the server cannot tell it from the real one, neither can we.
        ("wrong", target, {"Authorization": "Bearer " + ja.wrong_like(token)}),
    ):
        st, h, body = ja.http_get(url, headers=hdrs, follow=False)
        probes[name] = {
            "status": st,
            "ctype": (h.get("Content-Type") or "").split(";")[0].strip().lower(),
            "length": len(body),
            "www": (h.get("WWW-Authenticate") or "").strip(),
        }
    return {
        "endpoint": target,
        "verdict": ja.verdict_from(probes["bogus"], probes["noauth"],
                                   probes["token"], probes["wrong"]),
        "status_bogus": probes["bogus"]["status"],
        "status_noauth": probes["noauth"]["status"],
        "status_token": probes["token"]["status"],
        "status_wrong": probes["wrong"]["status"],
        "www_auth_token": probes["token"]["www"],
        "www_auth_wrong": probes["wrong"]["www"],
        "len_token": probes["token"]["length"],
        "len_wrong": probes["wrong"]["length"],
    }


# ----------------------------------------------------------------------------
# notify
# ----------------------------------------------------------------------------
def post_webhook(url, text):
    """Slack-compatible incoming webhook. Any endpoint taking {"text": ...} works."""
    data = json.dumps({"text": text}).encode()
    req = urllib.request.Request(
        url, data=data, method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "bundle-monitor"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return 200 <= resp.status < 300
    except Exception:
        return False


def fmt(host, f):
    v = (f.get("verify") or {})
    bits = ["*%s* — `%s`" % (host, f.get("kind"))]
    bits.append("verdict: *%s*" % (v.get("verdict") or f.get("verdict") or "not validated"))
    if v.get("endpoint"):
        bits.append("endpoint: `%s`" % v["endpoint"])
    locs = f.get("locations") or []
    if locs:
        bits.append("bundle: %s" % locs[0].get("file"))
        extra = [l.get("file") for l in locs[1:] if l.get("file")]
        extra = [x for x in dict.fromkeys(extra) if x != locs[0].get("file")]
        if extra:
            bits.append("also in %d other bundle(s): %s" % (len(extra), ", ".join(extra)))
    return "\n".join(bits)


# ----------------------------------------------------------------------------
# one host
# ----------------------------------------------------------------------------
def monitor_host(host, cfg, scope, args, log, notes, stamp):
    passive = in_passive_only(host, cfg)
    chunks = discover_chunks(host, scope, cfg, log, notes)
    log("%s: %d chunk(s) walked%s" % (host, len(chunks), " [passive-only]" if passive else ""))

    raw = []
    bodies = {}
    for url, body in chunks:
        bodies[url] = body
        unit = ja.Unit(url, body, "url", "js", url)
        raw.extend(f for f in ja.run_detectors(unit, False, [], log)
                   if f["detector"] == "secrets")
        twin = ja.unescape_variant(body)
        if twin:
            tu = ja.Unit(url + " (de-escaped)", twin, "url", "js", url)
            raw.extend(f for f in ja.run_detectors(tu, False, [], log)
                       if f["detector"] == "secrets")

    findings = ja.dedupe(raw)

    for f in findings:
        if f.get("kind") != "jwt":
            continue
        if args.no_validate:
            f["verdict"] = "UNKNOWN (validation disabled)"
            continue
        if passive:
            # Read-only authorization only: decode offline, never send the credential.
            f["verdict"] = "UNKNOWN — manual review (passive-only host)"
            f["passive_blocked"] = True
            log("  %s: token on a passive-only host, NOT replayed" % host)
            continue
        loc = (f.get("locations") or [{}])[0]
        body = bodies.get(loc.get("file"), "")
        path = ja.nearest_path(body, loc.get("offset", 0)) if body else None
        if path:
            f["verify"] = classify(host, path, f["value"], stamp)
            log("  %s: token -> %s = %s" % (host, path, f["verify"]["verdict"]))
        else:
            f["verdict"] = "UNKNOWN (endpoint not resolvable from the bundle)"

    return findings, {"chunks": len(chunks), "passive_only": passive}


# ----------------------------------------------------------------------------
# selftest
# ----------------------------------------------------------------------------
def selftest(log):
    ok = True

    def check(name, cond, extra=""):
        nonlocal ok
        print("  %-36s %s %s" % (name, "OK" if cond else "FAIL <--", extra))
        ok = ok and bool(cond)

    # the detectors are jsmap_audit's, so delegate to its suite for coverage and only
    # test the wiring here -- but prove the import actually reaches them
    u = ja.Unit("x.js", "var c={clientSecret:`Zq8sLm3PwRt6YvXn2KdB9HcEaJ4FgTu7`};",
                "url", "js", None)
    hits = [f for f in ja.run_detectors(u, False, [], log) if f["detector"] == "secrets"]
    check("detectors reachable via import", bool(hits))
    check("jsmap_audit selftest exists", hasattr(ja, "selftest"))

    # finding_key must survive a content-hash redeploy, or every deploy re-alerts
    a = {"kind": "jwt", "value": "tok", "locations": [{"file": "https://h/a.1111.js"}]}
    b = {"kind": "jwt", "value": "tok", "locations": [{"file": "https://h/a.2222.js"}]}
    check("key survives a redeploy", finding_key("h", a) == finding_key("h", b))
    c = {"kind": "jwt", "value": "other"}
    check("different secret, different key", finding_key("h", a) != finding_key("h", c))
    check("same secret, different host", finding_key("h1", a) != finding_key("h2", a))

    # diff
    d = diff_findings([a], [a, c], "h")
    check("diff finds only the new one",
          d["counts"]["new"] == 1 and d["new"][0]["value"] == "other")
    d2 = diff_findings([a, c], [a], "h")
    check("diff reports a removal", d2["counts"]["removed"] == 1)
    d3 = diff_findings([a], [a], "h")
    check("unchanged host is silent", d3["counts"]["new"] == 0)

    # scope gates
    cfg = {"scope": ["example.com"], "passive_only": ["partner-sso"],
           "hosts": [], "max_chunks_per_host": 10}
    # The import surface. This monitor borrows a dozen names from jsmap_audit, and the
    # selftest exercises only some of them -- when jsmap_audit dropped Scope, four call
    # sites broke and three were in paths the suite never reaches, so it still said PASS.
    # Check every ja.* name this file mentions actually exists.
    import re as _re
    _src = Path(__file__).resolve().read_text(encoding="utf-8", errors="replace")
    _missing = sorted({n for n in set(_re.findall(r"\bja\.([A-Za-z_][A-Za-z_0-9]*)", _src))
                       if not hasattr(ja, n)})
    print("  %-34s %s" % ("import:every ja.* name resolves",
                          "OK" if not _missing else "FAIL"))
    for _m in _missing:
        print("     jsmap_audit has no %r" % _m)
    ok = ok and not _missing

    s = Scope(cfg["scope"])
    check("in-scope host allowed", s.allows("app.example.com"))
    check("out-of-scope denied", not s.allows("example.net"))
    check("suffix trick denied", not s.allows("notexample.com"))
    check("passive-only matched", in_passive_only("partner-sso.example.com", cfg))
    check("ordinary host not passive", not in_passive_only("app.example.com", cfg))

    # A passive-only host must never reach the replay path. This runs the REAL
    # monitor_host with classify() replaced by a tripwire and discover_chunks replaced
    # by a fixed bundle containing a token, so no packet is sent either way. Both sides
    # are asserted: a quiet tripwire proves nothing unless the same harness trips on an
    # active host, which would equally be satisfied by a loop that never runs at all.
    jwt = ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaXh0dXJlIn0.ZmFrZXNpZ25hdHVyZXZhbHVl")
    bundle = 'var t="%s";fetch("/api/v2/widgets/fetch",{headers:{Authorization:"Bearer "+t}});' % jwt

    class _Args:
        no_validate = False

    tripped = []
    real_classify = globals()["classify"]
    real_discover = globals()["discover_chunks"]
    globals()["classify"] = lambda h, p, t, s: (tripped.append((h, p)), {"verdict": "LIVE"})[1]
    globals()["discover_chunks"] = lambda host, *a, **k: [("https://%s/a.js" % host, bundle)]
    try:
        pf, _ = monitor_host("partner-sso.example.com", cfg, s, _Args(), lambda m: None,
                             [], "stamp")
        passive_tripped = list(tripped)
        tripped.clear()
        af, _ = monitor_host("app.example.com", cfg, s, _Args(), lambda m: None,
                             [], "stamp")
        active_tripped = list(tripped)
    finally:
        globals()["classify"] = real_classify
        globals()["discover_chunks"] = real_discover

    check("passive-only host: no replay", not passive_tripped,
          "" if not passive_tripped else repr(passive_tripped))
    check("passive-only host: token reported anyway",
          any(f.get("kind") == "jwt" for f in pf))
    check("passive-only host: marked for review",
          any(f.get("passive_blocked") for f in pf))
    # the positive control: the same harness MUST replay on an active host, or the
    # negative above is just a loop that never executed
    check("active host: replay DOES happen", bool(active_tripped),
          repr(active_tripped[:1]))
    check("active host: verdict recorded",
          any((f.get("verify") or {}).get("verdict") == "LIVE" for f in af))

    check("oracle:LIVE", ja.verdict_from(
        {"status": 200, "ctype": "text/html", "length": 400, "www": ""},
        {"status": 401, "ctype": "application/json", "length": 40, "www": ""},
        {"status": 200, "ctype": "application/json", "length": 9000, "www": ""},
        {"status": 401, "ctype": "application/json", "length": 40, "www": ""}) == "LIVE")

    # Regression, a real-world shape: a valid-looking credential and a known-bad one drew a
    # byte-identical 401 unsupported_token_type. Three probes called that REJECTED and
    # closed a credential the server had never looked up. This monitor borrows the
    # oracle, so it carries the regression case too.
    _rec = {"status": 401, "ctype": "application/json", "length": 35,
            "www": 'bearer error="unsupported_token_type"'}
    check("oracle:RECORDED scheme refusal -> UNTESTED", ja.verdict_from(
        {"status": 404, "ctype": "text/html", "length": 207, "www": ""},
        {"status": 401, "ctype": "application/json", "length": 96,
         "www": 'bearer error="missing_authorization"'},
        _rec, dict(_rec)) == "UNTESTED (auth scheme refused)")
    # The positive control for that branch: a server that DOES discriminate must still
    # reach REJECTED, or the new branch is suppressing everything and nothing notices.
    check("oracle:positive-control REJECTED", ja.verdict_from(
        {"status": 200, "ctype": "text/html", "length": 400, "www": ""},
        {"status": 401, "ctype": "application/json", "length": 40, "www": ""},
        {"status": 401, "ctype": "application/json", "length": 40,
         "www": 'Bearer error="invalid_token"'},
        {"status": 403, "ctype": "application/json", "length": 900,
         "www": 'Bearer error="unauthorized_client"'}) == "REJECTED")

    # config refusals: an empty scope or a host outside it must stop the run
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        bad = Path(td) / "bad.json"
        bad.write_text(json.dumps({"scope": [], "hosts": ["a.example.com"]}), encoding="utf-8")
        try:
            load_config(str(bad))
            refused_empty = False
        except SystemExit:
            refused_empty = True
        out = Path(td) / "out.json"
        out.write_text(json.dumps({"scope": ["example.com"], "hosts": ["a.evil.net"]}),
                       encoding="utf-8")
        try:
            load_config(str(out))
            refused_unscoped = False
        except SystemExit:
            refused_unscoped = True
    check("config: empty scope refused", refused_empty)
    check("config: host outside scope refused", refused_unscoped)

    print("\nselftest: %s" % ("PASS" if ok else "FAIL"))
    return 0 if ok else 3


# ----------------------------------------------------------------------------
# cli
# ----------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="bundle_monitor",
        description="Watch hosts for NEW secrets in their JavaScript bundles.",
        epilog="Site-specific values live in --config; this file carries no hostnames.")
    ap.add_argument("--config", default="bundle_monitor.config.json")
    ap.add_argument("--host", help="monitor one host instead of the whole list")
    ap.add_argument("--seed", action="store_true", help="establish the baseline, report all")
    ap.add_argument("--dry-run", action="store_true", help="print the plan; no traffic, no post")
    ap.add_argument("--no-post", action="store_true", help="scan and snapshot, never notify")
    ap.add_argument("--no-validate", action="store_true",
                    help="decode tokens offline, never replay one")
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--version", action="version", version="bundle_monitor " + VERSION)
    args = ap.parse_args(argv)

    def log(msg):
        if not args.quiet:
            print("[*] %s" % msg, file=sys.stderr)

    if args.selftest:
        print("bundle_monitor %s selftest" % VERSION)
        return selftest(log)

    cfg = load_config(args.config)
    ja.THROTTLE_S = float(cfg["throttle_seconds"])
    ja.USER_AGENT = cfg["user_agent"]
    scope = Scope(cfg["scope"])
    hosts = [args.host.lower()] if args.host else [h.lower() for h in cfg["hosts"]]
    if args.host and not scope.allows(args.host):
        print("%s is not in the config's scope: refusing." % args.host, file=sys.stderr)
        return 2

    stamp = time.strftime("%Y%m%d%H%M%S", time.localtime())
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    if args.dry_run:
        print("plan: %d host(s), state in %s" % (len(hosts), cfg["state_dir"]))
        for h in hosts:
            print("  %-45s %s" % (h, "passive-only (never replay)"
                                  if in_passive_only(h, cfg) else "active"))
        print("no traffic was sent.")
        return 0

    notes, all_new, totals = [], [], {}
    for host in hosts:
        log("monitoring %s ..." % host)
        findings, meta = monitor_host(host, cfg, scope, args, log, notes, stamp)
        prev = load_prev(cfg, host)
        diff = diff_findings(prev.get("findings", []), findings, host)
        save_snapshot(cfg, host, findings, diff, meta, today)
        totals[host] = diff["counts"]
        all_new.extend((host, f) for f in (findings if args.seed else diff["new"]))
        if diff["counts"]["new"]:
            log("  %s: %d total, %d NEW (%d tier-1 new)"
                % (host, diff["counts"]["total"], diff["counts"]["new"],
                   diff["counts"]["tier1_new"]))

    webhook = os.environ.get(cfg["webhook_env"], "")
    if all_new and not args.no_post and webhook:
        head = "*bundle_monitor* — %d %s finding(s) across %d host(s)" % (
            len(all_new), "baseline" if args.seed else "new", len(hosts))
        body = "\n\n".join(fmt(h, f) for h, f in all_new[:MAX_POST_ITEMS])
        if len(all_new) > MAX_POST_ITEMS:
            body += "\n\n_%d more in the snapshots under %s_" % (
                len(all_new) - MAX_POST_ITEMS, cfg["state_dir"])
        log("webhook post: %s" % ("ok" if post_webhook(webhook, head + "\n\n" + body)
                                  else "FAILED"))
    elif all_new and not args.no_post and not webhook:
        log("%d new finding(s) but $%s is unset, so nothing was posted"
            % (len(all_new), cfg["webhook_env"]))

    total_new = sum(c["new"] for c in totals.values())
    print("\n%d host(s), %d finding(s) total, %d new."
          % (len(hosts), sum(c["total"] for c in totals.values()), total_new))
    for n in notes:
        print("  note: %s" % n)
    print("state: %s" % Path(cfg["state_dir"]).resolve())
    return 1 if total_new else 0


if __name__ == "__main__":
    sys.exit(main())
