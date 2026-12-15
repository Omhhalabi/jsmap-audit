# jsmap-audit

Analyze JavaScript bundles and their source maps. One file, stdlib only, no dependencies.

> **Authorized testing only.** Using this against systems you do not own or have written
> permission to test is likely illegal where you are. You are responsible for holding that
> permission before you point it at anything. **`jsmap_audit` has no scope gate**: it
> fetches whatever host your targets name, so you are the only control on where its
> packets go. `bundle_monitor` does still have one (the `scope` list in its config).
> The authors accept no liability for how you use it. Note that `--fetch-maps` may
> disclose the target URL to `web.archive.org`.

Point it at local files, live URLs, or a **Burp Suite export**, and it will:

1. **Recover original sources** from a `.map` (`sourcesContent`) into a real directory tree you can grep like a repo
2. **Inventory endpoints** — API paths, base URLs, absolute URLs, lazy-loaded chunk paths
3. **Extract secrets** — JWTs, cloud keys, private keys, and `clientSecret` / `apiKey` / `passphrase`-style assignments
4. **Locate sinks** — `innerHTML`, `eval`, `document.write`, `dangerouslySetInnerHTML`, `postMessage` listeners and wildcard targets

Findings land at original `file:line` when a map is available, and at byte offset plus a snippet when only the minified bundle is.

```
$ jsmap_audit.py app.min.js legacy.js --burp-xml sitemap.xml --out ./out

11 finding(s) across 5 bodies (2 recovered source files).
  secrets        4  (4 first-party)
  endpoints      3  (3 first-party)
  sinks          4  (4 first-party)

reports: ./out            # report.md, report.json, report.html, src/
```

## Install

```sh
curl -O https://raw.githubusercontent.com/Omhhalabi/jsmap-audit/main/jsmap_audit.py
python3 jsmap_audit.py --selftest
```

Python 3.11+ is what CI proves (3.11, 3.12 and 3.13). The code uses no syntax or stdlib feature newer than 3.8, so older interpreters should work — but 3.8–3.10 are EOL and absent from current GitHub runners, so they are untested rather than supported. No pip, no node, nothing to build. Run `--selftest` first — it proves every detector can actually see a planted item, which is the only reason to trust a zero result later.

## Usage

```sh
python3 jsmap_audit.py [targets ...] [--burp-xml FILE] [options]
```

`targets` are local file paths, globs, or `https://` URLs, mixed freely in one run.

| Flag | Effect |
|---|---|
| `--burp-xml FILE` | Read a Burp *Save item(s)* XML export. Repeatable. |
| `--map-inventory` | Burp exports only: stop after pass one and report **where the maps are**, with no analysis. O(items) memory. |
| `--fetch-maps` | Hunt for maps that are not shipped. Sends GETs, including one to `web.archive.org`. |
| `--verify` | Test found JWTs against the backend they are aimed at. Sends the credential to that host. |
| `--out DIR` | Output directory, default `./jsmap-out`. |
| `--quiet` | Suppress progress lines on stderr. |
| `--selftest` | Prove every detector sees a planted item, then exit. |

Exit codes: `0` clean, `1` secrets found, `2` bad usage, `3` selftest failed, `4` a detector errored, `5` something was refused.

On Windows use `py -3 jsmap_audit.py ...`. To run it as `./jsmap_audit.py`, `chmod +x` it first.

## Example commands

Every command below was run against a throwaway build before being written here. Output is
illustrative.

**Before anything else — prove the detectors work.** A zero result means nothing until this
passes.

```sh
python3 jsmap_audit.py --selftest
```

### A bundle and its map

```sh
python3 jsmap_audit.py app.min.js app.min.js.map --out ./audit
```

```
11 finding(s) across 3 bodies (2 recovered source files).
  secrets        3  (3 first-party)
  endpoints      4  (4 first-party)
  sinks          4  (4 first-party)
```

Pass the `.map` or leave it out — a sibling `app.min.js.map` on disk, and an inline
`data:` map inside the bundle, are both picked up with no flags and no network.

### A whole build output

```sh
python3 jsmap_audit.py "dist/**/*.js" --out ./audit
```

Quote the glob so your shell does not expand it — the tool recurses `**` itself.

### A Burp export (the main workflow)

```sh
python3 jsmap_audit.py --burp-xml sitemap.xml --out ./audit
```

Bodies come from the export, so this sends **no packets at all**. Inline `<script>` blocks
in HTML items are scanned too. See *Working from Burp* below for the export steps.

### Just tell me which bundles ship maps

```powershell
python3 jsmap_audit.py --burp-xml examples/sitemap.xml.sample --map-inventory --out ./audit
```

Pass one only: streams the whole export, holds no response bodies, and writes the
*Source map inventory* section and nothing else. Use it on an export too large to analyze
whole, or when the question is only "which of these bundles has a map, and where is it".

### A Burp export, then go and fetch the missing maps

```sh
python3 jsmap_audit.py --burp-xml sitemap.xml --fetch-maps --out ./audit
```

A Burp export rarely contains `.map` files, because you never browse them. This is the only
reason to add network to a Burp run.

### A live page: resolve its scripts, recover its sources

```sh
python3 jsmap_audit.py https://app.example.com/ --fetch-maps --out ./audit
```

Give it the HTML page and it resolves `<script src>` and `modulepreload` itself.

```
# one host per line; a bare host matches it AND its subdomains
app.example.com
```

### Test whether a found JWT actually works

```sh
python3 jsmap_audit.py --burp-xml sitemap.xml --verify --out ./audit
```

Four read-only GETs per token — bogus path, target with no token, target with the token, target with a same-shape wrong token —
then it diffs them. Redirects are never followed, so a `302` cannot hand the token to
another host.

### Combine everything in one run

```sh
python3 jsmap_audit.py "dist/**/*.js" https://app.example.com/assets/index.js \
    --burp-xml sitemap.xml --burp-xml history.xml \
    --fetch-maps --out ./audit
```

Local paths send nothing; URLs are fetched as given. One report covers the lot, deduped.

## Reading the output

```sh
ls audit/
# report.md  report.json  report.html  src/
```

`src/` is the recovered source tree — grep it like a repository:

```sh
grep -rn "api/v2" audit/src/
```

```
audit/src/src/features/catalog/loadWidget.js:41:  const r = await fetch(`${CFG.apiBase}/api/v2/widgets/fetch?id=${id}`);
```

`report.json` holds values up to 8 KB in full — this is the copy to take a credential from, since
the HTML clips for display. No extra dependency needed:

```sh
# every secret, tab-separated
python3 -c "import json;d=json.load(open('audit/report.json'));[print('%s\t%s'%(f['kind'],f['value'])) for f in d['findings'] if f['detector']=='secrets']"
```

```
google_api_key          AIzaSyB00000000000000000000000000000000
keyname:API_KEY         AIzaSyB00000000000000000000000000000000
keyname:clientSecret    Zq8sLm3PwRt6YvXn2KdB9HcEaJ4FgTu7
```

```sh
# first-party endpoints only
python3 -c "import json;d=json.load(open('audit/report.json'));[print(f['value']) for f in d['findings'] if f['detector']=='endpoints' and f['first_party']]"
```

```
https://api.example.invalid/v2
apiBase = https://api.example.invalid/v2
/api/v2/widgets/fetch?id=${id}
/graphql
```

**Read this one on every run** — it is what was *not* analyzed. Refusals, fetch
failures, missing files, undecodable Burp items, bodies that failed to decompress, maps
never found, and scripts referenced but skipped all land here:

```sh
python3 -c "import json;d=json.load(open('audit/report.json'));[print('-',n) for n in d['notes']]"
python3 -c "import json;d=json.load(open('audit/report.json'));[print('!',e) for e in d['errors']]"
```

A non-empty `errors` list means a detector or a map lookup failed, so its silence is not a clean result. The exit code says so too: `4` when a detector errored, `5` when something was refused — neither shares `0` with a clean run.

With `jq`, if you have it:

```sh
jq -r '.findings[] | select(.detector=="secrets") | [.kind,.value] | @tsv' audit/report.json
jq -r '.findings[] | select(.first_party) | .kind' audit/report.json | sort | uniq -c
jq -r '.notes[], ("ERROR: " + (.errors[]|tostring))' audit/report.json
jq -r '.meta | "\(.units) bodies, \(.recovered) sources, network: \(.network)"' audit/report.json
```

### In a script or CI

```sh
python3 jsmap_audit.py --burp-xml sitemap.xml --out ./audit --quiet
case $? in
  0) echo "no secrets found" ;;
  1) echo "secrets found - see audit/report.md" ; exit 1 ;;
  2) echo "bad usage, or every target failed" ; exit 2 ;;
  3) echo "SELFTEST FAILED - do not trust any result" ; exit 3 ;;
esac
```

## bundle_monitor.py — watching hosts over time

`jsmap_audit.py` answers *what is in this bundle now*. `bundle_monitor.py` answers *what
appeared since yesterday*: it walks a list of hosts, diffs what it finds against a stored
snapshot, and reports only what is new — so it can run on a timer without re-alerting on
the same finding every day.

```sh
cp bundle_monitor.config.sample.json bundle_monitor.config.json
$EDITOR bundle_monitor.config.json

python3 bundle_monitor.py --selftest                      # 23 assertions, offline
python3 bundle_monitor.py --config c.json --dry-run       # print the plan, no traffic
python3 bundle_monitor.py --config c.json --seed          # establish the baseline
python3 bundle_monitor.py --config c.json                 # steady state: only what is new
python3 bundle_monitor.py --config c.json --no-post       # scan + snapshot, never notify
python3 bundle_monitor.py --config c.json --no-validate   # decode tokens, never replay
```

Exit codes: `0` nothing new, `1` new findings, `2` bad usage or config, `3` selftest failed.

**It imports its detectors from `jsmap_audit`, and that is the point.** The scanner this was
generalised from went blind for months precisely because it carried a second, drifting copy
of the same regexes and nobody re-ran a control over it. One corpus, one selftest, two front
ends — a third copy would drift the same way.

### `bundle_monitor` keeps a scope gate

| Gate | Meaning |
|---|---|
| `scope` | Hosts whose static assets may be **fetched**. Fetching a public `.js` is what any browser does on page load. A bare host matches it and its subdomains. |
| `passive_only` | A subset that must never have a credential **replayed** at it — a partner SSO endpoint, a vendor portal, anything outside your active authorization. A token found there is decoded offline, reported, and marked for manual review. It is never sent. |

A host absent from `scope` is not touched at all; there is no wildcard. A `hosts` entry not
covered by `scope` aborts the run rather than being silently skipped.

That split is the security-critical behaviour, so the selftest asserts **both** directions:
a passive-only host must not replay *and* must still report the token, while an active host
*must* replay. Without that positive control, "no replay happened" is equally consistent
with a loop that never ran.

### State and secrets

Snapshots live in `state_dir` and **may contain live credentials** — the shipped
`.gitignore` excludes that directory and `bundle_monitor.config.json`, since the config
names real hosts. The webhook URL is read from an environment variable named by the config,
never stored in it.

Findings are keyed on the **secret**, not the bundle URL. Bundlers emit content-hashed
filenames, so keying on the URL would re-alert on every routine redeploy and the alerts
would be ignored inside a week.

## The source map inventory

Every Burp run writes a *Source map inventory* table: one row per bundle, plus a row for
any `.map` whose bundle was never captured. A row says where the map came from, whether
it was actually requested, and how many sources came out.

| status | means |
|---|---|
| `recovered (inline data URI)` | The bundle carries its own map. Free, no network. |
| `recovered (map present in the export)` | Burp already had the `.map`. |
| `recovered (fetched)` / `(Wayback copy)` | Retrieved with `--fetch-maps`. |
| `NOT CHECKED (offline)` | **No request was made.** The candidate URL is listed. |
| `no map found (every candidate tried)` | Requested and genuinely absent. |
| `map only - bundle not in export` | The sources are recoverable; the shipped bytes are not. |
| `in export but not a source map (...)` | A `.map` URL that answered with something else, and what. |

The distinction that matters is the middle one. **`NOT CHECKED` is not evidence that a
bundle ships no map** — nothing was asked. Only `no map found` means a request was made
and came back empty, and the header counts the two separately so an offline run can never
be read as a clean result.

Three more things the table carries:

- **Twin builds.** Bundles with the same SHA-256 are grouped and the row names every host
  serving them. Fixing one host and leaving its twin live otherwise reads as fixed.
- **Build drift.** A source map declares the `file` it describes. If that disagrees with
  the bundle it was applied to, the row says so — the recovered sources belong to a
  different build, which is possible whenever a site map spans weeks and the filenames are
  not content-hashed.
- **Dedupe.** A site map records the same bundle under every query string it was ever
  requested with. Rows are keyed on `(host, port, path)` with the query dropped, so a
  bundle requested fifty times is one row and one set of findings. The port is part of the
  key: two services on one host serve different bundles at the same path, and keying on the
  host alone silently discards one of them.

## Application workflow

The three detectors above find individual **strings**. This section answers a different
question: what does the application *do*, who is allowed to do it, and what does the
bundle give away. It runs on the same bodies, offline, and **changes no exit code** —
every row here is for a human to read.

### Calls behind a client-side privilege check

The useful finding is never the guard. It is the call *inside* the guard, because the
browser's check says nothing about whether the server repeats it.

```
| call                      | guard   | file   |
|---------------------------|---------|--------|
| `/api/v2/admin/widgets`   | isAdmin | app.js |
| `/api/v2/billing/refund`  | hasRole | app.js |
```

"Inside" is a claim about **structure**, and a regex cannot see structure, so there are
two tiers and the weaker one says so:

| tier | what it means |
|---|---|
| `CONFIRMED` | The call's byte offset is inside a block matched **brace for brace** from the guard, skipping braces that live inside strings and comments. |
| `PROXIMITY ONLY` | A guard is within 120 bytes *before* the call, but the block could not be resolved — a ternary, a `&&` chain, or minified code the matcher will not guess at. The pairing is unproven and labelled as such. |

Three things it deliberately does **not** do. A guard whose block *did* resolve emits no
proximity rows at all: a call outside that block is not guarded by it, so reporting it as
"nearby" would be wrong rather than merely weak. Proximity is forward-only, because a
guard cannot guard a call that precedes it. And `var isAdmin = user.admin` is dropped
entirely rather than demoted — an assignment is not a privilege test, and demoting it
produced rows that were false, not uncertain.

### Features

Routes grouped by path segment, and by module directory when a source map recovered real
filenames. **Grouping only.** Call order is not in the bytes, so an arrow between two
routes would be a guess, and this tool does not ship guesses as findings.

```
- alerts (3 routes)
  - /api/v2/alerts
  - /api/v2/alerts/{id}
  - /api/v2/alerts/{id}/timeline
  - from src/features/alerts
```

### Decisions made in the browser

Totals and prices computed in JS, a role read from `localStorage` or a JWT claim, a
quantity multiplied by a unit price, a status set to `approved` client-side. Each is a
candidate for tampering; the question each one poses is whether the server recomputes it.

### Information disclosure

Internal hostnames, email addresses, RFC1918 addresses, ticket IDs, debug flags, `TODO`
and `FIXME` comments, and absolute filesystem paths from stack traces. Not credentials —
those are in Findings — but **often personal data**, which means `report.json` can now
carry names and addresses as well as the secrets it already held. Treat the output
directory accordingly.

## Working from Burp

Burp Community has no REST API and cannot save a project file, so the export is the whole hand-off — and it is the better input anyway, because it carries the response bodies you already fetched.

1. **Target → Site map**, or **Proxy → HTTP history**
2. Select the items (Ctrl-A works), right-click → **Save item(s)**
3. Save as XML, then `jsmap_audit.py --burp-xml that-file.xml`

Every `.js` body Burp saw is analyzed with **no refetch and no new packets**. Inline `<script>` blocks are pulled out of HTML items too — a config blob in the page head is where app keys usually live. Images, fonts and CSS are skipped.

A Burp export rarely contains the `.map` files, because you never browse those — that is exactly what the inventory is for. It derives the candidate URL for every bundle (from the bundle's own `sourceMappingURL`, or the conventional `<bundle>.js.map` sibling when the build stripped that comment) and lists it as `NOT CHECKED`. Add `--fetch-maps` to go get them, or `--map-inventory` to see the list without sending anything.

Site map and Proxy history exports use the same `<item>` schema, so one flag reads both. The reader makes two passes: the first streams the file and builds the inventory holding no bodies, which is why it works on an export larger than memory; the second re-streams and keeps one body per `(host, path)`.

## Network discipline

**Offline by default.** A local path or a Burp import sends nothing.

**There is no scope gate.** Earlier versions required `--roe`, a file of hosts the run was allowed to touch, and refused every other host. That requirement was removed: the two flags that generate traffic — `--fetch-maps` and `--verify` — now send GETs to whatever hosts your targets name, and nothing in the tool will stop a typo. What it still does is tell you where the packets went:

Redirects are followed, but never silently: a hop onto a different host is recorded as `NEW HOST <name>`, and an `https` → `http` downgrade as `DOWNGRADED to http`. A chain stops after three hops and says so. All of that is covered by `--selftest`.

One caveat worth knowing before you use `--fetch-maps`: its last resort is to look for an
archived copy of the bundle, which means the **target URL** is sent to `web.archive.org`.
The request itself goes to a third
party, and that URL may name an internal host. Omit `--fetch-maps` if that is not acceptable.

`--verify` replays a found JWT at the host it is aimed at, so it is opt-in and separate from map fetching. Four read-only GETs per token — a bogus path, the target path with no token, the target path with the token, and the target path with a same-shape token that is certainly invalid — then it diffs them. The fourth is the control that makes a refusal mean anything: if the server answers a known-bad credential exactly as it answers the real one, it never evaluated either, and the verdict is `UNTESTED` rather than `REJECTED`:

| Verdict | Means |
|---|---|
| `NO ENDPOINT (SPA fallback)` | The host answers 200 + `index.html` for any route. The token proved nothing. |
| `OPEN ENDPOINT (auth not required)` | Same response with and without the token. It is an open endpoint, not a credential leak. |
| `LIVE` | The token is accepted and the response differs from both controls. |
| `DEAD (signing key not resolvable)` | The backend parsed the credential and could not resolve its signing key. |
| `DEAD (expired)` | The backend parsed the credential and reports it expired. |
| `OPEN ENDPOINT (any credential accepted)` | 200 for a credential known to be invalid. The route accepts anything, which is a finding of its own. |
| `UNTESTED (auth scheme refused)` | The server rejected the auth *scheme* before any credential lookup (`unsupported_token_type` / `invalid_request`). Nothing was learned about the credential. |
| `UNTESTED (bad credential answers the same)` | The server answered a known-bad credential with the same error code as the real one. This oracle cannot tell them apart, so the credential is neither live nor dead. |
| `REJECTED` | The server told the real credential and a known-bad one apart, and refused the real one. This is the only honest "dead" answer. |
| `UNKNOWN` | No usable response (network failure, or a status the oracle does not interpret). |

The three controls are not optional. A bare `200` on an SPA host, or on an endpoint that never required auth, is how a dead constant gets written up as a live credential — and a `401` from a server that refused the auth *scheme* without ever looking a credential up is how a live one gets written off as dead. The wrong-credential probe is what separates those two: if the server answers a known-bad credential exactly as it answers the real one, the verdict is `UNTESTED`, not `REJECTED`.

## What reaches the report

Both bodies, always. When a map is recovered, the **shipped bundle is scanned as well as the recovered sources**, never instead of them — a key inlined at build time by DefinePlugin or `import.meta.env` exists only in the bytes that shipped and appears in no `sourcesContent` entry. Scanning only the recovered sources made the tool blinder the better the target's build hygiene was.

Every silence is written down. Refusals, fetch failures, missing input files, skipped directories, undecodable Burp items, bodies that failed to decompress, maps that were never found, and scripts referenced but not analyzed all appear in the report — not only on stderr. A refused run must not be indistinguishable from a clean one.

Deduped, never truncated. One secret in 40 chunks is one entry listing all 40 locations. Values are shortened for display in the HTML only; `report.json` holds them up to an 8 KB cap, and that is the copy to take a credential from.

## Known limits

Read these before you call a bundle clean.

- **Regex only, stdlib only.** String concatenation (`"/api/" + v + "/users"`) is not resolved. **A zero result is not evidence that a bundle is clean.**
- **Aliased sinks need dataflow.** `el["innerHTML"] = x` and `{innerHTML: x}` are matched; `const s = "innerHTML"; el[s] = x` is not.
- **Minified-only findings** carry a byte offset and a line within the minified file, not an original source location.
- **Brotli and zstd** responses in a Burp export are reported as unanalyzed — neither is in the Python standard library. A body that fails to decompress is reported too, rather than analyzed as mojibake.
- **Nothing is excluded.** `node_modules` and vendor code are scanned and reported; they are ranked below first-party code and greyed in the HTML, never dropped. An exclusion filter is how you lose the one finding that mattered.
- **Guard linkage reads structure, not semantics.** A `CONFIRMED` row means the call is inside the guard's block — not that the guard is the only way to reach it. A call also reachable by an unguarded path is still reported as guarded.
- **Feature grouping is by path segment.** Two unrelated features sharing a prefix group together, and one feature split across prefixes appears twice.
- **The workflow section can contain personal data.** Email addresses and names reach `report.json` alongside the credentials it already held.

## Why the selftest matters

A detector that silently matches nothing is indistinguishable from a clean target. `--selftest` runs one planted item per detector, a clean file to prove they stay quiet, and a regression case for every blind spot ever found here.

```
$ jsmap_audit.py --selftest
  secrets:tier2-backtick             SEES
  secrets:UPPER_SNAKE                SEES
  secrets:dashed-header              SEES
  secrets:compound-name              SEES
  endpoints:query-string             SEES
  endpoints:single-segment           SEES
  sinks:bracket-notation             SEES
  negative-control-clean-file        QUIET
  escaped-json-blob-recovered        OK (shipped form: 1 secret hits, de-escaped: 3)
  build-inlined-needs-shipped-body   OK (recovered source: 0 secrets, shipped body: 3)
  md-fence-cannot-be-escaped         OK
  oracle:dead key                    OK
selftest: PASS
```

Every line in that list is there because the detector was once blind. A sample:

| Was blind to | Because |
|---|---|
| `` `${base}/api/v2/widgets` `` | `RE_PATHLIKE` anchored the path at the quote, so the normal modern spelling matched **nothing** |
| `API_KEY`, `CLIENT_SECRET` | the pattern had no `re.I`, and UPPER_SNAKE is the dominant spelling in bundled config |
| `X-Api-Key` | `_?` did not accept a dash |
| `dbPassword`, `smtpPassword` | a `\b` before the key name fails between `b` and `P` |
| `/graphql`, `/login`, `/token` | a single-segment filter discarded exactly the most interesting routes |
| `?id=${id}&expand=all` | the path character class stopped at `?` |
| build-inlined keys | recovering a map replaced the shipped body instead of adding to it |
| `"{\"apiKey\":\"...\"}"` | every regex anchors on a quote, and an escaped quote is a backslash followed by one |

## Precision, measured

Widening the key-name patterns gains hits from minified code, so the value side was
tightened against a large corpus of real minified bundles rather than against intuition.
The overwhelming majority of the extra Tier-2 hits turned out to be noise, of exactly two
shapes:

| Noise shape | Example | Filtered by |
|---|---|---|
| spliced code fragment | `'),A?q.a.createElement('` | a credential essentially never contains brackets, braces or a semicolon |
| camelCase identifier | `unProtectSheetPassword` | a real passphrase (`correcthorsebatterystaple`) has no `a`→`B` hump; length alone cannot separate them |

The filter cuts that noise without touching the real hits, so Tier 2 stays worth reading.
Some of what it removes was being reported before the key names were widened at all, which
makes it a precision gain on the previous behaviour as well as on the new.

Both halves are a tested control: `fp-control-minified-noise` asserts the verbatim noise
strings stay quiet, and `tp-control-basic-auth-password` asserts the same patterns still
fire on the real credential shape. A quiet false-positive corpus proves nothing on its
own — it is equally consistent with a detector that sees nothing at all.

Which is the argument for the selftest, not against the tool: the first run of the suite found three blind detectors, and an independent review pass found eight more. Run `--selftest` after any edit you make to a pattern.

## Handling hostile input

The tool parses files a target controls, so a few properties are tested rather than assumed:

- Burp XML is parsed with `xml.etree.ElementTree`, which does not resolve external
  entities — the parse aborts and the refusal is recorded rather than handing back a
  short export as if it were whole. Internal entities *are* expanded, so item bodies
  are capped and a hit on the cap is recorded too. An external-entity item, a
  nested-entity item and a benign control are all in the test sweep
- `sources` paths from a map are forced under the output directory; `webpack:///../../../etc/passwd` lands as `etc/passwd.js`
- the HTML report escapes bundle content, and the Markdown report fences it so a crafted value cannot forge a clean `Secrets (0)` section
- `--verify` never follows a redirect, so a `302` cannot hand a harvested Bearer token to another host
- no regex has a nested quantifier behind an optional group. Measured on 3.3 MB of
  single-line minified JS: about 3 seconds, and roughly linear in file size. Line
  numbers are counted per finding, so a file with thousands of hits on one line pays
  a little more -- 6,400 findings cost about twice 100, not sixty-four times

## Scope and intent

For use on systems you are authorized to test. `jsmap_audit`'s network paths are opt-in and read-only — `GET` requests only, no writes, and the default mode sends no packets at all — but they are **not** scope-gated: the tool fetches whatever host you name and offers no second opinion about it. `bundle_monitor` differs in two ways worth knowing before you schedule it: it `POST`s its summary to the webhook URL you configure, and it replays the JWTs it finds against hosts in its `scope` unless you pass `--no-validate`.

## Licence

MIT
