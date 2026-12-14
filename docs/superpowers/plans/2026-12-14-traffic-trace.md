# Traffic trace Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A "Traffic trace" dashboard page that searches indexed NetScaler configurations from a URL down to back-end servers, and from a back-end server up to every URL and VIP that reaches it.

**Architecture:** A pure package `scalar.trace` extracts redacted configuration objects from ns.conf text, evaluates common policy expressions, and walks the object graph. The monitoring service keeps a history-preserving index of those objects in two new database tables. The web process reads the rows valid at a chosen time, resolves the typed host through DNS, walks the graph, and the single-page UI renders the chains as trees.

**Tech Stack:** Python 3.12, SQLAlchemy Core (PostgreSQL / SQLite), FastAPI, vanilla JS + CSS (no dependencies), pytest, mypy strict, ruff.

**Spec:** `docs/superpowers/specs/2026-12-14-traffic-trace-design.md`

## Global Constraints

- Read-only: nothing in this feature writes to an appliance or changes configuration state.
- Index rows hold only values taken from `redact_line(...)` output; responses pass through `registry.scrub_value`.
- `SCHEMA_VERSION` stays 1; new tables are added through `metadata` and `create_all`.
- Page name "Traffic trace", hash `#trace`, lucide icon `route`, under MONITORING after Configuration, visible to admin, operator and viewer.
- DNS at search time only, A and AAAA, 2 s timeout; DNS-derived matches carry `via: "dns"`.
- Hop depth limit 4; result cap 200 top-level entry points (`truncated: true` when hit).
- Query length 1..2048; index running configuration only.
- Verdict colours use neutral and link tokens, never severity tokens (`docs/design-system.md`).
- No CLI command.
- Line length 100; `mypy --strict`; `ruff check src tests` clean.
- Tests on macOS: run pytest with a short `--basetemp` (AF_UNIX path limit); use a fresh Python 3.12 environment (the repo `.venv` is broken).

## Review Focus

1. URLs typed loosely (no scheme, upper-case host, trailing dot, explicit port, IPv6 literal `[2001:db8::10]:443`, query string) must normalise to the same search; pinned in Task 4.
2. Rules quoted with escaped quotes or q-strings (`-rule "HTTP.REQ.HOSTNAME.EQ(\"a.example.com\")"`, `q{...}`) must evaluate, not fall to "may match"; pinned in Task 1 and Task 2.
3. Non-addressable LB vservers (`0.0.0.0 0`) must never be entry points by IP and must still be reachable through CS; pinned in Task 4.
4. A service created with a literal IP next to the auto-created server object of the same name must give one back-end, not two; pinned in Task 5.
5. `as_of` before a device's first snapshot gives no results for that device with an explanatory note, and `as_of` in the future behaves as now; pinned in Task 3 and Task 7.

---

## File Structure

| File | Responsibility |
|---|---|
| `src/scalar/trace/__init__.py` | Package marker, docstring only |
| `src/scalar/trace/expressions.py` | Three-valued evaluator for advanced and classic CS / responder rules over host and path |
| `src/scalar/trace/model.py` | ns.conf text to `TraceObject` documents (redacted, bindings folded) |
| `src/scalar/trace/index.py` | `ConfigIndexer` (snapshot history to `trace_objects` rows) and readers |
| `src/scalar/trace/resolve.py` | Query parsing, URL-direction and server-direction graph walks, HA grouping |
| `src/scalar/trace/dns.py` | Bounded async host lookup |
| `src/scalar/store/database.py` | `trace_objects`, `trace_progress` tables; `ensure_trace_tables()` |
| `src/scalar/daemon/service.py` | Create tables at start; sync index per device in `config_loop` |
| `src/scalar/web/data.py`, `src/scalar/web/app.py` | `GET /api/trace` |
| `src/scalar/web/static/index.html`, `app.js`, `style.css` | Navigation entry and page |
| `src/scalar/web/demo.py` | Realistic sample configurations, indexed |
| `README.md` | "Traffic trace" row in "Administer the platform" |
| `tests/unit/test_trace_expressions.py`, `test_trace_model.py`, `test_trace_index.py`, `test_trace_resolve.py` | Unit tests |
| `tests/unit/test_web.py`, `tests/unit/test_service.py` | Endpoint and daemon wiring tests |

Shared test fixture text: put one realistic ns.conf (`ESTATE_LON`, `ESTATE_NYC`) in `tests/unit/trace_fixtures.py` in Task 2 and reuse it in Tasks 3 to 7. It must contain: a CS vserver `cs_portal` (SSL 203.0.113.10:443, certkey `wildcard.example.com` bound with `-SNICert`) with policies `pol_app` (priority 100, host EQ `portal.example.com` and path STARTSWITH `/app`, action to `lb_app`), `pol_api` (priority 110, `HTTP.REQ.HEADER("X-Api").EXISTS`), a responder policy `rs_legacy` (path STARTSWITH `/old`, redirect to `https://portal.example.com/app/`) and default `lb_default`; non-addressable `lb_app` (HTTP 0.0.0.0 0, ROUNDROBIN, COOKIEINSERT, backup `lb_app_dr`) bound to service group `sg_app` (members `web01` 10.20.4.11:8080, `web02` 10.20.4.12:8080 DISABLED, monitor `mon_http` HTTP-ECV); `lb_default` bound to service `svc_static 10.20.5.20 HTTP 80` plus `add server 10.20.5.20 10.20.5.20`; an FQDN server `web03` (`web03.internal.example.com`) in `sg_app_dr` behind `lb_app_dr`; a Gateway `gw_citrix` (SSL 203.0.113.20:443) with a session policy whose action has `-wihome "https://storefront.example.com/Citrix/StoreWeb"` and an STA server `http://10.20.9.9`; an LB vserver `lb_storefront` at 203.0.113.30:443 (the StoreFront VIP, so the Gateway hops into it) with servers `sf01`/`sf02`; `add dns addRec storefront.example.com 203.0.113.30`; a GSLB vserver `gslb_portal` bound to domain `portal.example.com` with GSLB service `gs_nyc` pointing at 198.51.100.10:443 (a VIP on the NYC device); a pattern set; a `system user` line with a password; an unparsable line. `ESTATE_NYC` holds `lb_portal_nyc` at 198.51.100.10:443 bound to `sg_nyc` with member 10.40.1.11:8080.

---

### Task 1: Policy expression evaluator

**Files:**
- Create: `src/scalar/trace/__init__.py`, `src/scalar/trace/expressions.py`
- Test: `tests/unit/test_trace_expressions.py`

**Interfaces:**
- Produces:
  - `class Verdict(enum.StrEnum)`: `MATCHES = "matches"`, `NO_MATCH = "no_match"`, `MAY_MATCH = "may_match"`
  - `@dataclass(frozen=True, slots=True) class Request: host: str; path: str; query: str = ""` (host lower-case without port; `url` property returns `path` plus `?query` when present)
  - `@dataclass(frozen=True, slots=True) class Evaluation: verdict: Verdict; reason: str | None = None`
  - `evaluate(rule: str, request: Request, patsets: Mapping[str, Sequence[str]] | None = None) -> Evaluation`
  - `evaluate_classic(url: str | None, domain: str | None, request: Request) -> Evaluation`

- [ ] **Step 1: Write the failing tests**

```python
REQ = Request("portal.example.com", "/app/login", "x=1")

@pytest.mark.parametrize("rule,verdict", [
    ('HTTP.REQ.HOSTNAME.EQ("portal.example.com")', "matches"),
    ('HTTP.REQ.HOSTNAME.SET_TEXT_MODE(IGNORECASE).EQ("PORTAL.example.com")', "matches"),
    ('HTTP.REQ.HOSTNAME.EQ("PORTAL.example.com")', "no_match"),            # case-sensitive by default
    ('HTTP.REQ.HOSTNAME.TO_LOWER.EQ("portal.example.com")', "matches"),
    ('HTTP.REQ.HOSTNAME.SERVER.EQ("portal.example.com")', "matches"),
    ('HTTP.REQ.HEADER("Host").CONTAINS("example")', "matches"),
    ('HTTP.REQ.URL.PATH.STARTSWITH("/app")', "matches"),
    ('HTTP.REQ.URL.ENDSWITH("x=1")', "matches"),
    ('HTTP.REQ.URL.PATH.ENDSWITH("/login") && !HTTP.REQ.HOSTNAME.CONTAINS("intranet")', "matches"),
    ('(HTTP.REQ.URL.PATH.STARTSWITH("/api") || HTTP.REQ.HOSTNAME.EQ("x")) && true', "no_match"),
    ('HTTP.REQ.URL.PATH.STARTSWITH_ANY("paths")', "matches"),             # patset paths has "/app"
    ('HTTP.REQ.HOSTNAME.EQUALS_ANY("hosts")', "no_match"),
    ('HTTP.REQ.HEADER("X-Api").EXISTS', "may_match"),
    ('CLIENT.IP.SRC.IN_SUBNET(10.0.0.0/8) && HTTP.REQ.URL.PATH.STARTSWITH("/app")', "may_match"),
    ('CLIENT.IP.SRC.IN_SUBNET(10.0.0.0/8) && HTTP.REQ.URL.PATH.STARTSWITH("/nope")', "no_match"),
    ('CLIENT.IP.SRC.IN_SUBNET(10.0.0.0/8) || HTTP.REQ.URL.PATH.STARTSWITH("/app")', "matches"),
    ("true", "matches"), ("false", "no_match"), ("HTTP.REQ.URL.PATH.STARTSWITH(", "may_match"),
])
def test_evaluate(rule, verdict): ...  # evaluate(rule, REQ, {"paths": ["/app"], "hosts": ["a"]}).verdict == verdict

def test_may_match_has_a_reason():  # evaluate('HTTP.REQ.COOKIE("a").EXISTS', REQ).reason names the unsupported part
def test_escaped_quotes_from_nsconf_are_accepted():
    # unquote() of the ns.conf token leaves \" sequences already resolved; rules written with q{} too
    assert evaluate('HTTP.REQ.HOSTNAME.EQ(q{portal.example.com})', REQ).verdict == "matches"
def test_classic_policies():
    # evaluate_classic("/app/*", None, REQ) matches; ("/api/*", None) no_match;
    # (None, "portal.example.com") matches; ("/app/*", "other.example.com") no_match; (None, None) may_match
```

- [ ] **Step 2: Run, expect failure:** `pytest tests/unit/test_trace_expressions.py -q` → `ModuleNotFoundError: scalar.trace`

- [ ] **Step 3: Implement `evaluate` and `evaluate_classic`.** A small recursive-descent parser over a tokenizer (string literals in `"..."` with backslash escapes and `q{}`/`q()`/`q[]`/`q<>`/`qX..X`, identifiers, `.`, `(`, `)`, `&&`, `||`, `!`, `true`, `false`). Supported subjects: `HTTP.REQ.HOSTNAME[.SERVER]`, `HTTP.REQ.HEADER("Host")`, `HTTP.REQ.URL`, `HTTP.REQ.URL.PATH`; transforms `SET_TEXT_MODE(IGNORECASE)`, `TO_LOWER`; predicates `EQ`, `STARTSWITH`, `ENDSWITH`, `CONTAINS`, `EQUALS_ANY`, `CONTAINS_ANY`, `STARTSWITH_ANY` (unknown patset name gives MAY_MATCH). Any other term evaluates to MAY_MATCH with reason. Combine three-valued: AND gives NO_MATCH if any NO_MATCH, MATCHES if all MATCHES, else MAY_MATCH; OR is the dual; NOT swaps MATCHES and NO_MATCH. A parse error yields MAY_MATCH with reason `"expression not understood"`. Classic `-url` is a shell-style wildcard on the path; `-domain` is a case-insensitive host compare; both given means both must match.

- [ ] **Step 4: Run, expect pass:** `pytest tests/unit/test_trace_expressions.py -q`

- [ ] **Step 5: Commit** `git commit -m "Trace: evaluate common NetScaler policy expressions" -- src/scalar/trace tests/unit/test_trace_expressions.py`

---

### Task 2: Object extraction from ns.conf

**Files:**
- Create: `src/scalar/trace/model.py`, `tests/unit/trace_fixtures.py`
- Test: `tests/unit/test_trace_model.py`

**Interfaces:**
- Consumes: `scalar.parse.nsconf.redact_line`, `parse_command`, `unquote`, `NsConfParseError`.
- Produces:
  - `@dataclass(frozen=True, slots=True) class TraceObject: kind: str; name: str; document: dict[str, Any]; ip: str | None = None; port: int | None = None; host: str | None = None` with property `digest -> str` (sha256 hex of `json.dumps` of all fields, `sort_keys=True`).
  - `@dataclass(frozen=True, slots=True) class Extraction: objects: list[TraceObject]; skipped: int`
  - `extract_objects(text: str) -> Extraction`
  - `KINDS: frozenset[str]` = the spec's kind list (`cs_vserver`, `lb_vserver`, `vpn_vserver`, `aaa_vserver`, `gslb_vserver`, `gslb_service`, `gslb_site`, `cs_policy`, `cs_action`, `service`, `service_group`, `server`, `monitor`, `certkey`, `dns_record`, `responder_policy`, `rewrite_policy`, `session_policy`, `session_action`, `patset`).
  - Document keys the resolver relies on (all lists default to empty):
    - vservers (`cs_`, `lb_`, `vpn_`, `aaa_`): `protocol`, `ip`, `port`, `state`, `certkeys: [{name, sni}]`, `responder: [{policy, priority, goto}]`, `rewrite: [{policy, priority}]`
    - `lb_vserver`: `lb_method`, `persistence`, `persistence_timeout`, `backup`, `redirect_url`, `services`, `service_groups`
    - `cs_vserver`: `policies: [{policy, priority, target}]` (target from bind `-targetLBVserver` when present), `default_lb`
    - `vpn_vserver`: `session_policies: [{policy, priority}]`, `sta_servers: [url]`; `aaa_vserver`: `auth_policies`
    - `gslb_vserver`: `domains`, `services`, `lb_method`; `gslb_service`: `server_ip`, `port`, `protocol`, `site` (row `ip`/`port` set)
    - `cs_policy`: `rule`, `action`, `url`, `domain`; `cs_action`: `target_lb`, `target_expr`
    - `service`: `server`, `protocol`, `port`, `state`, `monitors` (row `ip` = server IP, resolved through the server object when the positional is a name)
    - `service_group`: `protocol`, `state`, `monitors`, `members: [{server, ip, host, port, weight, state}]`
    - `server`: `ip` or `domain`, `state` (row `ip` or `host`)
    - `monitor`: `type`, `send`, `recv`, `interval`; `certkey`: `cert`, `key`
    - `dns_record`: `type` (`A`, `AAAA`, `CNAME`), `target` (row `host` = record name lower-case without trailing dot, `ip` for A/AAAA)
    - `responder_policy`: `rule`, `action`, `action_type`, `target`; `rewrite_policy`: `rule`, `action`; `session_policy`: `rule`, `action`; `session_action`: `wihome`, `storefronturl`; `patset`: `patterns`
  - Vserver rows carry `ip`/`port` only when addressable (not `0.0.0.0`/`::` or port 0).

- [ ] **Step 1: Write the failing tests** against `ESTATE_LON`:

```python
def test_extracts_chain_objects():
    objs = {(o.kind, o.name): o for o in extract_objects(ESTATE_LON).objects}
    cs = objs["cs_vserver", "cs_portal"]
    assert (cs.ip, cs.port, cs.document["protocol"]) == ("203.0.113.10", 443, "SSL")
    assert cs.document["default_lb"] == "lb_default"
    assert [p["policy"] for p in cs.document["policies"]] == ["pol_app", "pol_api"]
    assert cs.document["certkeys"] == [{"name": "wildcard.example.com", "sni": True}]
    assert cs.document["responder"][0]["policy"] == "rs_legacy"
    assert objs["lb_vserver", "lb_app"].ip is None and objs["lb_vserver", "lb_app"].document["backup"] == "lb_app_dr"
    members = objs["service_group", "sg_app"].document["members"]
    assert {(m["server"], m["ip"], m["port"], m["state"]) for m in members} == {
        ("web01", "10.20.4.11", 8080, "ENABLED"), ("web02", "10.20.4.12", 8080, "DISABLED")}
    assert objs["server", "web03"].host == "web03.internal.example.com"
    assert objs["service", "svc_static"].ip == "10.20.5.20"
    assert objs["dns_record", "storefront.example.com"].ip == "203.0.113.30"
    assert objs["gslb_service", "gs_nyc"].ip == "198.51.100.10"
    assert objs["gslb_vserver", "gslb_portal"].document["domains"] == ["portal.example.com"]
    assert objs["session_action", ...].document["wihome"] == "https://storefront.example.com/Citrix/StoreWeb"
    assert objs["vpn_vserver", "gw_citrix"].document["sta_servers"] == ["http://10.20.9.9"]

def test_rule_with_escaped_quotes_is_unquoted():
    assert objs["cs_policy", "pol_app"].document["rule"].startswith('HTTP.REQ.HOSTNAME')
    assert '\\"' not in objs["cs_policy", "pol_app"].document["rule"]

def test_secrets_never_reach_documents():  # "fixture-password" from the system user line absent from json.dumps of every object
def test_unparsable_lines_are_counted():   # extract_objects(ESTATE_LON).skipped == 1
def test_digest_is_stable_and_content_sensitive():  # same text gives equal digests; changing a member port changes sg_app's digest only
def test_binding_before_add_is_folded():     # a bind line placed before its add line still lands in the document
```

- [ ] **Step 2: Run, expect failure:** `pytest tests/unit/test_trace_model.py -q`

- [ ] **Step 3: Implement `extract_objects`.** Two passes over `redact_line(line)` parsed with `parse_command` (`NsConfParseError` and unparsable lines count toward `skipped`): first collect `add` commands into per-kind dicts, then apply `bind`/`set` commands, then resolve server names to IP/host for services and members. Store strings with `unquote`. Ports as `int`.

- [ ] **Step 4: Run, expect pass**, then `ruff check src/scalar/trace tests/unit` and `mypy`.

- [ ] **Step 5: Commit** `git commit -m "Trace: extract redacted configuration objects from ns.conf" -- src/scalar/trace tests/unit/test_trace_model.py tests/unit/trace_fixtures.py`

---

### Task 3: History-preserving index

**Files:**
- Modify: `src/scalar/store/database.py`
- Create: `src/scalar/trace/index.py`
- Test: `tests/unit/test_trace_index.py`

**Interfaces:**
- Consumes: `extract_objects`, `TraceObject` (Task 2); `SnapshotStore.history`, `.content`.
- Produces:
  - Tables in `database.py` (same `metadata`): `trace_objects(id Integer PK autoincrement, device String(63), kind String(32), name Text, digest String(64), ip String(45) nullable, port Integer nullable, host Text nullable, document JSON, valid_from DateTime(tz), valid_to DateTime(tz) nullable)` with indexes on `(device, valid_to)`, `ip`, `host`, `(device, kind, name)`; `trace_progress(device String(63) PK, position Integer, last_sha256 String(64), last_at DateTime(tz), indexed_at DateTime(tz), skipped_lines Integer)`.
  - `Database.ensure_trace_tables(self) -> None` (`metadata.create_all(self.engine, tables=[trace_objects, trace_progress])`).
  - `class ConfigIndexer: __init__(self, store: SnapshotStore, database: Database) -> None; sync(self, device: str) -> int` (returns snapshots indexed).
  - `@dataclass(frozen=True, slots=True) class IndexProgress: position: int; last_sha256: str; last_at: datetime; indexed_at: datetime; skipped_lines: int`
  - `load_objects(database: Database, devices: Sequence[str], as_of: datetime | None = None) -> dict[str, list[TraceObject]]`
  - `index_progress(database: Database) -> dict[str, IndexProgress]`

- [ ] **Step 1: Write the failing tests** (SQLite database in `tmp_path`, `FileSnapshotStore` in `tmp_path`):

```python
def test_backfill_indexes_every_snapshot_and_keeps_history():
    # three running snapshots at t1, t2, t3: web02 added at t2, web01 port changed at t3
    assert indexer.sync("adc") == 3 and indexer.sync("adc") == 0
    def members(at): ... # load_objects(db, ["adc"], at) -> sg_app document members
    assert members(t1) == {"web01:8080"} and members(t2) == {"web01:8080", "web02:8080"}
    assert members(t3) == {"web01:9090", "web02:8080"} and members(None) == members(t3)
def test_unchanged_objects_are_not_rewritten():  # row count after t2 == row count after t1 + changed objects only
def test_revert_to_an_earlier_hash_is_indexed():  # snapshot content A, B, A again -> 3 positions, current == A's objects
def test_resume_after_interruption():  # make the second snapshot's transaction raise once; sync again -> progress.position == 3, no duplicate current rows
def test_as_of_before_first_snapshot_is_empty_and_future_is_now():
    assert load_objects(db, ["adc"], t1 - timedelta(days=1)) == {"adc": []}
    assert load_objects(db, ["adc"], datetime.now(UTC) + timedelta(days=9)) == load_objects(db, ["adc"])
def test_progress_records_skipped_lines():  # index_progress(db)["adc"].skipped_lines == 1
def test_ensure_trace_tables_is_idempotent_and_keeps_schema_version():  # call twice; db.check() still passes
def test_saved_snapshots_are_ignored():
```

- [ ] **Step 2: Run, expect failure:** `pytest tests/unit/test_trace_index.py -q`

- [ ] **Step 3: Implement.** `sync`: read `store.history(device, "running")`, skip the first `position` entries, and for each remaining snapshot in one `engine.begin()` transaction: extract, load the device's current rows keyed by `(kind, name)`, set `valid_to = snapshot.at` on rows whose digest changed or disappeared, insert new and changed rows with `valid_from = snapshot.at`, upsert `trace_progress`. `load_objects` filters `valid_from <= as_of AND (valid_to IS NULL OR valid_to > as_of)`; `as_of=None` means `valid_to IS NULL`; a future `as_of` is clamped to now. SQLite returns naive datetimes: make them UTC-aware the way `database._aware` does.

- [ ] **Step 4: Run, expect pass.**

- [ ] **Step 5: Commit** `git commit -m "Trace: history-preserving configuration index" -- src/scalar/store/database.py src/scalar/trace/index.py tests/unit/test_trace_index.py`

---

### Task 4: Resolver, URL direction

**Files:**
- Create: `src/scalar/trace/resolve.py`
- Test: `tests/unit/test_trace_resolve.py`

**Interfaces:**
- Consumes: `TraceObject` (Task 2); `evaluate`, `evaluate_classic`, `Request`, `Verdict` (Task 1).
- Produces:
  - `@dataclass(frozen=True, slots=True) class Estate: objects: Mapping[str, Sequence[TraceObject]]; pairs: Mapping[str, str]` (device to HA pair name; unpaired devices absent)
  - `@dataclass(frozen=True, slots=True) class UrlQuery: host: str | None; ip: str | None; port: int | None; path: str; query: str; scheme: str | None`
  - `parse_url_query(text: str) -> UrlQuery` (raises `ValueError` on empty or unusable input)
  - `@dataclass(frozen=True, slots=True) class TraceResult: results: list[dict[str, Any]]; truncated: bool`
  - `trace_url(estate: Estate, query: UrlQuery, dns_addresses: Sequence[str] = ()) -> TraceResult`
  - `MAX_RESULTS = 200`, `MAX_HOPS = 4`
  - Result dict: `{"pair": str | None, "devices": [str], "nodes_differ": bool, "entry": {"device", "kind", "name", "ip", "port", "protocol"}, "matched_by": [{"type": "vip"|"dns"|"dns_record"|"gslb"|"rule"|"certkey"|"session_url"|"redirect_url", "detail": str}], "chain": Node}`
  - Node dict: `{"kind": str, "name": str, "device": str, "settings": dict, "verdict"?: "matches"|"no_match"|"may_match"|"answered"|"not_reached"|"default"|"shadowed"|"may_take_precedence", "reason"?: str, "via"?: "dns", "hop"?: True, "loop"?: True, "children": [Node]}`

- [ ] **Step 1: Write the failing tests** (estate built from `extract_objects(ESTATE_LON)` on devices `adc-lon-01` and `adc-lon-02` paired as `london-adc`, and `ESTATE_NYC` on `adc-nyc-01`):

```python
@pytest.mark.parametrize("text", ["portal.example.com/app/login", "https://PORTAL.example.com./app/login?x=1",
                                  "https://portal.example.com:443/app/login"])
def test_url_normalisation(text):  # host "portal.example.com", port 443 when https or explicit, path "/app/login"
def test_ipv6_literal(): # parse_url_query("[2001:db8::10]:443").ip == "2001:db8::10" and port 443
def test_parse_rejects_garbage(): # "", "   ", "http://" raise ValueError
def test_dns_match_walks_cs_policy_to_servers():
    r = trace_url(estate, parse_url_query("https://portal.example.com/app/login"), ["203.0.113.10"])
    first = r.results[0]
    assert first["pair"] == "london-adc" and first["devices"] == ["adc-lon-01", "adc-lon-02"]
    assert {"type": "dns", "detail": "203.0.113.10"} in first["matched_by"]
    # chain: cs_portal -> pol_app (matches) -> lb_app -> sg_app -> web01 10.20.4.11:8080, web02 (DISABLED)
    # pol_api listed with verdict may_match; default lb_default listed with verdict default
def test_first_match_wins_and_later_are_shadowed():  # a second matching policy at priority 120 gets "shadowed"
def test_may_match_above_match_is_flagged():  # a may_match policy at priority 90 gets "may_take_precedence"
def test_responder_redirect_ends_the_path():  # /old/page -> rs_legacy "answered" with target; CS children "not_reached"
def test_default_applies_when_nothing_matches():  # /other -> lb_default -> svc_static 10.20.5.20:80
def test_non_addressable_vserver_is_not_an_entry_point():  # trace_url(parse_url_query("0.0.0.0")) has no results
def test_gslb_domain_leads_to_site_vip_on_other_device():  # no DNS: matched_by gslb; chain gslb_portal -> gs_nyc -> hop into lb_portal_nyc on adc-nyc-01 -> 10.40.1.11:8080
def test_gateway_hops_into_storefront():  # 203.0.113.20 -> gw_citrix -> session action wihome -> hop lb_storefront (via dns_record) -> sf01, sf02; STA 10.20.9.9 listed
def test_loops_and_depth_are_bounded():  # a service pointing back at its own VIP yields a node with loop True; a 6-deep chain stops at MAX_HOPS
def test_ha_nodes_that_differ_are_shown_separately():  # change one member on adc-lon-02 -> two results, nodes_differ True
def test_certkey_name_matches_subdomains():  # "anything.example.com" with no DNS matches cs_portal via certkey wildcard.example.com
def test_result_cap():  # an estate with 205 matching VIPs gives 200 results and truncated True
```

- [ ] **Step 2: Run, expect failure.**

- [ ] **Step 3: Implement `parse_url_query` and `trace_url`.** Build per-device lookups once per call (by `(kind, name)`, VIP `(ip, port)` to vserver across all devices). Candidate entry points per spec "URL direction"; DNS-only matches add `{"type": "dns"}` and set `via: "dns"` on the entry node. Walk per spec: responder first, then CS policies by ascending priority (classic policies through `evaluate_classic`), default, LB vserver and backup, services and groups, members; rewrite policies go in the vserver node's `settings` only; below a VPN vserver its session policies with session-action URLs and its STA servers; below an AAA vserver only its `auth_policies` in `settings`; a back-end `(ip, port)` that is another vserver's VIP becomes a child with `hop: True`, tracked with a visited set of `(device, kind, name)` per path and the hop count. Group per-device results by pair: identical chains (compare after removing `device` keys) merge with `devices` listing both nodes; otherwise one result per device with `nodes_differ: True`.

- [ ] **Step 4: Run, expect pass.**

- [ ] **Step 5: Commit** `git commit -m "Trace: resolve URLs to back-end servers" -- src/scalar/trace/resolve.py tests/unit/test_trace_resolve.py`

---

### Task 5: Resolver, server direction

**Files:**
- Modify: `src/scalar/trace/resolve.py`
- Test: `tests/unit/test_trace_resolve.py`

**Interfaces:**
- Consumes: Task 4's `Estate`, `TraceResult`, node and result shapes, walk helpers.
- Produces:
  - `@dataclass(frozen=True, slots=True) class ServerQuery: network: IPv4Network | IPv6Network | None; host: str | None; name: str | None; port: int | None`
  - `parse_server_query(text: str) -> ServerQuery` (IP, CIDR, `host[:port]`, `ip:port`, `[v6]:port`; a bare word without dots is a server object name and also a host)
  - `trace_server(estate: Estate, query: ServerQuery, dns_addresses: Sequence[str] = ()) -> TraceResult`
  - Each result's `chain` is the same top-down tree as Task 4 (entry point at the root), pruned to the branches that reach the searched server; the matched server node carries `"target": True`. `matched_by` also lists the URL conditions: `{"type": "rule", "detail": <rule text>}` for the CS policy on the path, `{"type": "default", ...}` when reached as default, and known host names `{"type": "dns_record"|"gslb"|"certkey", "detail": host}`.

- [ ] **Step 1: Write the failing tests**

```python
def test_server_ip_finds_cs_entry_and_conditions():
    r = trace_server(estate, parse_server_query("10.20.4.11"))
    # one merged london-adc result, entry cs_portal 203.0.113.10:443, rule pol_app in matched_by, web01 target
def test_cidr_finds_all_members():  # "10.20.4.0/24" -> targets web01 and web02
def test_port_filters():  # "10.20.4.11:9999" -> no results
def test_fqdn_server_by_name_and_domain():  # "web03" and "web03.internal.example.com" both reach lb_app_dr via cs_portal (as backup of lb_app)
def test_literal_ip_service_is_one_backend():  # "10.20.5.20" -> exactly one target node under svc_static, reached as default
def test_dns_resolved_server():  # parse_server_query("files.example.com") with dns ["10.20.4.12"] -> web02, via dns
def test_indirect_reach_through_hops():  # "10.40.1.11" -> lb_portal_nyc directly, and gslb_portal on london via hop
def test_gateway_sta_reaches_server():  # "10.20.9.9" -> gw_citrix entry, STA node target
def test_storefront_reached_through_gateway():  # sf01's IP -> lb_storefront direct entry and gw_citrix via session url hop
```

- [ ] **Step 2: Run, expect failure.**
- [ ] **Step 3: Implement** by reusing the Task 4 downward walk from every addressable vserver and GSLB vserver, keeping only paths containing a target server, so both directions share one walker. Candidates: server objects, service rows and members by IP / CIDR containment / host / name, GSLB services and STA / session URLs whose host or IP matches.
- [ ] **Step 4: Run, expect pass.**
- [ ] **Step 5: Commit** `git commit -m "Trace: resolve back-end servers to entry points" -- src/scalar/trace/resolve.py tests/unit/test_trace_resolve.py`

---

### Task 6: Monitoring service keeps the index current

**Files:**
- Modify: `src/scalar/daemon/service.py`
- Test: `tests/unit/test_service.py`

**Interfaces:**
- Consumes: `ConfigIndexer`, `Database.ensure_trace_tables` (Task 3).
- Produces: `Service.indexer: ConfigIndexer` (created next to `self.db`).

- [ ] **Step 1: Write the failing tests** using the existing `setup` fixture and `stop_after`:

```python
async def test_config_loop_indexes_each_snapshot(setup):
    svc, fake, _sink = setup
    # same mutate as test_config_loop_alerts_on_change_with_one_session, adding a server line
    await svc.config_loop(svc.cfg.devices[0])
    assert index_progress(svc.db)[svc.cfg.devices[0].name].position == 2
async def test_index_failure_does_not_stop_polling(setup, monkeypatch):  # ConfigIndexer.sync raises SQLAlchemyError -> loop keeps polling, findings still emitted
async def test_startup_creates_trace_tables(setup):  # drop trace tables; run the startup check path (the method containing db.check) -> tables exist
```

- [ ] **Step 2: Run, expect failure.**
- [ ] **Step 3: Implement.** In the startup method that calls `self.db.check` (service.py, before `run`), also `await asyncio.to_thread(self.db.ensure_trace_tables)`. In `config_loop`, run `await asyncio.to_thread(self.indexer.sync, d.name)` once before the loop and after each successful `poller.acknowledge()`, inside its own `try` that logs at warning level and continues (index trouble never marks the device unhealthy).
- [ ] **Step 4: Run** `pytest tests/unit/test_service.py -q --basetemp=<short path>`; expect pass.
- [ ] **Step 5: Commit** `git commit -m "Trace: index configuration snapshots from the monitoring service" -- src/scalar/daemon/service.py tests/unit/test_service.py`

---

### Task 7: Web endpoint with DNS lookup

**Files:**
- Create: `src/scalar/trace/dns.py`
- Modify: `src/scalar/web/data.py`, `src/scalar/web/app.py`
- Test: `tests/unit/test_web.py`

**Interfaces:**
- Consumes: Tasks 3 to 5.
- Produces:
  - `HostResolver = Callable[[str], Awaitable[list[str]]]`; `async def resolve_host(host: str, timeout: float = 2.0) -> list[str]` (A and AAAA through `loop.getaddrinfo`, deduplicated, order kept; raises `LookupError` on failure or timeout).
  - `create_app(..., resolver: HostResolver | None = None)` (default `resolve_host`).
  - `WebData.trace(self, direction: Literal["url", "server"], query: str, *, as_of: datetime | None, device: str, addresses: Sequence[str], dns: dict[str, Any]) -> dict[str, Any]`
  - `GET /api/trace?direction=url|server&query=&as_of=&device=` (session-protected, all roles). Response per spec: `{query, direction, as_of, dns: {host, addresses, error}, index: {device: {indexed_at, position, behind}}, notes: [str], truncated, results}`. `behind` is true when the device's latest running snapshot position is beyond `trace_progress.position`. Notes include `"No configuration was recorded for <device> at that time"` when a device has no rows at `as_of`.

- [ ] **Step 1: Write the failing tests** (add `trace_fixtures` snapshots to the `web` fixture's state dir, index them with `ConfigIndexer`, pass `resolver=` a fake returning `["203.0.113.10"]` or raising `LookupError`):

```python
@pytest.mark.parametrize("role", ["viewer", "operator", "admin"])
def test_trace_is_available_to_every_role(web, role): # login as role -> 200, results non-empty
def test_trace_requires_authentication(web):  # add "/api/trace?direction=url&query=a" to the 401 parametrize list
def test_trace_validation(web):  # direction=bogus 422; query="" 422; query of 2049 chars 422; device=unknown 404; query="http://" 422
def test_trace_dns_is_labelled_and_failure_is_reported(web):  # dns.addresses == ["203.0.113.10"]; with failing resolver dns.error set and config-only results still present
def test_trace_redacts(web):  # "fixture-password" not in response text
def test_trace_as_of_before_history_has_a_note(web):
def test_trace_reports_index_behind(web):  # put a new snapshot without syncing -> index[device].behind is True
def test_trace_without_tables_is_503(web):  # drop trace tables -> 503 "PostgreSQL is unavailable or uninitialized"
```

- [ ] **Step 2: Run, expect failure.**
- [ ] **Step 3: Implement.** The endpoint is `async`: parse the query (`ValueError` → 422 `"Enter a URL, host name or IP address"`), resolve the host when it is a name (catch `LookupError` into `dns.error`), then run `data.trace` in a thread. Device filter: an unknown device is 404; a paired device expands to both nodes. `as_of` is a FastAPI `datetime | None`; naive values are UTC. Pass the result through `registry.scrub_value`.
- [ ] **Step 4: Run** `pytest tests/unit/test_web.py -q`; expect pass.
- [ ] **Step 5: Commit** `git commit -m "Trace: search endpoint with labelled DNS lookup" -- src/scalar/trace/dns.py src/scalar/web/data.py src/scalar/web/app.py tests/unit/test_web.py`

---

### Task 8: Page, preview data and README

**Files:**
- Modify: `src/scalar/web/static/index.html`, `app.js`, `style.css`, `src/scalar/web/demo.py`, `README.md`
- Test: `tests/unit/test_web.py`

**Interfaces:**
- Consumes: `GET /api/trace` (Task 7), `ConfigIndexer` (Task 3).

- [ ] **Step 1: Write the failing tests**

```python
def test_preview_trace_has_realistic_chains():
    # preview_app(); GET /api/trace?direction=url&query=https://portal.example.com/app/login -> results with a service_group child
    # GET /api/trace?direction=server&query=10.20.4.0/24 -> non-empty; as_of = now - 1 day differs from now (history change)
def test_packaged_ui_has_trace_page():
    # index.html contains 'href="#trace"' and 'data-lucide="route"'; app.js contains 'renderTrace'
```

The preview's DNS resolver is a fixed map (portal.example.com → 203.0.113.10, storefront.example.com → 203.0.113.30) so the preview never queries real DNS.

- [ ] **Step 2: Run, expect failure.**
- [ ] **Step 3: Implement.**
  - `demo.py`: replace the one-line sample configs with the trace fixture estates adapted to the preview's devices (`adc-lon-01/02` as `london-adc`, `gw-nyc-01/02` holding the Gateway and the GSLB target), a history change 3 hours ago (a member disabled), then `ConfigIndexer(snapshots, database).sync(name)` per device after `database.ensure_trace_tables()`; pass the fixed resolver to `create_app`.
  - `index.html`: `<a href="#trace" data-view="trace"><i data-lucide="route"></i><span>Traffic trace</span></a>` after Configuration.
  - `app.js`: add `trace: "Traffic trace"` to `titles`, `trace: renderTrace` to the renders map, a `traceView` state `{direction: "url", query: "", asOf: "", device: "", result: null}`; `renderTrace()` draws the heading ("Traffic trace", "Find what serves a URL, or every URL that reaches a server"), the toolbar (segmented URL / Back-end server, search input, Search button, `datetime-local` "As of", device select, JSON and CSV download buttons disabled until a result exists), the DNS line, index notices, and one card per result with the tree as nested lists (`role="tree"`). Verdict labels: matches, no match, may match, answered, not reached, default, shadowed, may take precedence; hops show the device name. CSV: header `entry_device,entry,matched_by,path,server,server_address,port,verdicts`, one row per root-to-leaf path, built in the browser with proper quoting, downloaded through the existing `download()`.
  - `style.css`: tree and verdict styles with existing tokens only (neutral and link colours).
  - `README.md`: in "Administer the platform", after the Configuration row: `| Traffic trace | Search the indexed configurations by URL or back-end server and see the chain between them: VIP, content-switching and responder policies, LB vservers, service groups, servers, GSLB and Gateway hops, at present or as of an earlier time; download the redacted result as JSON or CSV. Open to every role |`
- [ ] **Step 4: Run** the two tests; then `scalar web preview` and check in the browser pane: URL search for `https://portal.example.com/app/login`, `/old/x`, `https://storefront.example.com/`; server search for `10.20.4.0/24` and `10.40.1.11`; "As of" one day ago; dark and light themes; narrow (mobile) width. Fix anything that looks wrong.
- [ ] **Step 5: Commit** `git commit -m "Trace: dashboard page, preview data and README" -- src/scalar/web README.md tests/unit/test_web.py`

---

### Task 9: Full verification

- [ ] **Step 1:** `pytest -q --basetemp=<short path>` → all pass (13 socket tests in `test_service.py` need the short basetemp on macOS).
- [ ] **Step 2:** `mypy` → `Success: no issues found`.
- [ ] **Step 3:** `ruff check src tests` → `All checks passed!`
- [ ] **Step 4:** Commit any fixes by path; do not push.
