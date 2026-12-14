# Traffic trace: search collected configurations by URL or back-end server

Status: design agreed in conversation on 2026-12-14, including GSLB and multi-hop after the
builder check; awaiting approval of this write-up.

## Intent

An administrator looking at a URL (`https://portal.example.com/app/login`) wants to know which
NetScaler objects and back-end hosts serve it, with the settings that matter on the way. The same
person looking at a back-end web server (`10.20.4.11`, `web03.internal`) wants every URL and VIP
that can reach it. Typical moments: troubleshooting a broken URL, judging the blast radius of a
server change or compromise, and incident response.

SCALAR already collects every appliance's running and saved configuration (snapshots in
`FileSnapshotStore`). This feature makes those configurations searchable in both directions and
gives the search its own page in the web dashboard.

## Goals

- Search by URL, host name, or VIP (IP, IP:port) and show each matching chain: entry point (VIP),
  content-switching policy, LB vserver, services / service groups, servers (IP or FQDN and port),
  with the relevant settings at each level.
- Search by back-end server (IP, CIDR, FQDN, or server object name, optional port) and show every
  entry point and URL condition that reaches it.
- Search the configuration in effect now, or "as of" a chosen time in the past.
- A separate page in the dashboard, open to every role, with redacted JSON and CSV download.

## Non-goals

- No CLI command (the user chose page only).
- No certificate collection. ns.conf holds certificate-key names and file paths, not the subject
  or SAN names, so wildcard certificates match only by certificate-key name.
- No full NetScaler policy-expression engine. Only the common forms are evaluated (below).
- No saved-config search. The index covers the running configuration only.
- No change to what the poller fetches from appliances or how often.

## Anti-goals

- The page must never show secrets. Index rows hold redacted values only.
- The page must never write to an appliance or change SCALAR state. It is read-only.
- A rule the evaluator cannot understand must never be hidden. It shows as "may match", next to
  its expression, rather than silently dropping a real path.
- A DNS answer must never be presented as configuration fact. DNS-derived matches are labelled.

## Constraints

- Python 3.12, FastAPI, SQLAlchemy Core tables in `src/scalar/store/database.py`, PostgreSQL in
  production and SQLite in the preview. Schema changes there are additive: `metadata.create_all`
  creates missing tables and `SCHEMA_VERSION` stays 1 (as with `hunt_runs`).
- The dashboard is a dependency-free single-page app (`static/index.html`, `app.js`,
  `style.css`) with a strict CSP (`script-src 'self'`). Follow `docs/design-system.md`.
- Roles are admin, operator, viewer; read pages use the `protected` session dependency.
- The ns.conf parser (`scalar.parse.nsconf`) returns `Command(verb, object, name, positional,
  options)`; `redact_line` produces the redacted form.

## Approaches considered

1. **Parse snapshots on demand, cache by snapshot hash.** No schema or daemon change; first search
   after a restart is slower. Not chosen.
2. **Precomputed index in PostgreSQL, written by the monitoring service.** Fast from the first
   search, queryable with SQL, history kept in the database. Costs new tables, a write path in the
   daemon and a one-time backfill. **Chosen by the user.**
3. **Precomputed index file next to the snapshots.** Most of option 2's costs plus a second copy of
   the configuration on disk. Not chosen.

History: the user chose **keep history**. Each indexed object carries the period it existed, so
"as of" is a query, not a re-parse.

## Design

### Data model (new tables in `database.py`)

`trace_objects`: one row per configuration object per period of unchanged content.

| Column | Meaning |
|---|---|
| `id` | Primary key |
| `device` | Device name |
| `kind` | `cs_vserver`, `lb_vserver`, `vpn_vserver`, `aaa_vserver`, `gslb_vserver`, `gslb_service`, `gslb_site`, `cs_policy`, `cs_action`, `service`, `service_group`, `server`, `monitor`, `certkey`, `dns_record`, `responder_policy`, `rewrite_policy`, `session_policy`, `session_action`, `patset` |
| `name` | Object name |
| `digest` | SHA-256 of the object's document; an object whose digest changes gets a new row |
| `ip`, `port` | Address and port where the object has one (VIP, server IP, member port), for indexed lookup |
| `host` | Lower-cased host name where the object has one (server FQDN, DNS record name) |
| `document` | JSON: the object's redacted settings and bindings (see below) |
| `valid_from` | `at` of the first snapshot containing this version of the object |
| `valid_to` | `at` of the first snapshot no longer containing it; NULL while current |

Indexes on `(device, valid_to)`, `ip`, `host`, `(device, kind, name)`.

`trace_progress`: one row per device: `device`, `position` (number of history entries already
indexed), `last_sha256`, `last_at`, `indexed_at`, `skipped_lines`. Progress is tracked by
position in the history, not by hash, because a configuration can revert to an earlier hash. Used to resume indexing and to show "index behind" on the page.

The document holds everything the resolver needs so a search never re-reads a snapshot:
bindings are folded into the object they belong to (an LB vserver's document lists its bound
services and service groups and policies; a service group's lists its members and monitors; a CS
vserver's lists its policy bindings with priority and its default LB vserver; an SSL vserver's
lists its certificate keys and SNI flags). Settings kept per kind are the ones an administrator
traces with: protocol, IP, port, state, LB method, persistence type and timeout, backup vserver,
redirect URL, monitors (type, send/receive, interval), certificate keys, CS policy rule and
action target, responder/rewrite policy rule and action, server IP or domain, member port and
weight and state, Gateway session-action URLs (`-wihome`, `-storefronturl`) and STA servers, session policies
bound to VPN vservers, GSLB domain bindings (`bind gslb vserver -domainName`), GSLB services
(server IP, port, site) and the GSLB vserver's bound services, and responder policy bindings
with priority, bind point and `-gotoPriorityExpression`.
Every string is taken from the `redact_line` form of the line.

### Indexing (monitoring service)

A new `ConfigIndexer` (module `scalar.detect.traffic_index`, builder may choose the module name)
reconciles the index with the snapshot store. It does not hook into the poller: after each
config-loop tick for a device, and once per device at service start, the daemon runs (in a
thread) `indexer.sync(device)`:

1. Read the device's running history from `FileSnapshotStore`.
2. Take the history entries after `trace_progress.position` (all of them on first run: this is
   the backfill).
3. For each, oldest first: parse into object documents, compare digests with the device's current
   rows, close removed or changed rows (`valid_to = snapshot.at`), insert new or changed rows
   (`valid_from = snapshot.at`), update `trace_progress`. One transaction per snapshot, so an
   interrupted backfill resumes where it stopped.

Lines that fail to parse are skipped and counted. Database outages are handled like the existing
config loop: the next tick retries. The daemon creates the two tables at start if missing, so an
upgrade needs no manual step. The manual "config poll" action needs no change: the next sync picks
its snapshot up. The preview (`demo.py`) runs the same indexer over its sample snapshots.
Index history is kept as long as the snapshots are (the snapshot store never prunes); no
retention setting is added.

### Search (web process)

`GET /api/trace?direction=url|server&query=...&as_of=<ISO time, optional>&device=<optional>`,
protected by the session dependency (all roles), query length capped (2048), invalid input 422.
The web process loads the rows valid at `as_of` (default: now) for the matching devices and walks
them in Python. Object counts per device are in the low thousands, so this is cheap.

**URL direction.** Parse the input into scheme, host, port (default 80/443 by scheme) and path.
Bare IP or IP:port is accepted. Candidate entry points:

- VIPs whose IP and port match the input IP, or the addresses DNS returns for the host.
- Vservers referenced by a DNS record on the ADC for the host.
- GSLB: a GSLB vserver bound to the host as a domain is configuration fact. Its bound GSLB
  services name site VIPs (IP and port); each VIP is followed to the vserver that owns it on
  whichever monitored ADC has it (shown as "GSLB site X"). A GSLB service whose VIP is on no
  monitored ADC ends the chain as an external address.
- Vservers whose CS, responder or rewrite rules, Gateway session-action URLs, redirect URLs, or
  certificate-key names mention the host (wildcard certificate-key names like `wildcard.example.com`
  match subdomains).

From each entry point, walk down. Responder policies bound to the vserver are evaluated first:
a definite match whose action is `redirect`, `respondwith` or `drop` ends the path there (verdict
`answered`, with the redirect target), and the nodes below are shown as "not reached"; a
`may_match` responder is shown and the walk continues. Rewrite policies are shown as settings
only. Then CS vserver policies in priority order through the rule
evaluator; the first "matches" wins and later ones are shown as shadowed; "may match" results are
listed with their expression; the default LB vserver applies when nothing matches. Then the LB
vserver (and its backup), its services and service groups, members and servers. Below a VPN
(Gateway) vserver: its session policies with their session actions' StoreFront / web interface
URLs, and its STA servers. Below an AAA vserver: nothing (it is shown as the authentication
step, with its bound authentication policy names).

**Hops.** When a back-end address (service or member IP and port, a session-action or STA URL,
a GSLB service) is itself a VIP on this or another monitored ADC, the walk continues into that
vserver as a nested entry point, marked "hop". Hops are followed across devices, with a visited
set per path (a loop is shown as "loop to X" and not walked) and a depth limit of 4 hops. In the
server direction the walk goes up the same way, so a server search also returns the URLs that
reach it indirectly, each with the hop chain. The 200-entry-point cap counts top-level entry
points only; the CSV has one row per complete path from the outermost entry point to the server.

**Server direction.** Input is IP, CIDR, FQDN or server object name, optional port. A host name is
also resolved through DNS. Find server objects, GSLB services and services by IP, CIDR containment, domain or
name; walk up through service groups / services, LB vservers (including where they are a backup
vserver), CS vservers that reach them by policy action or as default, and Gateway session actions
or STA bindings pointing at the server, and GSLB domains whose services lead to the VIPs found.
Each result is an entry point with the host/path
conditions that route to the server and the host names known for that VIP.

**DNS.** At search time only, for the typed host: `getaddrinfo` from the web process with a short
timeout (2 s), A and AAAA. Matches found only through DNS carry `via: "dns"` and the resolved
address, shown on the page as "resolved by SCALAR to 203.0.113.10". A lookup failure is reported in
the response and the config-only matches still show.

**Rule evaluator.** Evaluates advanced expressions over a request of host and path:
`HTTP.REQ.HOSTNAME`, `HTTP.REQ.HOSTNAME.SERVER`, `HTTP.REQ.URL`, `HTTP.REQ.URL.PATH`,
`HTTP.REQ.HEADER("Host")`, with `.SET_TEXT_MODE(IGNORECASE)`, `.TO_LOWER`, and `.EQ`, `.STARTSWITH`,
`.ENDSWITH`, `.CONTAINS`, `.EQUALS_ANY`/`.CONTAINS_ANY`/`.STARTSWITH_ANY` (pattern sets from the
index), combined with `&&`, `||`, `!` and parentheses; `true`/`false`. Classic CS policies
(`-url`, `-domain`) are evaluated too. Anything else, or any part of an expression that touches
something other than host and path (headers other than Host, client IP, cookies), yields
"may match". Result per policy: `matches`, `no_match`, or `may_match` with the reason.

Pattern sets referenced by `_ANY` functions come from `patset` rows. A `may_match` above a
definite match is listed above it with "may take precedence".

**HA pairs.** Results are grouped by HA pair (`Config.pair_of`). When both nodes produce the same
chain, it is shown once, labelled with both node names; when they differ, each node's chain is
shown with a "nodes differ" note. The device filter selects a device; choosing either node of a
pair searches both nodes, so pair grouping still works. Traffic domains and wildcard (`*`) or
`-ipset` VIPs are matched literally where possible and otherwise ignored (builder's call).

**Response.** `{query, direction, as_of, dns: {host, addresses, error}, index: {device: {indexed_at,
behind}}, results: [{devices, pair, entry: {...}, matched_by: [...], chain: tree}]}` where each
tree node is `{kind, name, device, settings: {...}, verdict?, via?, children: [...]}`. Responses
pass through `registry.scrub_value` like the other read endpoints. Result count is capped (200
entry points); the response says when it was truncated.

### The page

New navigation entry under MONITORING, after Configuration: "Traffic trace" (`#trace`, lucide
icon `route`), visible to all roles.

```
Traffic trace
Find what serves a URL, or every URL that reaches a server
[ URL | Back-end server ]  [ https://portal.example.com/app/login          ] [Search]
As of [ now ▾ / date-time ]   Device [ all ▾ ]                   [JSON] [CSV]

portal.example.com resolved by SCALAR to 203.0.113.10

▸ 203.0.113.10:443 SSL · CS vserver cs_portal · london-adc (adc-lon-01, adc-lon-02)
    matched by: DNS 203.0.113.10 · host rule
    cs_portal  SSL 203.0.113.10:443 · cert wildcard.example.com (SNI)
    ├─ pol_app  priority 100  ✓ matches  HTTP.REQ.HOSTNAME.EQ("portal…") && …PATH.STARTSWITH("/app")
    │  └─ lb_app  HTTP · ROUNDROBIN · COOKIEINSERT 30m · backup lb_app_dr
    │     └─ sg_app  HTTP · monitor mon_http (HTTP-ECV GET /health)
    │        ├─ web01  10.20.4.11:8080  ENABLED
    │        └─ web02  10.20.4.12:8080  DISABLED
    ├─ pol_api  priority 110  ? may match  HTTP.REQ.HEADER("X-Api").EXISTS
    └─ default  lb_default  (applies if nothing above matches)
```

Results use the existing card, badge and code styles; verdicts use neutral and link colours, not
severity colours (severity colours mean severity only). Hops show as nested entry points inside the tree, with
the device name. An "index behind" notice appears when a
device's latest snapshot is newer than its indexed one, and "indexing history" while the backfill
runs. Empty states follow the Configuration page. Downloads are generated in the browser from the
response: JSON as returned; CSV with one row per complete path (entry point to server).

### Docs and tests

- README "Administer the platform" table: a "Traffic trace" row.
- Tests: parser-to-document extraction per object kind; indexer history (add, change, remove,
  resume after interruption, skipped lines); rule evaluator (each supported form, may-match cases,
  classic policies); resolver in both directions (CS default, priority order, backup vserver,
  services with literal IPs, FQDN servers, CIDR search, Gateway URLs, GSLB to site VIPs on another
  device, hops across devices with loop and depth limits, responder redirect ending a path, HA
  merge and divergence, as-of, history revert); endpoint (validation, DNS labelled and failing, redaction, all three roles allowed,
  unauthenticated 401). DNS is injected so tests never touch the network.
- Verification: `pytest`, `mypy`, `ruff check src tests`, and a visual check in
  `scalar web preview` with sample data that exercises CS, LB, service groups, FQDN servers, a
  Gateway in front of a StoreFront LB VIP (a hop), GSLB, a responder redirect, an HA pair, and a
  history change.

## Calls made by the designer (not discussed; correct any)

- Feature and page name "Traffic trace", route `#trace`, under MONITORING.
- Index the running configuration only, not saved.
- Indexing reconciles from the snapshot store after each tick instead of hooking the poller.
- Bindings folded into object documents; the graph walk happens at search time in Python.
- DNS lookups at search time from the web process with a 2 s timeout; any role may trigger them.
- Result cap of 200 entry points.
- Responder policies decide the path (a definite redirect, respond-with or drop ends it); rewrite
  policies are display only.
- Below a Gateway: session-action URLs and STA servers; below an AAA vserver: nothing.
- Hop depth limit 4.
- Index history kept as long as snapshots; no new retention setting.

## Left to the builder

Module names, exact JSON field names, CSS class names, the shape of internal dataclasses, and how
the preview's sample configuration is written, within the rules above.
