"""Walk indexed configuration objects from an entry point (VIP) down to back-end servers.

A trace result is one entry point with the tree below it. Each tree node is a plain dict:
``{"kind", "name", "device", "settings", "children"}`` plus, where they apply, ``verdict``
(matches, no_match, may_match, may_take_precedence, shadowed, answered, not_reached, default),
``reason``, ``via`` ("dns"), ``hop`` (the node is a VIP reached from a back-end address),
``loop``, ``role`` ("backup") and ``target`` (the searched server, server direction only).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from scalar.trace.expressions import Evaluation, Request, Verdict, evaluate, evaluate_classic
from scalar.trace.model import VSERVER_KINDS, TraceObject, is_ip

MAX_RESULTS = 200
MAX_HOPS = 4
ENDING_RESPONDERS = frozenset({"redirect", "respondwith", "respondwithhtmlpage",
                               "respondwithsqlok", "respondwithsqlerror", "drop", "reset"})
_HOST = re.compile(r"^[a-z0-9_*]([a-z0-9_*-]*[a-z0-9_*])?(\.[a-z0-9_*]([a-z0-9_*-]*[a-z0-9_*])?)*$")
# Match strength: configuration-resolved addresses first, then mentions, then certificates.
_RANK = {"vip": 0, "dns": 0, "dns_record": 0, "gslb": 0, "rule": 1, "session_url": 1,
         "redirect_url": 1, "default": 1, "certkey": 2}
Network = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True, slots=True)
class Estate:
    objects: Mapping[str, Sequence[TraceObject]]
    pairs: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class UrlQuery:
    host: str | None
    ip: str | None
    port: int | None
    path: str
    query: str
    scheme: str | None


@dataclass(frozen=True, slots=True)
class ServerQuery:
    network: Network | None
    host: str | None
    name: str | None
    port: int | None


@dataclass(frozen=True, slots=True)
class TraceResult:
    results: list[dict[str, Any]]
    truncated: bool


def _normal_host(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    if not host or not _HOST.match(host):
        raise ValueError("not a host name")
    return host


def parse_url_query(text: str) -> UrlQuery:
    """Parse a URL, host, host:port, IP or [IPv6]:port as typed by a person."""
    text = text.strip()
    if not text or any(c.isspace() for c in text):
        raise ValueError("empty or contains spaces")
    scheme: str | None = None
    if "://" in text:
        scheme = text.split("://", 1)[0].lower()
        if scheme not in ("http", "https"):
            raise ValueError("only http and https URLs can be traced")
        parts = urlsplit(text)
    else:
        parts = urlsplit("//" + text)
    hostname = parts.hostname or ""
    port = parts.port  # raises ValueError for an invalid port
    if not hostname:
        raise ValueError("no host")
    if port is None and scheme:
        port = 443 if scheme == "https" else 80
    ip = hostname if is_ip(hostname) else None
    host = None if ip else _normal_host(hostname)
    return UrlQuery(host, str(ipaddress.ip_address(ip)) if ip else None, port,
                    parts.path or "/", parts.query, scheme)


def parse_server_query(text: str) -> ServerQuery:
    """Parse an IP, CIDR, host name or server object name, each optionally with :port."""
    text = text.strip()
    if not text or any(c.isspace() for c in text):
        raise ValueError("empty or contains spaces")
    port: int | None = None
    body = text
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            raise ValueError("unterminated IPv6 literal")
        body, rest = text[1:end], text[end + 1:]
        if rest:
            if not rest.startswith(":"):
                raise ValueError("unexpected text after IPv6 literal")
            port = _port(rest[1:])
    elif text.count(":") == 1:
        body, port_text = text.split(":")
        port = _port(port_text)
    if "/" in body or is_ip(body):
        return ServerQuery(ipaddress.ip_network(body, strict=False), None, None, port)
    return ServerQuery(None, _normal_host(body), body, port)


def _port(text: str) -> int:
    if not text.isdigit() or not 0 < int(text) < 65536:
        raise ValueError("invalid port")
    return int(text)


def _url_parts(url: str) -> tuple[str | None, str | None, int, Request]:
    """(host, ip, port, request) for a URL found in the configuration."""
    parts = urlsplit(url if "://" in url else "//" + url)
    hostname = (parts.hostname or "").rstrip(".")
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        port = 443 if parts.scheme == "https" else 80
    ip = hostname if is_ip(hostname) else None
    return (None if ip else hostname or None, ip, port,
            Request(hostname, parts.path or "/", parts.query))


def _certkey_matches(certkey: str, host: str) -> bool:
    name = certkey.lower()
    for prefix in ("wildcard.", "*."):
        if name.startswith(prefix):
            parent = name[len(prefix):]
            return host.endswith("." + parent) and host.count(".") == parent.count(".") + 1
    return name == host or (name.startswith(host) and not name[len(host)].isalnum()
                            and name[len(host)] != ".")


class _Device:
    def __init__(self, name: str, objects: Iterable[TraceObject]) -> None:
        self.name = name
        self.by_key: dict[tuple[str, str], TraceObject] = {}
        for obj in objects:
            self.by_key[obj.kind, obj.name] = obj
        self.patsets = {name: obj.document["patterns"] for (kind, name), obj
                        in self.by_key.items() if kind == "patset"}

    def get(self, kind: str, name: str | None) -> TraceObject | None:
        return self.by_key.get((kind, name or ""))

    def of_kind(self, *kinds: str) -> list[TraceObject]:
        return [obj for (kind, _), obj in self.by_key.items() if kind in kinds]


def _node(kind: str, name: str, device: str, settings: dict[str, Any] | None = None,
          children: list[dict[str, Any]] | None = None, **extra: Any) -> dict[str, Any]:
    return {"kind": kind, "name": name, "device": device, "settings": settings or {},
            "children": children or [], **extra}


class _Walker:
    def __init__(self, estate: Estate,
                 target: Callable[[dict[str, Any]], str | None] | None = None) -> None:
        self.target = target
        self.devices = {name: _Device(name, objects) for name, objects in estate.objects.items()}
        self.vips: dict[tuple[str, int], list[tuple[str, TraceObject]]] = {}
        for device in self.devices.values():
            for obj in device.of_kind(*VSERVER_KINDS):
                if obj.ip and obj.port:
                    self.vips.setdefault((obj.ip, obj.port), []).append((device.name, obj))

    # ---- settings -------------------------------------------------------------------------

    def _monitors(self, device: _Device, names: Sequence[str]) -> list[dict[str, Any]]:
        result = []
        for name in names:
            monitor = device.get("monitor", name)
            result.append({"name": name, **(monitor.document if monitor else {})})
        return result

    @staticmethod
    def _vserver_settings(obj: TraceObject) -> dict[str, Any]:
        d = obj.document
        keys = ("protocol", "ip", "port", "state", "lb_method", "persistence",
                "persistence_timeout", "redirect_url", "certkeys", "auth_policies")
        settings = {key: d[key] for key in keys if d.get(key) not in (None, [])}
        if d.get("rewrite"):
            settings["rewrite"] = [p["policy"] for p in d["rewrite"]]
        if d.get("other_policies"):
            settings["other_policies"] = [p["policy"] for p in d["other_policies"]]
        return settings

    def _mark(self, node: dict[str, Any]) -> dict[str, Any]:
        """Flag a back-end node that is the searched server (server direction)."""
        if self.target is not None:
            how = self.target(node)
            if how is not None:
                node["target"] = True
                if how == "dns":
                    node["via"] = "dns"
        return node

    # ---- hops -----------------------------------------------------------------------------

    def _vips_at(self, ip: str, port: int, origin: str) -> list[tuple[str, TraceObject]]:
        """VIP owners for an address: the origin device if it owns it, else one node per pair."""
        owners = self.vips.get((ip, port), [])
        local = [owner for owner in owners if owner[0] == origin]
        if local:
            return local[:1]
        return owners[:1]

    def _hop(self, ip: str | None, port: int | None, origin: str, request: Request | None,
             path: frozenset[tuple[str, str, str]], hops: int) -> list[dict[str, Any]]:
        if not ip or not port:
            return []
        nodes = []
        for device, obj in self._vips_at(ip, port, origin):
            key = (device, obj.kind, obj.name)
            if key in path:
                nodes.append(_node(obj.kind, obj.name, device, loop=True, hop=True))
            elif hops >= MAX_HOPS:
                nodes.append(_node(obj.kind, obj.name, device, reason="hop limit reached"))
            else:
                nodes.append({**self.vserver(device, obj, request, path, hops + 1), "hop": True})
        return nodes

    def _resolve_host(self, host: str, origin: str) -> list[str]:
        """Addresses for a host from ADC DNS records (origin device first), following CNAMEs."""
        order = [origin, *sorted(name for name in self.devices if name != origin)]
        for device_name in order:
            device = self.devices[device_name]
            name = host.lower().rstrip(".")
            for _ in range(5):
                record = device.get("dns_record", name)
                if record is None:
                    break
                if record.document["type"] != "CNAME":
                    return list(record.document["addresses"])
                name = (record.document["target"] or "").lower().rstrip(".")
        return []

    def _url_hops(self, url: str, origin: str, path: frozenset[tuple[str, str, str]],
                  hops: int) -> list[dict[str, Any]]:
        host, ip, port, request = _url_parts(url)
        addresses = [ip] if ip else self._resolve_host(host or "", origin)
        nodes: list[dict[str, Any]] = []
        for address in addresses:
            nodes += self._hop(address, port, origin, request, path, hops)
        return nodes

    # ---- walk -----------------------------------------------------------------------------

    def vserver(self, device_name: str, obj: TraceObject, request: Request | None,
                path: frozenset[tuple[str, str, str]] = frozenset(), hops: int = 0
                ) -> dict[str, Any]:
        device = self.devices[device_name]
        path = path | {(device_name, obj.kind, obj.name)}
        settings = self._vserver_settings(obj)
        if obj.kind == "gslb_vserver":
            return _node(obj.kind, obj.name, device_name,
                         {k: obj.document[k] for k in ("protocol", "lb_method", "domains")},
                         self._gslb(device, obj, request, path, hops))
        children, answered = self._responders(device, obj, request)
        if obj.kind == "cs_vserver":
            children += self._content_switching(device, obj, request, path, hops, answered)
        elif answered:
            pass
        elif obj.kind == "lb_vserver":
            children += self._load_balancing(device, obj, request, path, hops)
        elif obj.kind == "vpn_vserver":
            children += self._gateway(device, obj, path, hops)
        return _node(obj.kind, obj.name, device_name, settings, children)

    def _evaluate(self, device: _Device, rule: str | None, request: Request | None,
                  url: str | None = None, domain: str | None = None) -> Evaluation | None:
        if request is None:
            return None
        if rule is not None:
            return evaluate(rule, request, device.patsets)
        return evaluate_classic(url, domain, request)

    def _responders(self, device: _Device, obj: TraceObject, request: Request | None
                    ) -> tuple[list[dict[str, Any]], bool]:
        nodes = []
        answered = False
        for binding in sorted(obj.document.get("responder", []),
                              key=lambda b: (b["priority"] is None, b["priority"] or 0)):
            policy = device.get("responder_policy", binding["policy"])
            if policy is None:
                continue
            settings = {"priority": binding["priority"], "rule": policy.document["rule"],
                        "action_type": policy.document.get("action_type"),
                        "target": policy.document.get("target")}
            node = _node("responder_policy", policy.name, device.name, settings)
            if answered:
                node["verdict"] = "not_reached"
            else:
                result = self._evaluate(device, policy.document["rule"], request)
                if result is not None:
                    node["verdict"] = str(result.verdict)
                    if result.reason:
                        node["reason"] = result.reason
                    action = (policy.document.get("action_type") or "").lower()
                    if result.verdict is Verdict.MATCHES and action in ENDING_RESPONDERS:
                        node["verdict"] = "answered"
                        answered = True
            nodes.append(node)
        return nodes, answered

    def _lb_target(self, device: _Device, name: str | None, request: Request | None,
                   path: frozenset[tuple[str, str, str]], hops: int) -> list[dict[str, Any]]:
        lb = device.get("lb_vserver", name)
        if lb is None:
            # -targetVserver also names Gateway, CS and AAA vservers (Unified Gateway)
            lb = next((o for kind in ("vpn_vserver", "cs_vserver", "aaa_vserver")
                       if (o := device.get(kind, name)) is not None), None)
        if lb is None:
            return [_node("lb_vserver", name or "", device.name, reason="not in configuration")]
        if (device.name, lb.kind, lb.name) in path:
            return [_node(lb.kind, lb.name, device.name, loop=True)]
        return [self.vserver(device.name, lb, request, path, hops)]

    def _content_switching(self, device: _Device, obj: TraceObject, request: Request | None,
                           path: frozenset[tuple[str, str, str]], hops: int, answered: bool
                           ) -> list[dict[str, Any]]:
        bindings = sorted(obj.document["policies"],
                          key=lambda b: (b["priority"] is None, b["priority"] or 0))
        rows: list[tuple[dict[str, Any], Evaluation | None, str | None, str | None]] = []
        for binding in bindings:
            policy = device.get("cs_policy", binding["policy"])
            document = policy.document if policy else {}
            action = device.get("cs_action", document.get("action"))
            target = binding.get("target") or (
                (action.document["target_lb"] or action.document.get("target_vserver"))
                if action else None)
            expression = action.document["target_expr"] if action else None
            settings = {"priority": binding["priority"], "rule": document.get("rule"),
                        "url": document.get("url"), "domain": document.get("domain"),
                        "action": document.get("action"), "target": target,
                        "target_expression": expression}
            settings = {k: v for k, v in settings.items() if v is not None}
            node = _node("cs_policy", binding["policy"], device.name, settings)
            result = None if answered else self._evaluate(
                device, document.get("rule"), request, document.get("url"),
                document.get("domain"))
            rows.append((node, result, target, expression))
        winner = next((i for i, (_, r, _, _) in enumerate(rows)
                       if r is not None and r.verdict is Verdict.MATCHES), None)
        nodes = []
        for index, (node, result, target, expression) in enumerate(rows):
            walk = True
            if answered:
                node["verdict"], walk = "not_reached", False
            elif result is not None:
                if winner is not None and index > winner:
                    node["verdict"], walk = "shadowed", False
                elif result.verdict is Verdict.NO_MATCH:
                    node["verdict"], walk = "no_match", False
                elif result.verdict is Verdict.MAY_MATCH:
                    node["verdict"] = ("may_take_precedence" if winner is not None
                                       else "may_match")
                    node["reason"] = result.reason
                else:
                    node["verdict"] = "matches"
            if walk:
                if target:
                    node["children"] = self._lb_target(device, target, request, path, hops)
                elif expression:
                    node["reason"] = "target chosen by an expression; not followed"
            nodes.append(node)
        default = obj.document.get("default_lb")
        if default:
            node = _node("default", default, device.name)
            if answered or winner is not None:
                node["verdict"] = "not_reached"
            else:
                if request is not None:
                    node["verdict"] = "default"
                node["children"] = self._lb_target(device, default, request, path, hops)
            nodes.append(node)
        return nodes

    def _load_balancing(self, device: _Device, obj: TraceObject, request: Request | None,
                        path: frozenset[tuple[str, str, str]], hops: int
                        ) -> list[dict[str, Any]]:
        nodes = []
        for name in obj.document["service_groups"]:
            group = device.get("service_group", name)
            if group is None:
                nodes.append(_node("service_group", name, device.name,
                                   reason="not in configuration"))
                continue
            members = []
            for member in group.document["members"]:
                settings = {k: member[k] for k in ("ip", "host", "port", "weight", "state")}
                members.append(self._mark(_node(
                    "member", member["server"], device.name, settings,
                    self._hop(member["ip"], member["port"], device.name, request, path, hops))))
            nodes.append(_node("service_group", name, device.name, {
                "protocol": group.document["protocol"], "state": group.document["state"],
                "monitors": self._monitors(device, group.document["monitors"])}, members))
        for name in obj.document["services"]:
            service = device.get("service", name)
            if service is None:
                nodes.append(_node("service", name, device.name, reason="not in configuration"))
                continue
            d = service.document
            settings = {"server": d["server"], "ip": d.get("ip"), "host": d.get("host"),
                        "port": d["port"], "protocol": d["protocol"], "state": d["state"],
                        "monitors": self._monitors(device, d["monitors"])}
            nodes.append(self._mark(_node("service", name, device.name, settings,
                                          self._hop(d.get("ip"), d["port"], device.name,
                                                    request, path, hops))))
        backup = obj.document.get("backup")
        if backup:
            for node in self._lb_target(device, backup, request, path, hops):
                nodes.append({**node, "role": "backup"})
        return nodes

    def _gateway(self, device: _Device, obj: TraceObject,
                 path: frozenset[tuple[str, str, str]], hops: int) -> list[dict[str, Any]]:
        nodes = []
        for binding in obj.document["session_policies"]:
            policy = device.get("session_policy", binding["policy"])
            if policy is None:
                continue
            action = device.get("session_action", policy.document["action"])
            children = []
            if action is not None:
                urls = [u for u in (action.document["wihome"], action.document["storefronturl"])
                        if u]
                hop_nodes: list[dict[str, Any]] = []
                seen: set[tuple[str, str]] = set()
                for url in urls:
                    for hop in self._url_hops(url, device.name, path, hops):
                        if (hop["device"], hop["name"]) not in seen:
                            seen.add((hop["device"], hop["name"]))
                            hop_nodes.append(hop)
                children.append(_node("session_action", action.name, device.name,
                                      {k: v for k, v in action.document.items() if v},
                                      hop_nodes))
            nodes.append(_node("session_policy", policy.name, device.name,
                               {"priority": binding["priority"],
                                "rule": policy.document["rule"]}, children))
        for url in obj.document["sta_servers"]:
            host, ip, port, _ = _url_parts(url)
            nodes.append(self._mark(_node("sta_server", url, device.name,
                                          {"url": url, "ip": ip, "host": host, "port": port},
                                          self._url_hops(url, device.name, path, hops))))
        return nodes

    def _gslb(self, device: _Device, obj: TraceObject, request: Request | None,
              path: frozenset[tuple[str, str, str]], hops: int) -> list[dict[str, Any]]:
        nodes = []
        for name in obj.document["services"]:
            service = device.get("gslb_service", name)
            if service is None:
                continue
            d = service.document
            children = self._hop(d["server_ip"], d["port"], device.name, request, path, hops)
            if not children:
                children = [self._mark(_node(
                    "external", f"{d['server_ip']}:{d['port']}", device.name,
                    {"ip": d["server_ip"], "port": d["port"]},
                    reason="not on a monitored appliance"))]
            nodes.append(_node("gslb_service", name, device.name,
                               {k: d[k] for k in ("server_ip", "port", "protocol", "site",
                                                  "state")}, children))
        return nodes


# ---- URL direction ------------------------------------------------------------------------


def _strip_devices(node: dict[str, Any]) -> dict[str, Any]:
    return {k: ([_strip_devices(c) for c in v] if k == "children" else v)
            for k, v in node.items() if k != "device"}


def _group(estate: Estate, found: list[tuple[str, TraceObject, list[dict[str, str]],
                                             dict[str, Any]]]) -> list[dict[str, Any]]:
    """Merge identical chains from the two nodes of an HA pair into one result."""
    present = set(estate.objects)
    pair_nodes: dict[str, list[str]] = {}
    for node_name, pair_name in estate.pairs.items():
        if node_name in present:
            pair_nodes.setdefault(pair_name, []).append(node_name)
    groups: dict[tuple[str, str, str, str | None, int | None], list[Any]] = {}
    for owner, entry, matched_by, tree in found:
        key = (estate.pairs.get(owner) or owner, entry.kind, entry.name, entry.ip, entry.port)
        groups.setdefault(key, []).append((owner, entry, matched_by, tree))
    results = []
    for (_, _, _, _, _), members in groups.items():
        members.sort(key=lambda m: m[0])
        pair = estate.pairs.get(members[0][0])
        expected = len(pair_nodes.get(pair, [])) if pair else 1
        same = len({repr(_strip_devices(m[3])) for m in members}) == 1
        batches = [members] if same else [[m] for m in members]
        for batch in batches:
            device, obj, _, chain = batch[0]
            matched: list[dict[str, str]] = []
            for member in batch:
                matched += [m for m in member[2] if m not in matched]
            matched.sort(key=lambda m: _RANK[m["type"]])
            results.append({
                "pair": pair, "devices": [m[0] for m in batch],
                "nodes_differ": bool(pair) and (not same or len(members) < expected),
                "entry": {"device": device, "kind": obj.kind, "name": obj.name, "ip": obj.ip,
                          "port": obj.port, "protocol": obj.document.get("protocol")},
                "matched_by": matched, "chain": chain,
            })
    results.sort(key=lambda r: (min((_RANK[m["type"]] for m in r["matched_by"]), default=0),
                                r["devices"][0], r["entry"]["kind"], r["entry"]["name"]))
    return results


def _mentions(device: _Device, obj: TraceObject, host: str) -> list[dict[str, str]]:
    found = []
    for binding in obj.document.get("policies", []):
        policy = device.get("cs_policy", binding["policy"])
        if policy and any(host in (policy.document.get(k) or "").lower()
                          for k in ("rule", "domain")):
            found.append({"type": "rule", "detail": policy.name})
    for binding in obj.document.get("responder", []):
        policy = device.get("responder_policy", binding["policy"])
        if policy and host in (policy.document.get("rule") or "").lower():
            found.append({"type": "rule", "detail": policy.name})
    if host in (obj.document.get("redirect_url") or "").lower():
        found.append({"type": "redirect_url", "detail": obj.document["redirect_url"]})
    for binding in obj.document.get("session_policies", []):
        policy = device.get("session_policy", binding["policy"])
        action = device.get("session_action", policy.document["action"]) if policy else None
        for url in (action.document.values() if action else []):
            if url and _url_parts(url)[0] == host:
                found.append({"type": "session_url", "detail": url})
    for certkey in obj.document.get("certkeys", []):
        if _certkey_matches(certkey["name"], host):
            found.append({"type": "certkey", "detail": certkey["name"]})
    return found


def trace_url(estate: Estate, query: UrlQuery, dns_addresses: Sequence[str] = (),
              devices: Collection[str] | None = None) -> TraceResult:
    walker = _Walker(estate)
    candidates: dict[tuple[str, str, str], tuple[TraceObject, list[dict[str, str]]]] = {}

    def add(device: str, obj: TraceObject, match: dict[str, str]) -> None:
        entry = candidates.setdefault((device, obj.kind, obj.name), (obj, []))
        if match not in entry[1]:
            entry[1].append(match)

    def by_address(address: str, kind: str, detail: str) -> None:
        for (ip, port), owners in walker.vips.items():
            if ip == address and (query.port is None or port == query.port):
                for device, obj in owners:
                    add(device, obj, {"type": kind, "detail": detail or f"{ip}:{port}"})

    if query.ip:
        by_address(query.ip, "vip", "")
    for address in dns_addresses:
        by_address(address, "dns", address)
    host = query.host
    if host:
        for device in walker.devices.values():
            for address in walker._resolve_host(host, device.name):
                by_address(address, "dns_record", f"{host} → {address}")
            for obj in device.of_kind("gslb_vserver"):
                if host in obj.document["domains"]:
                    add(device.name, obj, {"type": "gslb", "detail": host})
            for obj in device.of_kind(*VSERVER_KINDS):
                if query.port is not None and obj.port is not None and obj.port != query.port:
                    continue
                for match in _mentions(device, obj, host):
                    add(device.name, obj, match)
        strong = any(m["type"] != "certkey" for _, matches in candidates.values()
                     for m in matches)
        if strong:
            for key in list(candidates):
                obj, matches = candidates[key]
                kept = [m for m in matches if m["type"] != "certkey"]
                if kept:
                    candidates[key] = (obj, kept)
                else:
                    del candidates[key]
    # A bare address search gives neither host nor path: show every branch, as the server
    # direction does. With a path but no host, host rules are "may match".
    request = (None if not host and query.path == "/" and not query.query else
               Request(host or query.ip or "", query.path, query.query, host_known=bool(host)))
    found = []
    for (owner, _, _), (obj, matches) in candidates.items():
        chain = walker.vserver(owner, obj, request)
        if any(m["type"] == "dns" for m in matches) and all(
                m["type"] in ("dns", "certkey") for m in matches):
            chain["via"] = "dns"
        found.append((owner, obj, matches, chain))
    return _limit(_group(estate, found), devices)


def _limit(results: list[dict[str, Any]], devices: Collection[str] | None) -> TraceResult:
    """Keep the entry points on the chosen devices, then cap. Every device is still walked,
    because hops cross devices."""
    if devices is not None:
        wanted = set(devices)
        results = [r for r in results if wanted & set(r["devices"])]
    return TraceResult(results[:MAX_RESULTS], len(results) > MAX_RESULTS)


# ---- server direction ---------------------------------------------------------------------


def _target_test(query: ServerQuery, dns_addresses: Sequence[str]
                 ) -> Callable[[dict[str, Any]], str | None]:
    resolved = {str(ipaddress.ip_address(a)) for a in dns_addresses if is_ip(a)}

    def test(node: dict[str, Any]) -> str | None:
        settings = node["settings"]
        if query.port is not None and settings.get("port") != query.port:
            return None
        ip = settings.get("ip")
        if query.network is not None and is_ip(ip) and \
                ipaddress.ip_address(ip) in query.network:
            return "config"
        if query.host and (settings.get("host") or "").lower().rstrip(".") == query.host:
            return "config"
        if query.name and query.name in (node["name"], settings.get("server")):
            return "config"
        if ip in resolved:
            return "dns"
        return None

    return test


def _prune(node: dict[str, Any]) -> dict[str, Any] | None:
    if node.get("target"):
        return node
    kept = [child for child in (_prune(c) for c in node["children"]) if child is not None]
    return {**node, "children": kept} if kept else None


def _conditions(node: dict[str, Any]) -> list[dict[str, str]]:
    """URL conditions on the pruned paths: CS rules and defaults that lead to the server."""
    found: list[dict[str, str]] = []
    if node["kind"] == "cs_policy":
        settings = node["settings"]
        detail = settings.get("rule") or " ".join(
            str(settings[k]) for k in ("domain", "url") if settings.get(k)) or node["name"]
        found.append({"type": "rule", "detail": detail})
    elif node["kind"] == "default":
        found.append({"type": "default", "detail": node["name"]})
    for child in node["children"]:
        found += [m for m in _conditions(child) if m not in found]
    return found


def _known_hosts(walker: _Walker, device: str, obj: TraceObject) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    if obj.kind == "gslb_vserver":
        found += [{"type": "gslb", "detail": domain} for domain in obj.document["domains"]]
    for other in walker.devices.values():
        for record in other.of_kind("dns_record"):
            if obj.ip and obj.ip in record.document["addresses"]:
                match = {"type": "dns_record", "detail": record.name}
                if match not in found:
                    found.append(match)
    found += [{"type": "certkey", "detail": c["name"]} for c in obj.document.get("certkeys", [])]
    return found


def trace_server(estate: Estate, query: ServerQuery, dns_addresses: Sequence[str] = (),
                 devices: Collection[str] | None = None) -> TraceResult:
    walker = _Walker(estate, _target_test(query, dns_addresses))
    found = []
    for device in walker.devices.values():
        entries = [o for o in device.of_kind(*VSERVER_KINDS) if o.ip and o.port]
        entries += device.of_kind("gslb_vserver")
        for obj in entries:
            chain = _prune(walker.vserver(device.name, obj, None))
            if chain is None:
                continue
            matched = _conditions(chain) + _known_hosts(walker, device.name, obj)
            found.append((device.name, obj, matched, chain))
    return _limit(_group(estate, found), devices)
