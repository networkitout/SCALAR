"""Turn ns.conf text into the redacted objects a traffic trace walks.

Every line is redacted (``redact_line``) before it is read, so no document can carry a secret.
Bindings are folded into the object they belong to: an LB vserver's document lists its
services, a service group's lists its members, and so on. A trace then needs no other data.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from scalar.parse.nsconf import Command, NsConfParseError, parse_command, redact_line, unquote

KINDS = frozenset({
    "cs_vserver", "lb_vserver", "vpn_vserver", "aaa_vserver", "gslb_vserver", "gslb_service",
    "gslb_site", "cs_policy", "cs_action", "service", "service_group", "server", "monitor",
    "certkey", "dns_record", "responder_policy", "rewrite_policy", "session_policy",
    "session_action", "patset",
})
VSERVER_KINDS = ("cs_vserver", "lb_vserver", "vpn_vserver", "aaa_vserver")

_OBJECTS = {
    "lb vserver": "lb_vserver", "cs vserver": "cs_vserver", "vpn vserver": "vpn_vserver",
    "authentication vserver": "aaa_vserver", "gslb vserver": "gslb_vserver",
    "gslb service": "gslb_service", "gslb site": "gslb_site", "cs policy": "cs_policy",
    "cs action": "cs_action", "service": "service", "servicegroup": "service_group",
    "server": "server", "lb monitor": "monitor", "ssl certkey": "certkey",
    "dns addrec": "dns_record", "dns aaaarec": "dns_record", "dns cnamerec": "dns_record",
    "responder policy": "responder_policy", "responder action": "responder_action",
    "rewrite policy": "rewrite_policy", "vpn sessionpolicy": "session_policy",
    "vpn sessionaction": "session_action", "policy patset": "patset",
}


@dataclass(frozen=True, slots=True)
class TraceObject:
    kind: str
    name: str
    document: dict[str, Any]
    ip: str | None = None
    port: int | None = None
    host: str | None = None

    @property
    def digest(self) -> str:
        body = json.dumps([self.kind, self.name, self.ip, self.port, self.host, self.document],
                          sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(body.encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class Extraction:
    objects: list[TraceObject]
    skipped: int


def is_ip(value: str | None) -> bool:
    if not value:
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def addressable(ip: str | None, port: int | None) -> bool:
    return bool(ip) and is_ip(ip) and not ipaddress.ip_address(ip or "").is_unspecified \
        and bool(port)


def _text(command: Command, option: str) -> str | None:
    values = command.option(option)
    return unquote(values[0]) if values else None


def _int(value: str | None) -> int | None:
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def _strip_expression_quotes(value: str) -> str:
    """Responder targets are expressions: a literal URL is itself quoted inside the token."""
    return value[1:-1] if len(value) >= 2 and value[0] == value[-1] == '"' else value


@dataclass
class _Builder:
    docs: dict[str, dict[str, dict[str, Any]]] = field(default_factory=dict)

    def get(self, kind: str, name: str) -> dict[str, Any] | None:
        return self.docs.get(kind, {}).get(name)

    def put(self, kind: str, name: str, document: dict[str, Any]) -> dict[str, Any]:
        existing = self.docs.setdefault(kind, {}).get(name)
        if existing is None:
            self.docs[kind][name] = document
            return document
        for key, value in document.items():  # a binding seen before its add keeps its lists
            if not (isinstance(value, list) and not value and existing.get(key)):
                existing[key] = value
        return existing

    def ensure(self, kind: str, name: str) -> dict[str, Any]:
        return self.docs.setdefault(kind, {}).setdefault(name, _defaults(kind))


def _defaults(kind: str) -> dict[str, Any]:
    vserver: dict[str, Any] = {"protocol": None, "ip": None, "port": None, "state": "ENABLED",
                               "certkeys": [], "responder": [], "rewrite": [],
                               "other_policies": []}
    defaults: dict[str, dict[str, Any]] = {
        "lb_vserver": {**vserver, "lb_method": None, "persistence": None,
                       "persistence_timeout": None, "backup": None, "redirect_url": None,
                       "services": [], "service_groups": []},
        "cs_vserver": {**vserver, "policies": [], "default_lb": None},
        "vpn_vserver": {**vserver, "session_policies": [], "sta_servers": []},
        "aaa_vserver": {**vserver, "auth_policies": []},
        "gslb_vserver": {"protocol": None, "lb_method": None, "domains": [], "services": []},
        "service": {"server": None, "protocol": None, "port": None, "state": "ENABLED",
                    "monitors": []},
        "service_group": {"protocol": None, "state": "ENABLED", "monitors": [], "members": []},
        "patset": {"patterns": []},
    }
    return {key: (list(value) if isinstance(value, list) else value)
            for key, value in defaults.get(kind, {}).items()}


def _add(builder: _Builder, kind: str, command: Command) -> None:
    name = command.name or ""
    pos = [unquote(p) for p in command.positional]
    state = (_text(command, "state") or "ENABLED").upper()
    if kind in VSERVER_KINDS or kind == "gslb_vserver":
        document = _defaults(kind)
        document["protocol"] = pos[0] if pos else None
        if kind != "gslb_vserver":
            document.update(ip=pos[1] if len(pos) > 1 else None,
                            port=_int(pos[2]) if len(pos) > 2 else None, state=state)
        if "lb_method" in document:
            document["lb_method"] = _text(command, "lbMethod")
        if kind == "lb_vserver":
            document.update(persistence=_text(command, "persistenceType"),
                            persistence_timeout=_text(command, "timeout"),
                            backup=_text(command, "backupVServer"),
                            redirect_url=_text(command, "redirectURL"))
        builder.put(kind, name, document)
    elif kind == "server":
        address = pos[0] if pos else None
        builder.put(kind, name, {"ip": address if is_ip(address) else None,
                                 "domain": None if is_ip(address) else address, "state": state})
    elif kind == "service":
        builder.put(kind, name, {**_defaults(kind), "server": pos[0] if pos else None,
                                 "protocol": pos[1] if len(pos) > 1 else None,
                                 "port": _int(pos[2]) if len(pos) > 2 else None, "state": state})
    elif kind == "service_group":
        builder.put(kind, name, {**_defaults(kind), "protocol": pos[0] if pos else None,
                                 "state": state})
    elif kind == "monitor":
        builder.put(kind, name, {"type": pos[0] if pos else None,
                                 "send": _text(command, "send") or _text(command, "httpRequest"),
                                 "recv": _text(command, "recv"),
                                 "interval": _text(command, "interval")})
    elif kind == "certkey":
        builder.put(kind, name, {"cert": _text(command, "cert"), "key": _text(command, "key")})
    elif kind == "dns_record":
        record_type = {"dns addrec": "A", "dns aaaarec": "AAAA"}.get(command.object, "CNAME")
        target = pos[0] if pos else None
        existing = builder.get(kind, name.lower().rstrip("."))
        addresses = (existing or {}).get("addresses", []) + ([target] if target else [])
        builder.put(kind, name.lower().rstrip("."), {
            "type": record_type, "target": target if record_type == "CNAME" else None,
            "addresses": addresses if record_type != "CNAME" else []})
    elif kind == "gslb_service":
        builder.put(kind, name, {"server_ip": pos[0] if pos else None,
                                 "protocol": pos[1] if len(pos) > 1 else None,
                                 "port": _int(pos[2]) if len(pos) > 2 else None,
                                 "site": _text(command, "siteName"), "state": state})
    elif kind == "gslb_site":
        builder.put(kind, name, {"site_ip": pos[0] if pos else None})
    elif kind == "cs_policy":
        builder.put(kind, name, {"rule": _text(command, "rule"), "action": _text(command, "action"),
                                 "url": _text(command, "url"), "domain": _text(command, "domain")})
    elif kind == "cs_action":
        builder.put(kind, name, {"target_lb": _text(command, "targetLBVserver"),
                                 "target_vserver": _text(command, "targetVserver"),
                                 "target_expr": _text(command, "targetVserverExpr")})
    elif kind == "responder_action":
        builder.put(kind, name, {"type": pos[0] if pos else None,
                                 "target": _strip_expression_quotes(pos[1]) if len(pos) > 1
                                 else None})
    elif kind in ("responder_policy", "rewrite_policy", "session_policy"):
        builder.put(kind, name, {"rule": pos[0] if pos else _text(command, "rule"),
                                 "action": pos[1] if len(pos) > 1 else _text(command, "action")})
    elif kind == "session_action":
        builder.put(kind, name, {"wihome": _text(command, "wihome"),
                                 "storefronturl": _text(command, "storefronturl")})
    elif kind == "patset":
        builder.put(kind, name, _defaults(kind))


def _set(builder: _Builder, kind: str, command: Command) -> None:
    document = builder.get(kind, command.name or "")
    if document is None:
        return
    options = {"lb_method": "lbMethod", "persistence": "persistenceType",
               "persistence_timeout": "timeout", "backup": "backupVServer",
               "redirect_url": "redirectURL", "rule": "rule", "action": "action",
               "wihome": "wihome", "storefronturl": "storefronturl", "send": "send",
               "recv": "recv", "interval": "interval", "target_lb": "targetLBVserver"}
    for key, option in options.items():
        value = _text(command, option)
        if key in document and value is not None:
            document[key] = value
    state = _text(command, "state")
    if state and "state" in document:
        document["state"] = state.upper()


def _policy_binding(builder: _Builder, document: dict[str, Any], command: Command) -> None:
    policy = _text(command, "policyName") or ""
    priority = _int(_text(command, "priority"))
    if builder.get("cs_policy", policy) is not None and "policies" in document:
        document["policies"].append({"policy": policy, "priority": priority,
                                     "target": _text(command, "targetLBVserver")})
    elif builder.get("responder_policy", policy) is not None:
        document["responder"].append({"policy": policy, "priority": priority,
                                      "goto": _text(command, "gotoPriorityExpression")})
    elif builder.get("rewrite_policy", policy) is not None:
        document["rewrite"].append({"policy": policy, "priority": priority})
    else:
        document["other_policies"].append({"policy": policy, "priority": priority})


def _member(builder: _Builder, server: str, port: int | None, command: Command
            ) -> dict[str, Any]:
    known = builder.get("server", server)
    ip = known["ip"] if known else (server if is_ip(server) else None)
    return {"server": server, "ip": ip, "host": known["domain"] if known else None, "port": port,
            "weight": _int(_text(command, "weight")) or 1,
            "state": (_text(command, "state") or "ENABLED").upper()}


def _bind(builder: _Builder, kind: str, command: Command) -> None:
    name = command.name or ""
    pos = [unquote(p) for p in command.positional]
    if command.object == "ssl vserver":
        certkey = _text(command, "certkeyName")
        for vkind in VSERVER_KINDS:
            document = builder.get(vkind, name)
            if document is not None and certkey:
                document["certkeys"].append({"name": certkey,
                                             "sni": command.option("SNICert") is not None})
        return
    if kind == "patset":
        if pos:
            builder.ensure(kind, name)["patterns"].append(pos[0])
        return
    if kind not in ("lb_vserver", "cs_vserver", "vpn_vserver", "aaa_vserver", "gslb_vserver",
                    "service_group", "service"):
        return
    document = builder.ensure(kind, name)
    monitor = _text(command, "monitorName")
    if kind in ("service_group", "service") and monitor:
        document["monitors"].append(monitor)
    elif kind == "service_group" and pos:
        document["members"].append(_member(builder, pos[0], _int(pos[1]) if len(pos) > 1
                                           else None, command))
    elif kind == "lb_vserver" and pos:
        target = "service_groups" if builder.get("service_group", pos[0]) is not None \
            else "services"
        document[target].append(pos[0])
    elif kind == "cs_vserver" and _text(command, "lbvserver"):
        document["default_lb"] = _text(command, "lbvserver")
    elif kind == "vpn_vserver" and _text(command, "staServer"):
        document["sta_servers"].append(_text(command, "staServer"))
    elif kind in ("vpn_vserver", "aaa_vserver") and _text(command, "policy"):
        policy = _text(command, "policy") or ""
        if kind == "vpn_vserver" and builder.get("session_policy", policy) is not None:
            document["session_policies"].append(
                {"policy": policy, "priority": _int(_text(command, "priority"))})
        elif kind == "aaa_vserver":
            document["auth_policies"].append(policy)
        else:
            document["other_policies"].append(
                {"policy": policy, "priority": _int(_text(command, "priority"))})
    elif kind == "gslb_vserver" and _text(command, "serviceName"):
        document["services"].append(_text(command, "serviceName"))
    elif kind == "gslb_vserver" and _text(command, "domainName"):
        document["domains"].append((_text(command, "domainName") or "").lower().rstrip("."))
    elif _text(command, "policyName") and kind in VSERVER_KINDS:
        _policy_binding(builder, document, command)


def _state(builder: _Builder, kind: str, command: Command) -> None:
    document = builder.get(kind, command.name or "")
    if document is not None and "state" in document:
        document["state"] = "DISABLED" if command.verb == "disable" else "ENABLED"


def _finish(builder: _Builder) -> list[TraceObject]:
    responder_actions = builder.docs.pop("responder_action", {})
    for policy in builder.docs.get("responder_policy", {}).values():
        action = responder_actions.get(policy["action"] or "", {})
        policy["action_type"] = action.get("type") or policy["action"]
        policy["target"] = action.get("target")
    for service in builder.docs.get("service", {}).values():
        server = builder.get("server", service["server"] or "")
        service["ip"] = server["ip"] if server else (
            service["server"] if is_ip(service["server"]) else None)
        service["host"] = server["domain"] if server else None
    objects: list[TraceObject] = []
    for kind, documents in builder.docs.items():
        for name, document in documents.items():
            ip: str | None = None
            port: int | None = None
            host: str | None = None
            if kind in VSERVER_KINDS and addressable(document["ip"], document["port"]):
                ip, port = document["ip"], document["port"]
            elif kind == "server":
                ip, host = document["ip"], (document["domain"] or "").lower() or None
            elif kind == "service":
                ip, port, host = document["ip"], document["port"], document["host"]
            elif kind == "gslb_service":
                ip, port = document["server_ip"], document["port"]
            elif kind == "dns_record":
                host = name
                ip = document["addresses"][0] if document["addresses"] else None
            objects.append(TraceObject(kind, name, document, ip, port, host))
    return objects


_HANDLERS: dict[str, Callable[[_Builder, str, Command], None]] = {
    "set": _set, "bind": _bind, "enable": _state, "disable": _state,
}


def extract_objects(text: str) -> Extraction:
    """Parse a configuration into redacted trace objects; unparsable lines are counted."""
    commands: list[Command] = []
    skipped = 0
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            command = parse_command(redact_line(stripped))
        except NsConfParseError:
            skipped += 1
            continue
        if command is not None:
            commands.append(command)
    builder = _Builder()
    for command in commands:
        kind = _OBJECTS.get(command.object)
        if command.verb == "add" and kind:
            _add(builder, kind, command)
    for command in commands:
        kind = _OBJECTS.get(command.object)
        handler = _HANDLERS.get(command.verb)
        if handler and (kind or command.object == "ssl vserver"):
            handler(builder, kind or "", command)
    return Extraction(_finish(builder), skipped)
