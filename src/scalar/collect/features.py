"""Work out which exploitability gates apply to a device.

detect_features() asks NITRO (read-only queries). A gate that can't be determined (for
example, the cmdPolicy denies the query) stays None, and the exposure check reports "possibly
exposed" rather than guessing. features_from_config() reads the same gates from ns.conf text,
for devices collected without NITRO (drop folder, SSH): a complete config shows absence too.
"""

from __future__ import annotations

import ipaddress
import logging

from scalar.detect.exposure import DeviceFeatures
from scalar.parse.nsconf import Command, NsConfParseError, parse_command
from scalar.transport.nitro import NitroClient, NitroError

log = logging.getLogger(__name__)


async def _count(c: NitroClient, resource: str) -> int | None:
    try:
        return await c.count(resource)
    except NitroError as exc:
        log.info("%s: cannot count %s: %s", c.target.name, resource, exc)
        return None


async def _any_ipv6(c: NitroClient, resource: str, attrs: list[str]) -> bool | None:
    """True if any entry has an IPv6 address or is a domain-based server resolved over IPv6
    (IPv6 addressing mode or AAAA query type)."""
    try:
        body = await c.config(resource, attrs=attrs)
    except NitroError as exc:
        log.info("%s: cannot list %s: %s", c.target.name, resource, exc)
        return None
    return any(_is_ipv6(str(item.get("ipaddress", "")))
               or str(item.get("ipv6address", "")).upper() == "YES"
               or str(item.get("querytype", "")).upper() == "AAAA"
               for item in body.get(resource) or [])


def _is_ipv6(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).version == 6
    except ValueError:
        return False


async def _hdx_cr(c: NitroClient) -> bool | None:
    try:
        body = await c.config("crvserver", attrs=["name", "servicetype"])
    except NitroError:
        return None
    return any(str(v.get("servicetype", "")).upper() == "HDX"
               for v in body.get("crvserver") or [])


def _gt0(n: int | None) -> bool | None:
    return None if n is None else n > 0


def _any(*vals: bool | None) -> bool | None:
    if any(v is True for v in vals):
        return True
    if all(v is False for v in vals):
        return False
    return None


async def detect_features(c: NitroClient) -> DeviceFeatures:
    vpn = _gt0(await _count(c, "vpnvserver"))
    aaa = _gt0(await _count(c, "authenticationvserver"))
    idp = _gt0(await _count(c, "authenticationsamlidpprofile"))
    sp = _gt0(await _count(c, "authenticationsamlaction"))
    server_attrs = ["name", "ipaddress", "domain", "ipv6address", "querytype"]
    v6 = _any(await _any_ipv6(c, "server", server_attrs),
              await _any_ipv6(c, "service", ["name", "ipaddress"]))
    return DeviceFeatures(
        gateway_or_aaa=_any(vpn, aaa),
        saml_idp=idp,
        saml=_any(idp, sp),
        ipv6_lb=v6,
        hdx_content_routing=await _hdx_cr(c),
    )


def _commands(text: str) -> list[Command]:
    commands = []
    for line in text.splitlines():
        try:
            command = parse_command(line)
        except NsConfParseError:
            continue
        if command is not None and command.verb == "add":
            commands.append(command)
    return commands


def _ipv6_entity(command: Command) -> bool:
    address = command.positional[0] if command.positional else ""
    return (_is_ipv6(address.strip('"'))
            or any(value.strip('"').upper() == "YES" for value in command.option("IPv6Address")
                   or ())
            or any(value.strip('"').upper() == "AAAA" for value in command.option("queryType")
                   or ()))


def features_from_config(text: str) -> DeviceFeatures:
    """The exposure gates from a complete ns.conf (running config preferred). An empty or
    unparseable config determines nothing."""
    commands = _commands(text)
    if not commands:
        return DeviceFeatures()
    objects = {command.object for command in commands}
    gateway = bool(objects & {"vpn vserver", "authentication vserver"})
    idp = "authentication samlidpprofile" in objects
    saml = idp or "authentication samlaction" in objects
    # add lb vserver <name> <protocol> <IP> <port>: the address follows the protocol.
    ipv6 = any((command.object in ("server", "service") and _ipv6_entity(command))
               or (command.object == "lb vserver" and len(command.positional) > 1
                   and _is_ipv6(command.positional[1].strip('"')))
               for command in commands)
    hdx = any(command.object == "cr vserver" and command.positional
              and command.positional[0].strip('"').upper() == "HDX" for command in commands)
    return DeviceFeatures(gateway_or_aaa=gateway, saml_idp=idp, saml=saml, ipv6_lb=ipv6,
                          hdx_content_routing=hdx)
