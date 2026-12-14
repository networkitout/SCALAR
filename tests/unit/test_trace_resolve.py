from typing import Any

import pytest

from scalar.trace.model import extract_objects
from scalar.trace.resolve import (
    MAX_HOPS,
    MAX_RESULTS,
    Estate,
    parse_server_query,
    parse_url_query,
    trace_server,
    trace_url,
)
from tests.unit.trace_fixtures import ESTATE_LON, ESTATE_NYC

PAIRS = {"adc-lon-01": "london-adc", "adc-lon-02": "london-adc"}


def estate(lon2: str = ESTATE_LON, extra: str = "", lon1: str = ESTATE_LON) -> Estate:
    return Estate({"adc-lon-01": extract_objects(lon1 + extra).objects,
                   "adc-lon-02": extract_objects(lon2 + extra).objects,
                   "adc-nyc-01": extract_objects(ESTATE_NYC).objects}, PAIRS)


def find(node: dict[str, Any], kind: str, name: str) -> dict[str, Any] | None:
    if node["kind"] == kind and node["name"] == name:
        return node
    for child in node["children"]:
        found = find(child, kind, name)
        if found:
            return found
    return None


def result_for(results: list[dict[str, Any]], name: str) -> dict[str, Any]:
    return next(r for r in results if r["entry"]["name"] == name)


@pytest.mark.parametrize("text", [
    "portal.example.com/app/login",
    "https://PORTAL.example.com./app/login?x=1",
    "https://portal.example.com:443/app/login",
])
def test_url_normalisation(text: str) -> None:
    query = parse_url_query(text)
    assert (query.host, query.path, query.ip) == ("portal.example.com", "/app/login", None)
    assert query.port == (None if text.startswith("portal") else 443)


def test_url_defaults() -> None:
    assert parse_url_query("http://portal.example.com").port == 80
    assert parse_url_query("http://portal.example.com").path == "/"
    assert parse_url_query("https://portal.example.com/a?x=1").query == "x=1"
    assert parse_url_query("203.0.113.10:443").ip == "203.0.113.10"


def test_ipv6_literal() -> None:
    query = parse_url_query("[2001:db8::10]:443")
    assert (query.ip, query.port, query.host) == ("2001:db8::10", 443, None)


@pytest.mark.parametrize("text", ["", "   ", "http://", "https://bad host/", "http://a:99999/"])
def test_parse_rejects_garbage(text: str) -> None:
    with pytest.raises(ValueError):
        parse_url_query(text)


def test_dns_match_walks_cs_policy_to_servers() -> None:
    result = trace_url(estate(), parse_url_query("https://portal.example.com/app/login"),
                       ["203.0.113.10"])
    first = result.results[0]
    assert first["entry"]["name"] == "cs_portal"
    assert first["pair"] == "london-adc" and first["devices"] == ["adc-lon-01", "adc-lon-02"]
    assert first["nodes_differ"] is False
    assert {"type": "dns", "detail": "203.0.113.10"} in first["matched_by"]
    chain = first["chain"]
    assert "via" not in chain  # also matched by its own host rule, so not DNS-only
    assert find(chain, "cs_policy", "pol_app")["verdict"] == "matches"
    group = find(find(chain, "cs_policy", "pol_app"), "service_group", "sg_app")
    members = {(m["name"], m["settings"]["ip"], m["settings"]["port"], m["settings"]["state"])
               for m in group["children"]}
    assert members == {("web01", "10.20.4.11", 8080, "ENABLED"),
                       ("web02", "10.20.4.12", 8080, "DISABLED")}
    assert group["settings"]["monitors"][0]["name"] == "mon_http"
    assert find(chain, "cs_policy", "pol_api")["verdict"] == "shadowed"
    default = find(chain, "default", "lb_default")
    assert default["verdict"] == "not_reached" and default["children"] == []
    assert find(chain, "responder_policy", "rs_legacy")["verdict"] == "no_match"
    lb_app = find(chain, "lb_vserver", "lb_app")
    assert lb_app["settings"]["lb_method"] == "ROUNDROBIN"
    assert find(lb_app, "lb_vserver", "lb_app_dr")["role"] == "backup"
    assert find(chain, "member", "web03")["settings"]["host"] == "web03.internal.example.com"
    assert chain["settings"]["certkeys"] == [{"name": "wildcard.example.com", "sni": True}]


def test_dns_only_match_is_labelled() -> None:
    result = trace_url(estate(), parse_url_query("https://files.example.com/"), ["203.0.113.30"])
    first = result.results[0]
    assert first["entry"]["name"] == "lb_storefront" and first["chain"]["via"] == "dns"
    assert first["matched_by"] == [{"type": "dns", "detail": "203.0.113.30"}]


def test_first_match_wins_and_later_are_shadowed() -> None:
    extra = ('add cs policy pol_all -rule true\n'
             'bind cs vserver cs_portal -policyName pol_all -priority 120 -targetLBVserver lb_default\n')
    chain = trace_url(estate(extra=extra), parse_url_query("https://portal.example.com/app/x"),
                      ["203.0.113.10"]).results[0]["chain"]
    shadowed = find(chain, "cs_policy", "pol_all")
    assert shadowed["verdict"] == "shadowed" and shadowed["children"] == []


def test_may_match_above_match_is_flagged() -> None:
    extra = ('add cs policy pol_cookie -rule "HTTP.REQ.COOKIE(\\"beta\\").EXISTS" -action act_app\n'
             'bind cs vserver cs_portal -policyName pol_cookie -priority 90\n')
    chain = trace_url(estate(extra=extra), parse_url_query("https://portal.example.com/app/x"),
                      ["203.0.113.10"]).results[0]["chain"]
    flagged = find(chain, "cs_policy", "pol_cookie")
    assert flagged["verdict"] == "may_take_precedence"
    assert "COOKIE" in flagged["reason"]
    assert find(flagged, "lb_vserver", "lb_app") is not None


def test_responder_redirect_ends_the_path() -> None:
    chain = trace_url(estate(), parse_url_query("https://portal.example.com/old/page"),
                      ["203.0.113.10"]).results[0]["chain"]
    responder = find(chain, "responder_policy", "rs_legacy")
    assert responder["verdict"] == "answered"
    assert responder["settings"]["target"] == "https://portal.example.com/app/"
    assert find(chain, "cs_policy", "pol_app")["verdict"] == "not_reached"
    assert find(chain, "default", "lb_default")["verdict"] == "not_reached"
    assert find(chain, "lb_vserver", "lb_app") is None


def test_default_applies_when_nothing_matches() -> None:
    chain = trace_url(estate(), parse_url_query("https://portal.example.com/other"),
                      ["203.0.113.10"]).results[0]["chain"]
    default = find(chain, "default", "lb_default")
    assert default["verdict"] == "default"
    service = find(default, "service", "svc_static")
    assert (service["settings"]["ip"], service["settings"]["port"]) == ("10.20.5.20", 80)
    assert find(chain, "cs_policy", "pol_app")["verdict"] == "no_match"
    # pol_api may match on a header: the default still applies when it does not
    assert find(chain, "cs_policy", "pol_api")["verdict"] == "may_match"


def test_non_addressable_vserver_is_not_an_entry_point() -> None:
    assert trace_url(estate(), parse_url_query("0.0.0.0")).results == []


def test_vip_search_by_ip_and_port() -> None:
    result = trace_url(estate(), parse_url_query("203.0.113.30:443"))
    assert [r["entry"]["name"] for r in result.results] == ["lb_storefront"]
    assert result.results[0]["matched_by"] == [{"type": "vip", "detail": "203.0.113.30:443"}]
    assert trace_url(estate(), parse_url_query("203.0.113.30:80")).results == []


def test_gslb_domain_leads_to_site_vip_on_other_device() -> None:
    result = trace_url(estate(), parse_url_query("https://portal.example.com/app/"))
    gslb = result_for(result.results, "gslb_portal")
    assert {"type": "gslb", "detail": "portal.example.com"} in gslb["matched_by"]
    service = find(gslb["chain"], "gslb_service", "gs_nyc")
    hop = service["children"][0]
    assert (hop["kind"], hop["name"], hop["device"], hop["hop"]) == (
        "lb_vserver", "lb_portal_nyc", "adc-nyc-01", True)
    member = find(hop, "member", "nyc01")
    assert (member["settings"]["ip"], member["settings"]["port"]) == ("10.40.1.11", 8080)


def test_rule_mention_is_an_entry_point_without_dns() -> None:
    result = trace_url(estate(), parse_url_query("https://portal.example.com/app/"))
    portal = result_for(result.results, "cs_portal")
    assert {"type": "rule", "detail": "pol_app"} in portal["matched_by"]


def test_gateway_hops_into_storefront() -> None:
    result = trace_url(estate(), parse_url_query("https://203.0.113.20/"))
    chain = result.results[0]["chain"]
    assert chain["name"] == "gw_citrix"
    action = find(chain, "session_action", "sa_storefront")
    hop = find(action, "lb_vserver", "lb_storefront")
    assert hop["hop"] is True
    assert {m["name"] for m in find(hop, "service_group", "sg_storefront")["children"]} == {
        "sf01", "sf02"}
    assert find(chain, "sta_server", "http://10.20.9.9") is not None


def test_storefront_host_via_adc_dns_record() -> None:
    result = trace_url(estate(), parse_url_query("https://storefront.example.com/Citrix/"))
    first = result.results[0]
    assert first["entry"]["name"] == "lb_storefront"
    assert {"type": "dns_record", "detail": "storefront.example.com → 203.0.113.30"} in \
        first["matched_by"]
    names = [r["entry"]["name"] for r in result.results]
    assert "gw_citrix" in names  # its session action points at this host


def test_loops_and_depth_are_bounded() -> None:
    loop = ("add lb vserver lb_loop HTTP 192.0.2.50 80\nadd service svc_loop 192.0.2.50 HTTP 80\n"
            "bind lb vserver lb_loop svc_loop\n")
    chain = trace_url(estate(extra=loop), parse_url_query("192.0.2.50:80")).results[0]["chain"]
    service = find(chain, "service", "svc_loop")
    assert service["children"][0]["loop"] is True
    lines = []
    for number in range(8):
        lines += [f"add lb vserver lb_d{number} HTTP 192.0.2.{100 + number} 80",
                  f"add service svc_d{number} 192.0.2.{101 + number} HTTP 80",
                  f"bind lb vserver lb_d{number} svc_d{number}"]
    deep = trace_url(estate(extra="\n".join(lines) + "\n"), parse_url_query("192.0.2.100:80"))
    node = deep.results[0]["chain"]
    hops = 0
    while node["children"] and node["children"][0]["children"]:
        node = node["children"][0]["children"][0]
        hops += bool(node.get("hop"))
    assert hops == MAX_HOPS
    assert node["reason"] == "hop limit reached"


def test_ha_nodes_that_differ_are_shown_separately() -> None:
    changed = ESTATE_LON.replace("web01 8080", "web01 9090")
    result = trace_url(estate(lon2=changed), parse_url_query("203.0.113.10:443"))
    portals = [r for r in result.results if r["entry"]["name"] == "cs_portal"]
    assert [r["devices"] for r in portals] == [["adc-lon-01"], ["adc-lon-02"]]
    assert all(r["nodes_differ"] for r in portals)


def test_certkey_name_matches_subdomains() -> None:
    result = trace_url(estate(), parse_url_query("https://anything.example.com/"))
    portal = result_for(result.results, "cs_portal")
    assert portal["matched_by"] == [{"type": "certkey", "detail": "wildcard.example.com"}]


def test_certkey_matches_are_dropped_when_stronger_matches_exist() -> None:
    result = trace_url(estate(), parse_url_query("https://portal.example.com/app/"),
                       ["203.0.113.10"])
    assert all(m["type"] != "certkey" for r in result.results for m in r["matched_by"])


def test_result_cap() -> None:
    lines = [f"add lb vserver lb_many{n} HTTP 192.0.2.200 {1000 + n}" for n in range(205)]
    result = trace_url(estate(extra="\n".join(lines) + "\n"), parse_url_query("192.0.2.200"))
    assert len(result.results) == MAX_RESULTS and result.truncated is True


# ---- server direction ---------------------------------------------------------------------


def targets(node: dict[str, Any]) -> list[dict[str, Any]]:
    found = [node] if node.get("target") else []
    for child in node["children"]:
        found += targets(child)
    return found


def names(result: Any) -> list[str]:
    return [r["entry"]["name"] for r in result.results]


@pytest.mark.parametrize("text,expected", [
    ("10.20.4.11", ("10.20.4.11/32", None, None, None)),
    ("10.20.4.0/24", ("10.20.4.0/24", None, None, None)),
    ("10.20.4.11:8080", ("10.20.4.11/32", None, None, 8080)),
    ("[2001:db8::5]:80", ("2001:db8::5/128", None, None, 80)),
    ("web03", (None, "web03", "web03", None)),
    ("WEB03.internal.example.com:8080", (None, "web03.internal.example.com",
                                         "WEB03.internal.example.com", 8080)),
])
def test_parse_server_query(text: str, expected: tuple[Any, ...]) -> None:
    query = parse_server_query(text)
    network = str(query.network) if query.network else None
    assert (network, query.host, query.name, query.port) == expected


@pytest.mark.parametrize("text", ["", "a b", "10.0.0.0/33", "host:port", "-bad-"])
def test_parse_server_query_rejects_garbage(text: str) -> None:
    with pytest.raises(ValueError):
        parse_server_query(text)


def test_server_ip_finds_cs_entry_and_conditions() -> None:
    result = trace_server(estate(), parse_server_query("10.20.4.11"))
    assert names(result) == ["cs_portal"]
    portal = result.results[0]
    assert portal["devices"] == ["adc-lon-01", "adc-lon-02"]
    rules = [m["detail"] for m in portal["matched_by"] if m["type"] == "rule"]
    assert any("portal.example.com" in rule for rule in rules)
    assert {"type": "certkey", "detail": "wildcard.example.com"} in portal["matched_by"]
    # pol_app and pol_api both route to lb_app, so web01 is reached along two branches
    assert {(t["kind"], t["name"]) for t in targets(portal["chain"])} == {("member", "web01")}
    assert len(targets(find(portal["chain"], "cs_policy", "pol_app"))) == 1
    assert find(portal["chain"], "service_group", "sg_storefront") is None  # pruned


def test_cidr_finds_all_members() -> None:
    result = trace_server(estate(), parse_server_query("10.20.4.0/24"))
    assert {t["name"] for t in targets(result.results[0]["chain"])} == {"web01", "web02"}


def test_port_filters() -> None:
    assert trace_server(estate(), parse_server_query("10.20.4.11:9999")).results == []
    assert trace_server(estate(), parse_server_query("10.20.4.11:8080")).results != []


@pytest.mark.parametrize("text", ["web03", "web03.internal.example.com"])
def test_fqdn_server_by_name_and_domain(text: str) -> None:
    result = trace_server(estate(), parse_server_query(text))
    assert names(result) == ["cs_portal"]
    backup = find(result.results[0]["chain"], "lb_vserver", "lb_app_dr")
    assert backup["role"] == "backup" and targets(backup)[0]["name"] == "web03"


def test_literal_ip_service_is_one_backend() -> None:
    result = trace_server(estate(), parse_server_query("10.20.5.20"))
    found = targets(result.results[0]["chain"])
    assert [(t["kind"], t["name"]) for t in found] == [("service", "svc_static")]
    assert {"type": "default", "detail": "lb_default"} in result.results[0]["matched_by"]


def test_dns_resolved_server() -> None:
    result = trace_server(estate(), parse_server_query("files.example.com"), ["10.20.4.12"])
    found = targets(result.results[0]["chain"])
    assert {(t["name"], t["via"]) for t in found} == {("web02", "dns")}


def test_indirect_reach_through_hops() -> None:
    result = trace_server(estate(), parse_server_query("10.40.1.11"))
    assert sorted(names(result)) == ["gslb_portal", "lb_portal_nyc"]
    gslb = next(r for r in result.results if r["entry"]["name"] == "gslb_portal")
    assert {"type": "gslb", "detail": "portal.example.com"} in gslb["matched_by"]
    assert find(gslb["chain"], "lb_vserver", "lb_portal_nyc")["hop"] is True


def test_gateway_sta_reaches_server() -> None:
    result = trace_server(estate(), parse_server_query("10.20.9.9"))
    assert names(result) == ["gw_citrix"]
    assert targets(result.results[0]["chain"])[0]["kind"] == "sta_server"


def test_storefront_reached_through_gateway() -> None:
    result = trace_server(estate(), parse_server_query("10.20.8.11"))
    assert sorted(names(result)) == ["gw_citrix", "lb_storefront"]
    storefront = next(r for r in result.results if r["entry"]["name"] == "lb_storefront")
    assert {"type": "dns_record", "detail": "storefront.example.com"} in storefront["matched_by"]


def test_bare_vip_search_shows_every_branch() -> None:
    result = result_for(trace_url(estate(), parse_url_query("203.0.113.10:443")).results,
                        "cs_portal")
    policy = find(result["chain"], "cs_policy", "pol_app")
    assert policy is not None and "verdict" not in policy  # nothing known to evaluate
    assert find(policy, "member", "web01") is not None
    assert find(result["chain"], "default", "lb_default") is not None


def test_vip_search_with_path_treats_host_rules_as_may_match() -> None:
    query = parse_url_query("203.0.113.10:443/app/login")
    result = result_for(trace_url(estate(), query).results, "cs_portal")
    policy = find(result["chain"], "cs_policy", "pol_app")
    assert policy is not None and policy["verdict"] == "may_match"
    assert find(policy, "member", "web01") is not None


def test_unified_gateway_target_vserver_is_followed() -> None:
    extra = ("add cs vserver cs_ug SSL 203.0.113.40 443\n"
             "add cs action act_gw -targetVserver gw_citrix\n"
             'add cs policy pol_gw -rule "HTTP.REQ.HOSTNAME.EQ(\\"gw.example.com\\")" '
             "-action act_gw\n"
             "bind cs vserver cs_ug -policyName pol_gw -priority 100\n")
    found = estate(extra=extra)
    chain = result_for(trace_url(found, parse_url_query("https://gw.example.com/")).results,
                       "cs_ug")["chain"]
    assert find(chain, "vpn_vserver", "gw_citrix") is not None
    servers = trace_server(found, parse_server_query("10.20.9.9")).results
    assert "cs_ug" in [r["entry"]["name"] for r in servers]


def test_device_filter_applies_before_the_cap() -> None:
    many = "".join(f"add lb vserver v{n} HTTP 10.99.{n // 250}.{n % 250 + 1} 80\n"
                   f"bind lb vserver v{n} svc_static\n" for n in range(MAX_RESULTS + 5))
    found = Estate({"adc-a": extract_objects(ESTATE_LON + many).objects,
                    "adc-z": extract_objects(ESTATE_LON).objects}, {})
    result = trace_server(found, parse_server_query("10.20.5.20"), devices={"adc-z"})
    assert result.results and not result.truncated
    assert all(r["devices"] == ["adc-z"] for r in result.results)
    assert trace_url(found, parse_url_query("10.99.0.1:80"), devices={"adc-z"}).results == []
