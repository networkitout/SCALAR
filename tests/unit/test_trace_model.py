import json

from scalar.trace.model import KINDS, TraceObject, extract_objects
from tests.unit.trace_fixtures import ESTATE_LON, ESTATE_NYC


def objects(text: str = ESTATE_LON) -> dict[tuple[str, str], TraceObject]:
    return {(o.kind, o.name): o for o in extract_objects(text).objects}


def test_content_switching_vserver() -> None:
    cs = objects()["cs_vserver", "cs_portal"]
    assert (cs.ip, cs.port, cs.document["protocol"]) == ("203.0.113.10", 443, "SSL")
    assert cs.document["default_lb"] == "lb_default"
    assert [(p["policy"], p["priority"]) for p in cs.document["policies"]] == [
        ("pol_app", 100), ("pol_api", 110)]
    assert cs.document["certkeys"] == [{"name": "wildcard.example.com", "sni": True}]
    assert cs.document["responder"] == [{"policy": "rs_legacy", "priority": 50, "goto": "END"}]
    assert cs.document["rewrite"] == [{"policy": "rwp_hsts", "priority": 100}]


def test_load_balancing_vservers() -> None:
    objs = objects()
    app = objs["lb_vserver", "lb_app"]
    assert app.ip is None and app.port is None
    assert app.document["backup"] == "lb_app_dr"
    assert app.document["lb_method"] == "ROUNDROBIN"
    assert app.document["persistence"] == "COOKIEINSERT"
    assert app.document["persistence_timeout"] == "30"
    assert app.document["service_groups"] == ["sg_app"] and app.document["services"] == []
    assert objs["lb_vserver", "lb_default"].document["services"] == ["svc_static"]
    storefront = objs["lb_vserver", "lb_storefront"]
    assert (storefront.ip, storefront.port) == ("203.0.113.30", 443)


def test_service_group_members_and_monitors() -> None:
    group = objects()["service_group", "sg_app"]
    members = group.document["members"]
    assert {(m["server"], m["ip"], m["port"], m["state"]) for m in members} == {
        ("web01", "10.20.4.11", 8080, "ENABLED"), ("web02", "10.20.4.12", 8080, "DISABLED")}
    assert group.document["monitors"] == ["mon_http"]
    weights = {m["server"]: m["weight"] for m in objects()["service_group", "sg_storefront"]
               .document["members"]}
    assert weights == {"sf01": 1, "sf02": 2}


def test_servers_services_and_fqdns() -> None:
    objs = objects()
    assert objs["server", "web03"].host == "web03.internal.example.com"
    assert objs["server", "web03"].ip is None
    assert objs["server", "web01"].ip == "10.20.4.11"
    service = objs["service", "svc_static"]
    assert (service.ip, service.port) == ("10.20.5.20", 80)
    member = objs["service_group", "sg_app_dr"].document["members"][0]
    assert member["host"] == "web03.internal.example.com" and member["ip"] is None


def test_monitor_and_certkey() -> None:
    objs = objects()
    monitor = objs["monitor", "mon_http"].document
    assert (monitor["type"], monitor["send"], monitor["recv"], monitor["interval"]) == (
        "HTTP-ECV", "GET /health", "OK", "10")
    assert objs["certkey", "wildcard.example.com"].document["cert"] == "wildcard.pem"


def test_dns_gslb_and_gateway() -> None:
    objs = objects()
    record = objs["dns_record", "storefront.example.com"]
    assert (record.ip, record.host, record.document["type"]) == (
        "203.0.113.30", "storefront.example.com", "A")
    service = objs["gslb_service", "gs_nyc"]
    assert (service.ip, service.port, service.document["site"]) == ("198.51.100.10", 443, "site_nyc")
    gslb = objs["gslb_vserver", "gslb_portal"].document
    assert gslb["domains"] == ["portal.example.com"] and gslb["services"] == ["gs_nyc"]
    action = objs["session_action", "sa_storefront"].document
    assert action["wihome"] == "https://storefront.example.com/Citrix/StoreWeb"
    assert action["storefronturl"] == "https://storefront.example.com"
    gateway = objs["vpn_vserver", "gw_citrix"]
    assert gateway.document["sta_servers"] == ["http://10.20.9.9"]
    assert gateway.document["session_policies"] == [{"policy": "sp_storefront", "priority": 100}]
    assert objs["session_policy", "sp_storefront"].document["action"] == "sa_storefront"
    assert objs["aaa_vserver", "aaa_portal"].document["auth_policies"] == ["auth_ldap"]


def test_policies_and_pattern_sets() -> None:
    objs = objects()
    rule = objs["cs_policy", "pol_app"].document["rule"]
    assert rule.startswith('HTTP.REQ.HOSTNAME.SET_TEXT_MODE(IGNORECASE).EQ("portal.example.com")')
    assert '\\"' not in rule
    assert objs["cs_policy", "pol_app"].document["action"] == "act_app"
    assert objs["cs_action", "act_app"].document["target_lb"] == "lb_app"
    responder = objs["responder_policy", "rs_legacy"].document
    assert responder["rule"] == 'HTTP.REQ.URL.PATH.STARTSWITH("/old")'
    assert (responder["action_type"], responder["target"]) == (
        "redirect", "https://portal.example.com/app/")
    assert objs["rewrite_policy", "rwp_hsts"].document["rule"] == "true"
    assert objs["patset", "ps_paths"].document["patterns"] == ["/app", "/portal"]


def test_classic_content_switching_policy() -> None:
    text = 'add cs policy pol_old -url "/legacy/*" -domain legacy.example.com\n'
    doc = objects(text)["cs_policy", "pol_old"].document
    assert (doc["rule"], doc["url"], doc["domain"]) == (None, "/legacy/*", "legacy.example.com")


def test_secrets_never_reach_documents() -> None:
    dumped = json.dumps([o.document for o in extract_objects(ESTATE_LON).objects])
    assert "fixture-password" not in dumped


def test_unparsable_lines_are_counted() -> None:
    assert extract_objects(ESTATE_LON).skipped == 1
    assert extract_objects(ESTATE_NYC).skipped == 0


def test_every_kind_is_known() -> None:
    assert {o.kind for o in extract_objects(ESTATE_LON).objects} <= KINDS


def test_digest_is_stable_and_content_sensitive() -> None:
    before = objects()
    again = objects()
    after = objects(ESTATE_LON.replace("web01 8080", "web01 9090"))
    assert all(before[key].digest == again[key].digest for key in before)
    changed = {key for key in before if before[key].digest != after[key].digest}
    assert changed == {("service_group", "sg_app")}


def test_binding_before_add_is_folded() -> None:
    text = "bind lb vserver lb_x sg_x\nadd serviceGroup sg_x HTTP\nadd lb vserver lb_x HTTP 192.0.2.5 80\n"
    assert objects(text)["lb_vserver", "lb_x"].document["service_groups"] == ["sg_x"]


def test_member_bound_by_ip_and_disabled_vserver() -> None:
    text = ("add serviceGroup sg_ip HTTP\nbind serviceGroup sg_ip 10.9.9.9 80\n"
            "add lb vserver lb_off HTTP 192.0.2.6 80 -state DISABLED\n"
            "add lb vserver lb_dis HTTP 192.0.2.7 80\ndisable lb vserver lb_dis\n")
    objs = objects(text)
    assert objs["service_group", "sg_ip"].document["members"][0]["ip"] == "10.9.9.9"
    assert objs["lb_vserver", "lb_off"].document["state"] == "DISABLED"
    assert objs["lb_vserver", "lb_dis"].document["state"] == "DISABLED"
