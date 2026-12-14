import pytest

from scalar.trace.expressions import Request, Verdict, evaluate, evaluate_classic

REQ = Request("portal.example.com", "/app/login", "x=1")
PATSETS = {"paths": ["/app"], "hosts": ["a"]}


@pytest.mark.parametrize("rule,verdict", [
    ('HTTP.REQ.HOSTNAME.EQ("portal.example.com")', "matches"),
    ('HTTP.REQ.HOSTNAME.SET_TEXT_MODE(IGNORECASE).EQ("PORTAL.example.com")', "matches"),
    ('HTTP.REQ.HOSTNAME.EQ("PORTAL.example.com")', "no_match"),
    ('HTTP.REQ.HOSTNAME.TO_LOWER.EQ("portal.example.com")', "matches"),
    ('HTTP.REQ.HOSTNAME.SERVER.EQ("portal.example.com")', "matches"),
    ('HTTP.REQ.HEADER("Host").CONTAINS("example")', "matches"),
    ('HTTP.REQ.URL.PATH.STARTSWITH("/app")', "matches"),
    ('HTTP.REQ.URL.ENDSWITH("x=1")', "matches"),
    ('HTTP.REQ.URL.PATH.ENDSWITH("/login") && !HTTP.REQ.HOSTNAME.CONTAINS("intranet")', "matches"),
    ('(HTTP.REQ.URL.PATH.STARTSWITH("/api") || HTTP.REQ.HOSTNAME.EQ("x")) && true', "no_match"),
    ('HTTP.REQ.URL.PATH.STARTSWITH_ANY("paths")', "matches"),
    ('HTTP.REQ.HOSTNAME.EQUALS_ANY("hosts")', "no_match"),
    ('HTTP.REQ.HOSTNAME.CONTAINS_ANY("missing")', "may_match"),
    ('HTTP.REQ.HEADER("X-Api").EXISTS', "may_match"),
    ('CLIENT.IP.SRC.IN_SUBNET(10.0.0.0/8) && HTTP.REQ.URL.PATH.STARTSWITH("/app")', "may_match"),
    ('CLIENT.IP.SRC.IN_SUBNET(10.0.0.0/8) && HTTP.REQ.URL.PATH.STARTSWITH("/nope")', "no_match"),
    ('CLIENT.IP.SRC.IN_SUBNET(10.0.0.0/8) || HTTP.REQ.URL.PATH.STARTSWITH("/app")', "matches"),
    ('!HTTP.REQ.HEADER("X-Api").EXISTS', "may_match"),
    ("true", "matches"),
    ("false", "no_match"),
    ("TRUE", "matches"),
    ('HTTP.REQ.URL.PATH.STARTSWITH(', "may_match"),
    ('HTTP.REQ.URL.PATH.EQ("/app/login") ', "matches"),
])
def test_evaluate(rule: str, verdict: str) -> None:
    assert evaluate(rule, REQ, PATSETS).verdict == Verdict(verdict)


def test_may_match_has_a_reason() -> None:
    result = evaluate('HTTP.REQ.COOKIE("a").EXISTS', REQ)
    assert result.verdict is Verdict.MAY_MATCH
    assert result.reason and "COOKIE" in result.reason


def test_parse_error_reason() -> None:
    assert evaluate("HTTP.REQ.URL.PATH.STARTSWITH(", REQ).reason == "expression not understood"


def test_q_strings_are_accepted() -> None:
    assert evaluate("HTTP.REQ.HOSTNAME.EQ(q{portal.example.com})", REQ).verdict is Verdict.MATCHES
    assert evaluate("HTTP.REQ.URL.PATH.STARTSWITH(q|/app|)", REQ).verdict is Verdict.MATCHES


def test_escaped_quotes_inside_string_literals() -> None:
    request = Request("portal.example.com", '/a"b')
    assert evaluate('HTTP.REQ.URL.PATH.EQ("/a\\"b")', request).verdict is Verdict.MATCHES


def test_request_url_includes_query() -> None:
    assert REQ.url == "/app/login?x=1"
    assert Request("h", "/p").url == "/p"


@pytest.mark.parametrize("url,domain,verdict", [
    ("/app/*", None, "matches"),
    ("/api/*", None, "no_match"),
    ("/app/login", None, "matches"),
    (None, "portal.example.com", "matches"),
    (None, "PORTAL.EXAMPLE.COM", "matches"),
    ("/app/*", "other.example.com", "no_match"),
    (None, None, "may_match"),
])
def test_classic_policies(url: str | None, domain: str | None, verdict: str) -> None:
    assert evaluate_classic(url, domain, REQ).verdict == Verdict(verdict)


@pytest.mark.parametrize("rule", [
    'HTTP.REQ.HOSTNAME.EQ(HTTP.REQ.HEADER("X-Host"))',
    "HTTP.REQ.HOSTNAME.EQ(portal.example.com)",
    'HTTP.REQ.URL.PATH.STARTSWITH_ANY(ps_paths)',
])
def test_non_literal_argument_may_match(rule: str) -> None:
    result = evaluate(rule, Request("portal.example.com", "/app"), {"ps_paths": ["/app"]})
    assert result.verdict is Verdict.MAY_MATCH
    assert result.reason


def test_unknown_host_makes_host_terms_may_match() -> None:
    request = Request("203.0.113.10", "/app/login", host_known=False)
    result = evaluate('HTTP.REQ.HOSTNAME.EQ("portal.example.com") && '
                      'HTTP.REQ.URL.PATH.STARTSWITH("/app")', request)
    assert result.verdict is Verdict.MAY_MATCH
    assert "host" in (result.reason or "")
    assert evaluate('HTTP.REQ.URL.PATH.STARTSWITH("/old")', request).verdict is Verdict.NO_MATCH
    assert evaluate_classic(None, "portal.example.com", request).verdict is Verdict.MAY_MATCH
    assert evaluate_classic("/old*", "portal.example.com", request).verdict is Verdict.NO_MATCH
