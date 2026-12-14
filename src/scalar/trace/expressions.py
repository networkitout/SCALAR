"""Three-valued evaluation of the common NetScaler policy-expression forms over host and path.

Only what a URL decides is evaluated: the host name and the URL path and query. Any part of a
rule that depends on something else (client address, cookies, other headers) is "may match",
never silently true or false, so a trace never hides a path the appliance could take.
"""

from __future__ import annotations

import enum
import fnmatch
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass


class Verdict(enum.StrEnum):
    MATCHES = "matches"
    NO_MATCH = "no_match"
    MAY_MATCH = "may_match"


@dataclass(frozen=True, slots=True)
class Request:
    host: str
    path: str
    query: str = ""
    host_known: bool = True  # False when searching by VIP address: the Host header is unknown

    @property
    def url(self) -> str:
        return f"{self.path}?{self.query}" if self.query else self.path


@dataclass(frozen=True, slots=True)
class Evaluation:
    verdict: Verdict
    reason: str | None = None


MATCHES = Evaluation(Verdict.MATCHES)
NO_MATCH = Evaluation(Verdict.NO_MATCH)
NOT_UNDERSTOOD = Evaluation(Verdict.MAY_MATCH, "expression not understood")


class _ParseError(ValueError):
    pass


_Q_PAIRS = {"{": "}", "(": ")", "[": "]", "<": ">"}
_Q_SAME = set("|/~!+#%'")
_WORD = re.compile(r"[A-Za-z0-9_/:*\-]+")


@dataclass(frozen=True, slots=True)
class _Token:
    kind: str  # "str", "word", or the punctuation itself
    text: str


def _tokenize(rule: str) -> list[_Token]:
    tokens: list[_Token] = []
    i, n = 0, len(rule)
    while i < n:
        c = rule[i]
        if c.isspace():
            i += 1
        elif c == '"':
            i += 1
            value = []
            while i < n and rule[i] != '"':
                if rule[i] == "\\" and i + 1 < n:
                    i += 1
                value.append(rule[i])
                i += 1
            if i >= n:
                raise _ParseError("unterminated string")
            tokens.append(_Token("str", "".join(value)))
            i += 1
        elif c == "q" and i + 1 < n and (rule[i + 1] in _Q_PAIRS or rule[i + 1] in _Q_SAME):
            closer = _Q_PAIRS.get(rule[i + 1], rule[i + 1])
            end = rule.find(closer, i + 2)
            if end < 0:
                raise _ParseError("unterminated q-string")
            tokens.append(_Token("str", rule[i + 2:end]))
            i = end + 1
        elif rule.startswith(("&&", "||"), i):
            tokens.append(_Token(rule[i:i + 2], rule[i:i + 2]))
            i += 2
        elif c in ".()!,":
            tokens.append(_Token(c, c))
            i += 1
        else:
            match = _WORD.match(rule, i)
            if match is None:
                raise _ParseError(f"unexpected character {c!r}")
            tokens.append(_Token("word", match.group()))
            i = match.end()
    return tokens


@dataclass(frozen=True, slots=True)
class _Segment:
    name: str
    args: tuple[str, ...] | None  # None when the segment is not a call
    literal: tuple[bool, ...] = ()  # per argument: exactly one quoted string


class _Parser:
    def __init__(self, tokens: list[_Token]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> str | None:
        return self.tokens[self.pos].kind if self.pos < len(self.tokens) else None

    def take(self, kind: str) -> _Token:
        if self.peek() != kind:
            raise _ParseError(f"expected {kind}")
        token = self.tokens[self.pos]
        self.pos += 1
        return token

    def parse(self) -> object:
        node = self.parse_or()
        if self.peek() is not None:
            raise _ParseError("trailing input")
        return node

    def parse_or(self) -> object:
        nodes = [self.parse_and()]
        while self.peek() == "||":
            self.pos += 1
            nodes.append(self.parse_and())
        return nodes[0] if len(nodes) == 1 else ("or", nodes)

    def parse_and(self) -> object:
        nodes = [self.parse_unary()]
        while self.peek() == "&&":
            self.pos += 1
            nodes.append(self.parse_unary())
        return nodes[0] if len(nodes) == 1 else ("and", nodes)

    def parse_unary(self) -> object:
        if self.peek() == "!":
            self.pos += 1
            return ("not", self.parse_unary())
        if self.peek() == "(":
            self.pos += 1
            node = self.parse_or()
            self.take(")")
            return node
        return ("term", self.parse_term())

    def parse_term(self) -> tuple[_Segment, ...]:
        segments = [self.parse_segment()]
        while self.peek() == ".":
            self.pos += 1
            segments.append(self.parse_segment())
        return tuple(segments)

    def parse_segment(self) -> _Segment:
        name = self.take("word").text
        if self.peek() != "(":
            return _Segment(name.upper(), None)
        self.pos += 1
        args: list[str] = []
        literal: list[bool] = []
        current: list[str] = []
        kinds: list[str] = []
        depth = 0
        while True:
            kind = self.peek()
            if kind is None:
                raise _ParseError("unterminated call")
            token = self.tokens[self.pos]
            self.pos += 1
            if kind == ")" and depth == 0:
                if current or args:
                    args.append("".join(current))
                    literal.append(kinds == ["str"])
                return _Segment(name.upper(), tuple(args), tuple(literal))
            if kind == "," and depth == 0:
                args.append("".join(current))
                literal.append(kinds == ["str"])
                current, kinds = [], []
                continue
            depth += {"(": 1, ")": -1}.get(kind, 0)
            current.append(token.text)
            kinds.append(kind)


_PREDICATES = frozenset({"EQ", "STARTSWITH", "ENDSWITH", "CONTAINS"})
_SET_PREDICATES = frozenset({"EQUALS_ANY", "CONTAINS_ANY", "STARTSWITH_ANY", "ENDSWITH_ANY"})


def _subject(segments: tuple[_Segment, ...], request: Request
             ) -> tuple[str, int, bool] | None:
    """The request text a term reads, how many segments name it and whether it is the host,
    or None if unsupported."""
    names = [s.name for s in segments]
    if names[:2] != ["HTTP", "REQ"] or len(segments) < 3:
        return None
    third = segments[2]
    if third.name == "HOSTNAME" and third.args is None:
        used = 4 if len(names) > 3 and names[3] == "SERVER" and segments[3].args is None else 3
        return request.host, used, True
    if third.name == "HEADER" and third.args and third.args[0].lower() == "host":
        return request.host, 3, True
    if third.name == "URL" and third.args is None:
        if len(names) > 3 and names[3] == "PATH" and segments[3].args is None:
            return request.path, 4, False
        return request.url, 3, False
    return None


def _compare(predicate: str, value: str, argument: str) -> bool:
    if predicate in ("EQ", "EQUALS_ANY"):
        return value == argument
    if predicate in ("STARTSWITH", "STARTSWITH_ANY"):
        return value.startswith(argument)
    if predicate in ("ENDSWITH", "ENDSWITH_ANY"):
        return value.endswith(argument)
    return argument in value


def _term(segments: tuple[_Segment, ...], request: Request,
          patsets: Mapping[str, Sequence[str]]) -> Evaluation:
    text = ".".join(s.name + ("" if s.args is None else f"({','.join(s.args)})")
                    for s in segments)
    unsupported = Evaluation(Verdict.MAY_MATCH, f"{text} is not evaluated")
    if len(segments) == 1 and segments[0].args is None and segments[0].name in ("TRUE", "FALSE"):
        return MATCHES if segments[0].name == "TRUE" else NO_MATCH
    found = _subject(segments, request)
    if found is None:
        return unsupported
    value, index, is_host = found
    if is_host and not request.host_known:
        return Evaluation(Verdict.MAY_MATCH, "depends on the host name, which a search by "
                                             "address does not give")
    ignore_case = False
    while index < len(segments):
        segment = segments[index]
        if segment.name == "SET_TEXT_MODE" and segment.args and \
                segment.args[0].upper() == "IGNORECASE":
            ignore_case = True
        elif segment.name == "TO_LOWER" and segment.args is None:
            value = value.lower()
        else:
            break
        index += 1
    if index != len(segments) - 1:
        return unsupported
    predicate = segments[index]
    if predicate.args is None or len(predicate.args) != 1:
        return unsupported
    if not predicate.literal[0]:
        return Evaluation(Verdict.MAY_MATCH, f"{text}: compares with something other than "
                                             "a quoted string, which is not evaluated")
    if predicate.name in _PREDICATES:
        candidates: Sequence[str] = predicate.args
    elif predicate.name in _SET_PREDICATES:
        if predicate.args[0] not in patsets:
            return Evaluation(Verdict.MAY_MATCH,
                              f"pattern set {predicate.args[0]} is not in the configuration")
        candidates = patsets[predicate.args[0]]
    else:
        return unsupported
    if ignore_case:
        value = value.lower()
        candidates = [candidate.lower() for candidate in candidates]
    return MATCHES if any(_compare(predicate.name, value, c) for c in candidates) else NO_MATCH


def _combine(node: object, request: Request,
             patsets: Mapping[str, Sequence[str]]) -> Evaluation:
    assert isinstance(node, tuple)
    kind = node[0]
    if kind == "term":
        return _term(node[1], request, patsets)
    if kind == "not":
        inner = _combine(node[1], request, patsets)
        flipped = {Verdict.MATCHES: Verdict.NO_MATCH, Verdict.NO_MATCH: Verdict.MATCHES}
        return Evaluation(flipped.get(inner.verdict, Verdict.MAY_MATCH), inner.reason)
    results = [_combine(child, request, patsets) for child in node[1]]
    decisive, opposite = ((Verdict.NO_MATCH, Verdict.MATCHES) if kind == "and"
                          else (Verdict.MATCHES, Verdict.NO_MATCH))
    if any(r.verdict is decisive for r in results):
        return Evaluation(decisive)
    if all(r.verdict is opposite for r in results):
        return Evaluation(opposite)
    reason = next(r.reason for r in results if r.verdict is Verdict.MAY_MATCH)
    return Evaluation(Verdict.MAY_MATCH, reason)


def evaluate(rule: str, request: Request,
             patsets: Mapping[str, Sequence[str]] | None = None) -> Evaluation:
    """Evaluate an advanced policy expression against a request's host and path."""
    try:
        tree = _Parser(_tokenize(rule)).parse()
    except _ParseError:
        return NOT_UNDERSTOOD
    return _combine(tree, request, patsets or {})


def evaluate_classic(url: str | None, domain: str | None, request: Request) -> Evaluation:
    """Evaluate a classic content-switching policy (-url wildcard, -domain host)."""
    if url is None and domain is None:
        return Evaluation(Verdict.MAY_MATCH, "policy has neither a rule, a URL nor a domain")
    if url is not None and not fnmatch.fnmatchcase(request.path, url):
        return NO_MATCH
    if domain is not None and not request.host_known:
        return Evaluation(Verdict.MAY_MATCH, "depends on the host name, which a search by "
                                             "address does not give")
    if domain is not None and domain.casefold().rstrip(".") != request.host.casefold():
        return NO_MATCH
    return MATCHES
