"""Every client TLS context SCALAR builds refuses protocol versions below TLS 1.2."""

import contextlib
import datetime as dt
import ipaddress
import socket
import ssl
import threading
import warnings
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from scalar.transport import tls
from scalar.transport.tls import (
    fetch_peer_cert,
    inspection_ssl_context,
    make_ssl_context,
    spki_sha256,
)


def _cert(tmp: Path) -> tuple[Path, Path, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp / "c.pem", tmp / "k.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert_path, key_path, cert.public_bytes(serialization.Encoding.DER)


@contextlib.contextmanager
def _server(cert: Path, key: Path, version: ssl.TLSVersion) -> Iterator[int]:
    """A loopback TLS server that speaks exactly ``version``; yields its port."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")  # let OpenSSL 3 offer TLS 1.0/1.1 at all
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)  # the old versions are the point
            ctx.minimum_version = version
            ctx.maximum_version = version
    except (ssl.SSLError, ValueError) as exc:
        pytest.skip(f"this OpenSSL cannot serve {version.name}: {exc}")
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.05)
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            conn.settimeout(5)
            with conn, contextlib.suppress(OSError), \
                    ctx.wrap_socket(conn, server_side=True) as session:
                session.recv(1)  # hold the session open until the client closes

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        stop.set()
        listener.close()
        thread.join(5)


def _handshake(ctx: ssl.SSLContext, port: int) -> str | None:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock, \
            ctx.wrap_socket(sock, server_hostname="127.0.0.1") as tls:
        return tls.version()


def _contexts(cert: Path, der: bytes) -> dict[str, Callable[[], ssl.SSLContext]]:
    return {
        "inspection": inspection_ssl_context,
        "pinned": lambda: make_ssl_context(pin=spki_sha256(der), ca_bundle=None),
        "ca-bundle": lambda: make_ssl_context(pin=None, ca_bundle=str(cert)),
        "pin-and-ca": lambda: make_ssl_context(pin=spki_sha256(der), ca_bundle=str(cert)),
    }


CONTEXT_NAMES = ["inspection", "pinned", "ca-bundle", "pin-and-ca"]


@pytest.mark.parametrize("name", CONTEXT_NAMES)
def test_contexts_pin_a_tls12_floor(tmp_path: Path, name: str) -> None:
    cert, _key, der = _cert(tmp_path)
    ctx = _contexts(cert, der)[name]()
    assert ctx.minimum_version is ssl.TLSVersion.TLSv1_2
    assert ctx.protocol is ssl.PROTOCOL_TLS_CLIENT


def test_inspection_context_is_inspection_only() -> None:
    ctx = inspection_ssl_context()
    assert ctx.verify_mode is ssl.CERT_NONE
    assert not ctx.check_hostname


def test_pinning_and_ca_checks_are_unchanged(tmp_path: Path) -> None:
    cert, _key, der = _cert(tmp_path)
    pinned = make_ssl_context(pin=spki_sha256(der), ca_bundle=None)
    assert pinned.verify_mode is ssl.CERT_NONE  # the SPKI pin replaces the chain check
    for ca in (make_ssl_context(pin=None, ca_bundle=str(cert)),
               make_ssl_context(pin=spki_sha256(der), ca_bundle=str(cert))):
        assert ca.verify_mode is ssl.CERT_REQUIRED
        assert ca.check_hostname


@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1],
                         ids=["tls1.0", "tls1.1"])
@pytest.mark.parametrize("name", CONTEXT_NAMES)
def test_contexts_refuse_old_servers(tmp_path: Path, name: str, version: ssl.TLSVersion) -> None:
    cert, key, der = _cert(tmp_path)
    with _server(cert, key, version) as port:
        legacy = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        legacy.check_hostname = False
        legacy.verify_mode = ssl.CERT_NONE
        try:
            legacy.set_ciphers("DEFAULT:@SECLEVEL=0")
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                legacy.minimum_version = ssl.TLSVersion.TLSv1
            assert _handshake(legacy, port) == version.name.replace("_", ".")
        except (ssl.SSLError, ValueError, AssertionError) as exc:
            pytest.skip(f"this OpenSSL cannot negotiate {version.name} at all: {exc}")

        with pytest.raises(ssl.SSLError):
            _handshake(_contexts(cert, der)[name](), port)


@pytest.mark.parametrize("name", CONTEXT_NAMES)
def test_contexts_reach_a_tls12_server(tmp_path: Path, name: str) -> None:
    cert, key, der = _cert(tmp_path)
    with _server(cert, key, ssl.TLSVersion.TLSv1_2) as port:
        assert _handshake(_contexts(cert, der)[name](), port) == "TLSv1.2"


def test_fetch_peer_cert_refuses_tls11_and_reads_tls12(tmp_path: Path) -> None:
    cert, key, der = _cert(tmp_path)
    with _server(cert, key, ssl.TLSVersion.TLSv1_2) as port:
        assert fetch_peer_cert("127.0.0.1", port, timeout=5).spki_sha256 == spki_sha256(der)
    with _server(cert, key, ssl.TLSVersion.TLSv1_1) as port, pytest.raises(ssl.SSLError):
        fetch_peer_cert("127.0.0.1", port, timeout=5)



class _PermissiveSsl:
    """Stands in for the ssl module inside scalar.transport.tls: contexts start at TLS 1.0."""

    def __init__(self) -> None:
        self.made: list[ssl.SSLContext] = []

    def __getattr__(self, name: str) -> object:
        return getattr(ssl, name)

    def _lower(self, ctx: ssl.SSLContext) -> ssl.SSLContext:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.TLSv1
        self.made.append(ctx)
        return ctx

    def SSLContext(self, *args: Any, **kwargs: Any) -> ssl.SSLContext:
        return self._lower(ssl.SSLContext(*args, **kwargs))

    def create_default_context(self, *args: Any, **kwargs: Any) -> ssl.SSLContext:
        return self._lower(ssl.create_default_context(*args, **kwargs))


@pytest.mark.parametrize("name", CONTEXT_NAMES)
def test_floor_does_not_rely_on_interpreter_defaults(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str,
) -> None:
    # Python 3.10+ already defaults client contexts to TLS 1.2. Simulate a build whose default
    # is lower, so the test fails if the explicit floor is ever removed.
    permissive = _PermissiveSsl()
    monkeypatch.setattr(tls, "ssl", permissive)
    cert, _key, der = _cert(tmp_path)
    ctx = _contexts(cert, der)[name]()
    assert permissive.made == [ctx]
    assert ctx.minimum_version is ssl.TLSVersion.TLSv1_2
