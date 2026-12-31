"""Passkey (WebAuthn) ceremonies. User verification is always required: a passkey sign-in
stands in for both the password and the authenticator code."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import webauthn
from webauthn.helpers import options_to_json_dict
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from scalar.web.auth import AuthenticationError, Passkey, User


@dataclass(frozen=True)
class Site:
    rp_id: str
    origin: str


def site(address: str) -> Site | None:
    """Where passkeys work: browsers offer them on HTTPS names and on localhost, never on an
    IP address or a plain HTTP name."""
    parsed = urlsplit(address)
    host = parsed.hostname or ""
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    if not host or (parsed.scheme != "https" and host != "localhost"):
        return None
    return Site(host, f"{parsed.scheme}://{parsed.netloc}")


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def registration_options(where: Site, username: str, user: User) -> tuple[dict[str, Any], bytes]:
    options = webauthn.generate_registration_options(
        rp_id=where.rp_id, rp_name="SCALAR", user_name=username,
        user_id=hashlib.sha256(f"scalar-web-user:{username}".encode()).digest(),
        # Sign-in does not ask for a username, so the key has to store the account itself.
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED),
        exclude_credentials=[PublicKeyCredentialDescriptor(id=unb64(key.id))
                             for key in user.passkeys if key.rp_id == where.rp_id])
    return options_to_json_dict(options), options.challenge


def register(where: Site, credential: dict[str, Any], challenge: bytes, name: str) -> Passkey:
    try:
        verified = webauthn.verify_registration_response(
            credential=credential, expected_challenge=challenge, expected_rp_id=where.rp_id,
            expected_origin=where.origin, require_user_verification=True)
    except (WebAuthnException, ValueError, KeyError, TypeError):
        raise AuthenticationError("the passkey could not be verified") from None
    return Passkey(b64(verified.credential_id), b64(verified.credential_public_key),
                   verified.sign_count, name, datetime.now(UTC).isoformat(), where.rp_id)


def sign_in_options(where: Site) -> tuple[dict[str, Any], bytes]:
    options = webauthn.generate_authentication_options(
        rp_id=where.rp_id, user_verification=UserVerificationRequirement.REQUIRED)
    return options_to_json_dict(options), options.challenge


def verify(where: Site, credential: dict[str, Any], challenge: bytes, key: Passkey,
           sign_count: int) -> int:
    """Check a sign-in and return the authenticator's new signature counter."""
    try:
        return webauthn.verify_authentication_response(
            credential=credential, expected_challenge=challenge, expected_rp_id=where.rp_id,
            expected_origin=where.origin, credential_public_key=unb64(key.public_key),
            credential_current_sign_count=sign_count,
            require_user_verification=True).new_sign_count
    except (WebAuthnException, ValueError, KeyError, TypeError):
        raise AuthenticationError("the passkey could not be verified") from None
