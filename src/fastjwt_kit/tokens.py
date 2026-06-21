"""Core JWT creation and verification utilities.

Thin wrapper around PyJWT that handles the boilerplate most projects
rewrite by hand: expiry defaults, issuer/audience validation, and typed
exceptions that do not leak PyJWT internals.

Typical usage::

    from fastjwt_kit import create_access_token, verify_token

    token = create_access_token(subject="user-123", secret="s3cr3t")
    claims = verify_token(token, secret="s3cr3t")
"""
from __future__ import annotations

import datetime as dt
from typing import Any, Optional

import jwt

from .exceptions import (
    InvalidClaimsError,
    InvalidTokenError,
    TokenExpiredError,
)

DEFAULT_ALGORITHM = "HS256"
DEFAULT_ACCESS_TOKEN_EXPIRE_MINUTES = 15
DEFAULT_REFRESH_TOKEN_EXPIRE_DAYS = 7


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def create_token(
    subject: str,
    secret: str,
    *,
    expires_in: dt.timedelta,
    algorithm: str = DEFAULT_ALGORITHM,
    issuer: Optional[str] = None,
    audience: Optional[str] = None,
    extra_claims: Optional[dict[str, Any]] = None,
) -> str:
    """Create a signed JWT.

    Args:
        subject: Value of the ``sub`` claim, typically a user ID or email.
        secret: Signing secret for HS256, or a private key object/PEM bytes
            for asymmetric algorithms such as RS256 or ES256.
        expires_in: How long until the token expires. Always required; use
            ``create_access_token`` or ``create_refresh_token`` for built-in
            defaults.
        algorithm: Signing algorithm. Defaults to ``"HS256"``. Must match
            the ``algorithm`` passed to ``verify_token``.
        issuer: Value of the ``iss`` claim. If omitted, the claim is not
            included.
        audience: Value of the ``aud`` claim. If omitted, the claim is not
            included.
        extra_claims: Additional key/value pairs to merge into the payload,
            for example ``{"role": "admin", "org": "acme"}``.

    Returns:
        Encoded JWT string.
    """
    now = _now()
    payload: dict[str, Any] = {
        "sub": subject,
        "iat": now,
        "exp": now + expires_in,
    }
    if issuer:
        payload["iss"] = issuer
    if audience:
        payload["aud"] = audience
    if extra_claims:
        payload.update(extra_claims)

    return jwt.encode(payload, secret, algorithm=algorithm)


def create_access_token(
    subject: str,
    secret: str,
    *,
    expires_in: dt.timedelta = dt.timedelta(minutes=DEFAULT_ACCESS_TOKEN_EXPIRE_MINUTES),
    algorithm: str = DEFAULT_ALGORITHM,
    issuer: Optional[str] = None,
    audience: Optional[str] = None,
    extra_claims: Optional[dict[str, Any]] = None,
) -> str:
    """Create a short-lived access token.

    Wraps ``create_token`` with a 15-minute default expiry and injects
    ``{"type": "access"}`` into the payload so callers can distinguish
    access tokens from refresh tokens after decoding.

    Args:
        subject: Value of the ``sub`` claim, typically a user ID.
        secret: Signing secret or private key. See ``create_token``.
        expires_in: Token lifetime. Defaults to 15 minutes.
        algorithm: Signing algorithm. Defaults to ``"HS256"``.
        issuer: Optional ``iss`` claim value.
        audience: Optional ``aud`` claim value.
        extra_claims: Additional payload claims. The ``type`` key is
            reserved and will be overwritten.

    Returns:
        Encoded JWT string.
    """
    claims = dict(extra_claims or {})
    claims["type"] = "access"
    return create_token(
        subject,
        secret,
        expires_in=expires_in,
        algorithm=algorithm,
        issuer=issuer,
        audience=audience,
        extra_claims=claims,
    )


def create_refresh_token(
    subject: str,
    secret: str,
    *,
    expires_in: dt.timedelta = dt.timedelta(days=DEFAULT_REFRESH_TOKEN_EXPIRE_DAYS),
    algorithm: str = DEFAULT_ALGORITHM,
    issuer: Optional[str] = None,
    audience: Optional[str] = None,
    extra_claims: Optional[dict[str, Any]] = None,
) -> str:
    """Create a long-lived refresh token.

    Wraps ``create_token`` with a 7-day default expiry and injects
    ``{"type": "refresh"}`` into the payload so callers can distinguish
    refresh tokens from access tokens after decoding.

    Args:
        subject: Value of the ``sub`` claim, typically a user ID.
        secret: Signing secret or private key. See ``create_token``.
        expires_in: Token lifetime. Defaults to 7 days.
        algorithm: Signing algorithm. Defaults to ``"HS256"``.
        issuer: Optional ``iss`` claim value.
        audience: Optional ``aud`` claim value.
        extra_claims: Additional payload claims. The ``type`` key is
            reserved and will be overwritten.

    Returns:
        Encoded JWT string.
    """
    claims = dict(extra_claims or {})
    claims["type"] = "refresh"
    return create_token(
        subject,
        secret,
        expires_in=expires_in,
        algorithm=algorithm,
        issuer=issuer,
        audience=audience,
        extra_claims=claims,
    )


def verify_token(
    token: str,
    secret: str,
    *,
    algorithm: str = DEFAULT_ALGORITHM,
    issuer: Optional[str] = None,
    audience: Optional[str] = None,
) -> dict[str, Any]:
    """Verify and decode a JWT, raising typed exceptions on failure.

    Validates the signature, expiry, and optionally the issuer and audience.
    All PyJWT exceptions are translated into ``fastjwt_kit`` exceptions so
    callers never need to import from ``jwt`` directly.

    Args:
        token: The encoded JWT string to verify.
        secret: Signing secret for HS256, or the public key object/PEM bytes
            for asymmetric algorithms such as RS256 or ES256.
        algorithm: Expected signing algorithm. Must match the algorithm used
            when the token was created. Defaults to ``"HS256"``. Passing a
            mismatched algorithm raises ``InvalidTokenError``.
        issuer: If provided, the token's ``iss`` claim must be present and
            match this value exactly. A missing ``iss`` claim also raises
            ``InvalidClaimsError``.
        audience: If provided, the token's ``aud`` claim must be present and
            match this value exactly. If omitted, audience verification is
            skipped entirely.

    Returns:
        Decoded claims as a ``dict[str, Any]``.

    Raises:
        TokenExpiredError: The token's ``exp`` claim has passed.
        InvalidClaimsError: The ``iss`` or ``aud`` claim is missing or does
            not match the expected value.
        InvalidTokenError: The token is malformed, the signature is invalid,
            or the algorithm does not match.
    """
    try:
        options: dict[str, Any] = {}
        kwargs: dict[str, Any] = {}
        if audience is not None:
            kwargs["audience"] = audience
        else:
            options["verify_aud"] = False

        if issuer is not None:
            kwargs["issuer"] = issuer

        claims = jwt.decode(
            token,
            secret,
            algorithms=[algorithm],
            options=options,
            **kwargs,
        )
    except jwt.ExpiredSignatureError as exc:
        raise TokenExpiredError("Token has expired") from exc
    except (jwt.InvalidAudienceError, jwt.InvalidIssuerError, jwt.MissingRequiredClaimError) as exc:
        raise InvalidClaimsError(str(exc)) from exc
    except jwt.PyJWTError as exc:
        raise InvalidTokenError(f"Invalid token: {exc}") from exc

    return claims