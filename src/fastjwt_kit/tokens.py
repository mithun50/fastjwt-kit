"""Core JWT creation and verification utilities.

Thin, opinionated wrapper around PyJWT that handles the boilerplate most
projects rewrite by hand: expiry, claim validation, and friendly errors.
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
        subject: The "sub" claim — usually a user ID.
        secret: Signing secret (or private key for RS256/ES256).
        expires_in: How long until the token expires.
        algorithm: Signing algorithm, defaults to HS256.
        issuer: Optional "iss" claim.
        audience: Optional "aud" claim.
        extra_claims: Any additional claims to embed (e.g. {"role": "admin"}).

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
    """Create a short-lived access token. See create_token for arg details."""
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
    """Create a long-lived refresh token. See create_token for arg details."""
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
    """Verify and decode a JWT, raising fastjwt_kit exceptions on failure.

    Args:
        token: The encoded JWT string.
        secret: Signing secret (or public key for RS256/ES256).
        algorithm: Expected signing algorithm.
        issuer: If set, the token's "iss" claim must match this exactly.
        audience: If set, the token's "aud" claim must match this exactly.

    Returns:
        The decoded claims dict.

    Raises:
        TokenExpiredError: if the token's exp claim has passed.
        InvalidClaimsError: if iss/aud don't match what was expected.
        InvalidTokenError: for any other malformed/invalid token.
    """
    try:
        options = {}
        kwargs: dict[str, Any] = {}
        if audience is not None:
            kwargs["audience"] = audience
        else:
            options["verify_aud"] = False

        claims = jwt.decode(
            token,
            secret,
            algorithms=[algorithm],
            options=options,
            **kwargs,
        )
    except jwt.ExpiredSignatureError as exc:
        raise TokenExpiredError("Token has expired") from exc
    except jwt.InvalidAudienceError as exc:
        raise InvalidClaimsError("Token audience does not match") from exc
    except jwt.InvalidIssuerError as exc:
        raise InvalidClaimsError("Token issuer does not match") from exc
    except jwt.PyJWTError as exc:
        raise InvalidTokenError(f"Invalid token: {exc}") from exc

    if issuer is not None and claims.get("iss") != issuer:
        raise InvalidClaimsError("Token issuer does not match")

    return claims