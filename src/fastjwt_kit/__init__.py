"""fastjwt-kit: a small, opinionated wrapper around PyJWT.

Usage:

    from fastjwt_kit import create_access_token, verify_token, TokenExpiredError

    token = create_access_token(subject="user-123", secret="change-me")
    claims = verify_token(token, secret="change-me")
"""
from .exceptions import (
    InvalidClaimsError,
    InvalidTokenError,
    TokenError,
    TokenExpiredError,
)
from .tokens import (
    create_access_token,
    create_refresh_token,
    create_token,
    verify_token,
)

__version__ = "0.1.0"

__all__ = [
    "create_token",
    "create_access_token",
    "create_refresh_token",
    "verify_token",
    "TokenError",
    "TokenExpiredError",
    "InvalidTokenError",
    "InvalidClaimsError",
]