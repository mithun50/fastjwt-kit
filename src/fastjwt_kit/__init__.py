"""fastjwt-kit: a small, opinionated wrapper around PyJWT.

Provides four functions and four exception classes. Import everything you
need directly from ``fastjwt_kit``::

    from fastjwt_kit import (
        create_token,
        create_access_token,
        create_refresh_token,
        verify_token,
        TokenError,
        TokenExpiredError,
        InvalidTokenError,
        InvalidClaimsError,
    )

    token = create_access_token(subject="user-123", secret="change-me")

    try:
        claims = verify_token(token, secret="change-me")
    except TokenExpiredError:
        ...  # token has expired
    except InvalidTokenError:
        ...  # malformed or tampered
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