"""Custom exceptions for fastjwt_kit.

Wrapping PyJWT's exceptions means callers only ever need to catch
fastjwt_kit exceptions, not reach into the underlying jwt library.
"""


class TokenError(Exception):
    """Base class for all token-related errors."""


class TokenExpiredError(TokenError):
    """Raised when a token's expiry (exp claim) has passed."""


class InvalidTokenError(TokenError):
    """Raised when a token is malformed or its signature is invalid."""


class InvalidClaimsError(TokenError):
    """Raised when required claims (iss, aud, sub) are missing or do not match expected values."""