import datetime as dt
import time

import pytest

from fastjwt_kit import (
    InvalidClaimsError,
    InvalidTokenError,
    TokenExpiredError,
    create_access_token,
    create_refresh_token,
    create_token,
    verify_token,
)

SECRET = "test-secret"


@pytest.fixture(scope="module")
def rsa_key_pair():
    cryptography = pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric import rsa
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()


def test_create_and_verify_round_trip():
    token = create_token("user-1", SECRET, expires_in=dt.timedelta(minutes=5))
    claims = verify_token(token, SECRET)
    assert claims["sub"] == "user-1"


def test_access_token_has_type_claim():
    token = create_access_token("user-1", SECRET)
    claims = verify_token(token, SECRET)
    assert claims["type"] == "access"


def test_refresh_token_has_longer_default_expiry():
    token = create_refresh_token("user-1", SECRET)
    claims = verify_token(token, SECRET)
    assert claims["type"] == "refresh"
    # refresh exp should be further out than a default access token's
    access_claims = verify_token(create_access_token("user-1", SECRET), SECRET)
    assert claims["exp"] > access_claims["exp"]


def test_expired_token_raises_token_expired_error():
    token = create_token("user-1", SECRET, expires_in=dt.timedelta(seconds=1))
    time.sleep(2)
    with pytest.raises(TokenExpiredError):
        verify_token(token, SECRET)


def test_tampered_token_raises_invalid_token_error():
    token = create_token("user-1", SECRET, expires_in=dt.timedelta(minutes=5))
    tampered = token[:-1] + ("a" if token[-1] != "a" else "b")
    with pytest.raises(InvalidTokenError):
        verify_token(tampered, SECRET)


def test_wrong_secret_raises_invalid_token_error():
    token = create_token("user-1", SECRET, expires_in=dt.timedelta(minutes=5))
    with pytest.raises(InvalidTokenError):
        verify_token(token, "wrong-secret")


def test_audience_mismatch_raises_invalid_claims_error():
    token = create_token(
        "user-1", SECRET, expires_in=dt.timedelta(minutes=5), audience="app-a"
    )
    with pytest.raises(InvalidClaimsError):
        verify_token(token, SECRET, audience="app-b")


def test_issuer_mismatch_raises_invalid_claims_error():
    token = create_token(
        "user-1", SECRET, expires_in=dt.timedelta(minutes=5), issuer="service-a"
    )
    with pytest.raises(InvalidClaimsError):
        verify_token(token, SECRET, issuer="service-b")


def test_matching_issuer_and_audience_passes():
    token = create_token(
        "user-1",
        SECRET,
        expires_in=dt.timedelta(minutes=5),
        issuer="service-a",
        audience="app-a",
    )
    claims = verify_token(token, SECRET, issuer="service-a", audience="app-a")
    assert claims["sub"] == "user-1"


def test_extra_claims_are_embedded():
    token = create_token(
        "user-1",
        SECRET,
        expires_in=dt.timedelta(minutes=5),
        extra_claims={"role": "admin"},
    )
    claims = verify_token(token, SECRET)
    assert claims["role"] == "admin"


def test_token_without_iss_but_issuer_required_raises_invalid_claims_error():
    token = create_token("user-1", SECRET, expires_in=dt.timedelta(minutes=5))
    with pytest.raises(InvalidClaimsError):
        verify_token(token, SECRET, issuer="expected-issuer")


def test_algorithm_mismatch_raises_invalid_token_error():
    token = create_token("user-1", SECRET, expires_in=dt.timedelta(minutes=5))
    with pytest.raises(InvalidTokenError):
        verify_token(token, SECRET, algorithm="RS256")


def test_rs256_round_trip(rsa_key_pair):
    private_key, public_key = rsa_key_pair
    token = create_token("user-1", private_key, expires_in=dt.timedelta(minutes=5), algorithm="RS256")
    claims = verify_token(token, public_key, algorithm="RS256")
    assert claims["sub"] == "user-1"


def test_rs256_wrong_public_key_raises_invalid_token_error(rsa_key_pair):
    from cryptography.hazmat.primitives.asymmetric import rsa
    private_key, _ = rsa_key_pair
    other_public_key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    token = create_token("user-1", private_key, expires_in=dt.timedelta(minutes=5), algorithm="RS256")
    with pytest.raises(InvalidTokenError):
        verify_token(token, other_public_key, algorithm="RS256")