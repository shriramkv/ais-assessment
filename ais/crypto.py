"""Keys, JWT signing and DPoP proofs (RFC 9449)."""
import base64
import hashlib
import json
import threading
import time
import uuid

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

ALG = "ES256"
PROOF_MAX_AGE = 60      # seconds a DPoP proof or client assertion stays acceptable
CLOCK_SKEW = 5


class AuthError(Exception):
    def __init__(self, status: int, code: str, detail: str):
        super().__init__(detail)
        self.status, self.code, self.detail = status, code, detail


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def token_hash(token: str) -> str:
    """The DPoP `ath` value: ties a proof to one access token."""
    return b64url(hashlib.sha256(token.encode()).digest())


def thumbprint(jwk: dict) -> str:
    """RFC 7638 thumbprint of an EC public key."""
    canonical = json.dumps({k: jwk[k] for k in ("crv", "kty", "x", "y")},
                           sort_keys=True, separators=(",", ":"))
    return b64url(hashlib.sha256(canonical.encode()).digest())


class SigningKey:
    """An in-memory P-256 key. Nothing is written to disk."""

    def __init__(self):
        self.private = ec.generate_private_key(ec.SECP256R1())
        public = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(self.private.public_key()))
        self.jwk = {k: public[k] for k in ("kty", "crv", "x", "y")}
        self.jkt = thumbprint(self.jwk)

    def sign(self, claims: dict, typ: str, **header) -> str:
        return jwt.encode(claims, self.private, algorithm=ALG, headers={"typ": typ, **header})


class ReplayCache:
    """Remembers each jti until it would have expired anyway."""

    def __init__(self):
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def use_once(self, jti: str) -> bool:
        now = time.time()
        with self._lock:
            self._seen = {k: exp for k, exp in self._seen.items() if exp > now}
            if jti in self._seen:
                return False
            self._seen[jti] = now + PROOF_MAX_AGE + 2 * CLOCK_SKEW
            return True


def make_dpop(key: SigningKey, method: str, url: str, access_token: str | None = None) -> str:
    claims = {"jti": str(uuid.uuid4()), "htm": method, "htu": url, "iat": int(time.time())}
    if access_token:
        claims["ath"] = token_hash(access_token)
    return key.sign(claims, "dpop+jwt", jwk=key.jwk)


def verify_dpop(proof: str | None, method: str, url: str, replay: ReplayCache,
                access_token: str | None = None) -> str:
    """Check a proof and return the thumbprint of the key that signed it."""
    def bad(detail: str) -> AuthError:
        return AuthError(401, "invalid_dpop_proof", detail)

    if not proof:
        raise bad("DPoP proof missing")
    try:
        header = jwt.get_unverified_header(proof)
        jwk = header.get("jwk") or {}
        if header.get("typ") != "dpop+jwt" or header.get("alg") != ALG or "d" in jwk:
            raise bad("unacceptable proof header")
        public_key = jwt.PyJWK(jwk, algorithm=ALG).key
        claims = jwt.decode(proof, public_key, algorithms=[ALG],
                            options={"require": ["jti", "iat", "htm", "htu"], "verify_iat": False})
        jkt = thumbprint(jwk)
    except (jwt.PyJWTError, KeyError, ValueError, TypeError) as exc:
        raise bad("proof does not verify") from exc
    if claims["htm"] != method or claims["htu"] != url:
        raise bad("proof was made for a different request")
    if not isinstance(claims["iat"], (int, float)) or \
            not -CLOCK_SKEW <= time.time() - claims["iat"] <= PROOF_MAX_AGE:
        raise bad("proof is stale")
    if access_token and claims.get("ath") != token_hash(access_token):
        raise bad("proof is not for this access token")
    if not replay.use_once(f"{jkt}:{claims['jti']}"):
        raise bad("proof was already used")
    return jkt
