"""Access token validation used by every receiver. The vulnerable check is kept
beside the fixed one so the difference is easy to review."""
import httpx
import jwt
from fastapi import Request

from . import policy
from .crypto import ALG, AuthError, ReplayCache, verify_dpop


def actor_chain(claims: dict) -> list[str]:
    """Current actor first, original delegate last."""
    chain, act = [], claims.get("act")
    while isinstance(act, dict):
        chain.append(act.get("sub"))
        act = act.get("act")
    return chain


class Validator:
    def __init__(self, audience: str, jwks_url: str):
        self.audience, self.jwks_url = audience, jwks_url
        self.replay = ReplayCache()
        self._jwks = None

    def _key(self, token: str):
        if self._jwks is None:
            self._jwks = jwt.PyJWKSet.from_dict(httpx.get(self.jwks_url).raise_for_status().json())
        return self._jwks[jwt.get_unverified_header(token)["kid"]].key

    def _decode(self, token: str, **checks) -> dict:
        try:
            return jwt.decode(token, self._key(token), algorithms=[ALG], issuer=policy.ISSUER, **checks)
        except (jwt.PyJWTError, KeyError) as exc:
            raise AuthError(401, "invalid_token", str(exc)) from exc

    @staticmethod
    def _credentials(request: Request) -> tuple[str, str]:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if not token:
            raise AuthError(401, "invalid_token", "no access token")
        return scheme.lower(), token

    def vulnerable(self, request: Request, scope: str) -> dict:
        """VULNERABLE ON PURPOSE. Signature, issuer, expiry and scope are all checked,
        but not whether the token was meant for this service or who is presenting it."""
        _, token = self._credentials(request)
        claims = self._decode(token, options={"verify_aud": False})
        self._require_scope(claims, scope)
        return claims

    def user_bearer(self, request: Request) -> dict:
        """First hop: the user's own token, issued to the planner."""
        scheme, token = self._credentials(request)
        if scheme != "bearer":
            raise AuthError(401, "invalid_token", "expected a user bearer token")
        claims = self._decode(token, audience=self.audience)
        if "act" in claims or "cnf" in claims:
            raise AuthError(401, "invalid_token", "delegated token presented as a user token")
        return claims

    def delegated(self, request: Request, url: str, scope: str) -> dict:
        """THE FIX. Audience, sender, actor and scope are each checked."""
        scheme, token = self._credentials(request)
        claims = self._decode(token, audience=self.audience)
        bound_to = (claims.get("cnf") or {}).get("jkt")
        if scheme != "dpop" or not bound_to:
            raise AuthError(401, "invalid_token", "sender-constrained token required")
        if verify_dpop(request.headers.get("dpop"), request.method, url, self.replay, token) != bound_to:
            raise AuthError(401, "invalid_dpop_proof", "presenter does not hold the bound key")

        chain = actor_chain(claims)
        permitted = policy.ALLOWED_ACTORS[self.audience]
        if not chain or len(chain) > policy.MAX_CHAIN_DEPTH or chain[0] not in permitted:
            raise AuthError(403, "actor_unauthorized", "actor may not act for this subject here")
        self._require_scope(claims, scope)
        if scope not in permitted[chain[0]]:
            raise AuthError(403, "actor_unauthorized", "actor may not use this scope")
        return claims

    @staticmethod
    def _require_scope(claims: dict, scope: str) -> None:
        if scope not in claims.get("scope", "").split():
            raise AuthError(403, "insufficient_scope", f"{scope} required")
