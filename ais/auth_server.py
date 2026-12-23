"""Authorization server: user tokens plus RFC 8693 token exchange with DPoP."""
import time
import uuid
from urllib.parse import parse_qsl

import jwt
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from . import policy
from .crypto import ALG, PROOF_MAX_AGE, AuthError, ReplayCache, SigningKey, verify_dpop

EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token"
JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


class AuthServer:
    def __init__(self, url: str):
        self.token_url = f"{url}/token"
        self.key = SigningKey()
        self.agents: dict[str, SigningKey] = {}   # only .jwk and .jkt are used here
        self.disabled: set[str] = set()
        self.replay = ReplayCache()

    def _issue(self, **claims) -> str:
        return self.key.sign({"iss": policy.ISSUER, "iat": int(time.time()),
                              "jti": str(uuid.uuid4()), **claims}, "at+jwt", kid=self.key.jkt)

    def user_token(self) -> str:
        """Stands in for the authorization code flow at the end of a user login."""
        return self._issue(sub=policy.USER, aud=policy.PLANNER, client_id="employee-portal",
                           scope=" ".join(sorted(policy.USER_SCOPES)),
                           exp=int(time.time()) + policy.USER_TOKEN_TTL)

    def _authenticate(self, form: dict) -> str:
        """private_key_jwt client authentication (RFC 7523). No shared secrets."""
        denied = AuthError(401, "invalid_client", "agent authentication failed")
        if form.get("client_assertion_type") != JWT_BEARER:
            raise denied
        try:
            assertion = form.get("client_assertion", "")
            name = jwt.decode(assertion, options={"verify_signature": False}).get("sub")
            if name not in self.agents or name in self.disabled:
                raise denied
            public_key = jwt.PyJWK(self.agents[name].jwk, algorithm=ALG).key
            claims = jwt.decode(assertion, public_key, algorithms=[ALG], audience=self.token_url,
                                issuer=name, options={"require": ["exp", "iat", "jti", "sub"]})
        except jwt.PyJWTError as exc:
            raise denied from exc
        if claims["exp"] - claims["iat"] > PROOF_MAX_AGE or \
                not self.replay.use_once(f"assertion:{name}:{claims['jti']}"):
            raise denied
        return name

    def exchange(self, form: dict, proof: str | None) -> dict:
        agent = self._authenticate(form)
        jkt = verify_dpop(proof, "POST", self.token_url, self.replay)
        if jkt != self.agents[agent].jkt:
            raise AuthError(401, "invalid_dpop_proof", "proof key is not the agent's registered key")
        if form.get("grant_type") != EXCHANGE or form.get("subject_token_type") != ACCESS_TOKEN:
            raise AuthError(400, "invalid_request", "unsupported grant or token type")

        # 1. The subject token must have been issued to the agent presenting it.
        #    This stops an agent exchanging a token it captured from someone else.
        try:
            subject = jwt.decode(form.get("subject_token", ""), self.key.private.public_key(),
                                 algorithms=[ALG], audience=agent, issuer=policy.ISSUER)
        except jwt.PyJWTError as exc:
            raise AuthError(400, "invalid_grant", "subject token was not issued to this agent") from exc

        # 2. The (agent, audience) edge must exist in policy.
        audience = form.get("audience", "")
        ceiling = policy.DELEGATION.get((agent, audience))
        if ceiling is None:
            raise AuthError(400, "invalid_target", f"{agent} may not delegate to {audience}")

        # 3. Scope can only shrink: within the subject token and within policy.
        requested = set(form.get("scope", "").split())
        if not requested or not requested <= (set(subject["scope"].split()) & ceiling):
            raise AuthError(400, "invalid_scope", "requested scope exceeds delegated authority")

        # 4. Record who is acting. The newest actor is outermost, earlier ones nest inside.
        actor = {"iss": policy.ISSUER, "sub": agent, "sub_profile": "ai_agent"}
        if "act" in subject:
            actor["act"] = subject["act"]
        now = int(time.time())
        expires = min(subject["exp"], now + policy.DELEGATED_TOKEN_TTL)
        token = self._issue(
            sub=subject["sub"], aud=audience, client_id=agent, scope=" ".join(sorted(requested)),
            act=actor, cnf={"jkt": jkt}, txn=subject.get("txn", subject["jti"]),
            exp=expires)
        return {"access_token": token, "issued_token_type": ACCESS_TOKEN, "token_type": "DPoP",
                "expires_in": expires - now, "scope": " ".join(sorted(requested))}


def build_app(server: AuthServer) -> FastAPI:
    app = FastAPI(title="AIS demo authorization server")

    @app.get("/jwks")
    def jwks():
        return {"keys": [{**server.key.jwk, "kid": server.key.jkt, "alg": ALG, "use": "sig"}]}

    @app.post("/demo/user-token")
    def demo_user_token():
        """Demo only: replaces an interactive login."""
        return {"access_token": server.user_token(), "token_type": "Bearer"}

    @app.post("/token")
    async def token(request: Request):
        form = dict(parse_qsl((await request.body()).decode("utf-8", "replace")))
        try:
            return JSONResponse(server.exchange(form, request.headers.get("dpop")),
                                headers={"Cache-Control": "no-store"})
        except AuthError as exc:
            return JSONResponse({"error": exc.code, "error_description": exc.detail}, exc.status)

    return app
