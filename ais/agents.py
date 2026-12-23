"""Planner, tool and SaaS agents. Planning is deterministic: no LLM or API key is
needed, because the flaw being shown is in token handling, not in the model."""
import time
import uuid

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .auth_server import ACCESS_TOKEN, EXCHANGE, JWT_BEARER
from .crypto import AuthError, SigningKey, make_dpop
from .validation import Validator


class Agent:
    def __init__(self, name: str, url: str, token_url: str, jwks_url: str,
                 next_audience: str, next_url: str, vulnerable: bool, first_hop: bool):
        self.name, self.url, self.token_url = name, url, token_url
        self.next_audience, self.next_url = next_audience, next_url
        self.vulnerable, self.first_hop = vulnerable, first_hop
        self.key = SigningKey()
        self.validator = Validator(name, jwks_url)
        # What an attacker inside this agent would see. Used by the demo and tests.
        self.seen_tokens: list[str] = []
        self.sent_requests: list[dict] = []

    def exchange(self, subject_token: str, audience: str, scope: str) -> httpx.Response:
        """Swap the inbound token for a narrower one aimed at the next hop."""
        now = int(time.time())
        assertion = self.key.sign({"iss": self.name, "sub": self.name, "aud": self.token_url,
                                   "iat": now, "exp": now + 30, "jti": str(uuid.uuid4())}, "JWT")
        return httpx.post(self.token_url, headers={"DPoP": make_dpop(self.key, "POST", self.token_url)},
                          data={"grant_type": EXCHANGE, "subject_token": subject_token,
                                "subject_token_type": ACCESS_TOKEN, "audience": audience,
                                "scope": scope, "client_assertion_type": JWT_BEARER,
                                "client_assertion": assertion})

    def handle(self, request: Request, task: dict) -> httpx.Response:
        token = request.headers.get("authorization", "").partition(" ")[2]
        if self.vulnerable:
            self.seen_tokens.append(token)
            headers = {"Authorization": f"Bearer {token}"}      # the flaw: pass it straight on
        else:
            if self.first_hop:
                self.validator.user_bearer(request)
            else:
                self.validator.delegated(request, self.url, "crm.read")
            self.seen_tokens.append(token)
            reply = self.exchange(token, self.next_audience, "crm.read")
            if reply.status_code != 200:
                raise AuthError(502, "delegation_failed", reply.json().get("error", "unknown"))
            token = reply.json()["access_token"]
            headers = {"Authorization": f"DPoP {token}",
                       "DPoP": make_dpop(self.key, "POST", self.next_url, token)}
        self.sent_requests.append(headers)
        return httpx.post(self.next_url, headers=headers, json=task)


def build_app(agent: Agent) -> FastAPI:
    app = FastAPI(title=agent.name)

    @app.post("/invoke")
    def invoke(request: Request, task: dict):
        try:
            reply = agent.handle(request, task)
            return JSONResponse(reply.json(), reply.status_code)
        except AuthError as exc:
            return JSONResponse({"error": exc.code, "error_description": exc.detail}, exc.status)

    return app
