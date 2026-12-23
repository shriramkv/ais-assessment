"""Mock third-party CRM. All records are invented."""
import hashlib
import json
import threading
import time

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from . import policy
from .crypto import AuthError
from .validation import Validator, actor_chain

ACCOUNTS = {
    "acme": {"name": "Acme Test Ltd", "tier": "gold", "contact": "contact1@example.com"},
    "globex": {"name": "Globex Test Ltd", "tier": "silver", "contact": "contact2@example.com"},
    "initech": {"name": "Initech Test Ltd", "tier": "bronze", "contact": "contact3@example.com"},
}


class AuditLog:
    """Each entry includes the hash of the one before, so an edit breaks the chain."""

    def __init__(self):
        self.entries: list[dict] = []
        self._lock = threading.Lock()

    @staticmethod
    def _digest(entry: dict) -> str:
        body = {k: v for k, v in entry.items() if k != "hash"}
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()

    def write(self, action: str, decision: str, claims: dict | None) -> None:
        claims = claims or {}
        with self._lock:
            entry = {"time": round(time.time(), 3), "resource": policy.CRM_API, "action": action,
                     "decision": decision, "subject": claims.get("sub"),
                     "actor_chain": actor_chain(claims), "correlation_id": claims.get("txn"),
                     "prev": self.entries[-1]["hash"] if self.entries else "0" * 64}
            entry["hash"] = self._digest(entry)
            self.entries.append(entry)

    def intact(self) -> bool:
        prev = "0" * 64
        for entry in self.entries:
            if entry["prev"] != prev or entry["hash"] != self._digest(entry):
                return False
            prev = entry["hash"]
        return True


class CrmApi:
    def __init__(self, url: str, jwks_url: str, vulnerable: bool):
        self.url, self.vulnerable = url, vulnerable
        self.validator = Validator(policy.CRM_API, jwks_url)
        self.audit = AuditLog()

    def authorize(self, request: Request, path: str, scope: str) -> dict:
        try:
            if self.vulnerable:
                claims = self.validator.vulnerable(request, scope)
            else:
                claims = self.validator.delegated(request, self.url + path, scope)
        except AuthError as exc:
            self.audit.write(path, f"deny:{exc.code}", None)
            raise
        self.audit.write(path, "allow", claims)
        return claims


def build_app(api: CrmApi) -> FastAPI:
    app = FastAPI(title="Mock SaaS CRM")

    @app.exception_handler(AuthError)
    async def on_auth_error(_: Request, exc: AuthError):
        headers = {"WWW-Authenticate": f'DPoP error="{exc.code}"'} if exc.status == 401 else None
        return JSONResponse({"error": exc.code, "error_description": exc.detail}, exc.status, headers)

    @app.post("/accounts/read")
    def read(request: Request, task: dict):
        api.authorize(request, "/accounts/read", "crm.read")
        record = ACCOUNTS.get(str(task.get("account_id")))
        return record or JSONResponse({"error": "not_found"}, 404)

    @app.post("/accounts/export")
    def export(request: Request):
        api.authorize(request, "/accounts/export", "crm.export")
        return {"exported": list(ACCOUNTS.values())}

    return app
