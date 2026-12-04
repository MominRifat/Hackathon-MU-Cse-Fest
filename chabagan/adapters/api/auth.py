"""Operator identity for the HTTP adapter (optional, off unless configured).

Without configuration the API is in demo mode: the caller states an actor and a
role in the request body and is believed (the statement asks for role switching,
not identity management). That is not access control: any client can claim any
role. CHABAGAN_DEMO_LOCAL_ONLY=1 narrows it to callers on this machine (loopback);
a request from any other address is then refused with 401.

With CHABAGAN_OPERATOR_TOKENS set, identity comes from a bearer token instead:

    CHABAGAN_OPERATOR_TOKENS=<token>=nadia.rahman:sre-oncall,<token>=imran.k:incident-commander

Then every request must carry `Authorization: Bearer <token>`, reads included: incident
history and evidence are not public. Only the console page, the API description, the
health and readiness probes, the metrics scrape and /identity answer without one.
The actor and role bound to that token are written into the request body before
the endpoint sees it, so the role-based checks in the core run on an identity the
caller could not choose. A body that claims a different actor or role is refused
rather than silently corrected, so the attempt is visible to the caller and in
the request metrics.

Tokens are shared secrets from the environment. This is not single sign-on; a
deployment with an identity provider would replace `OperatorAuth.identify`.
"""
from __future__ import annotations

import hmac
import json
import os
from typing import Any, Optional

ENV = "CHABAGAN_OPERATOR_TOKENS"
LOCAL_ONLY_ENV = "CHABAGAN_DEMO_LOCAL_ONLY"
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
# Answer without credentials: the page that asks for the token, probes, the scrape, and who-am-I. No incident data.
PUBLIC = ("/", "/health", "/ready", "/metrics", "/identity", "/docs", "/redoc", "/openapi.json", "/favicon.ico")
LOOPBACK = ("127.0.0.1", "::1", "::ffff:127.0.0.1", "localhost")
MAX_BODY = 1_000_000  # bytes; a decision body is a few hundred


def parse_operators(raw: str) -> dict[str, tuple[str, str]]:
    """'token=actor:role,token=actor:role' -> {token: (actor, role)}. Malformed entries are an error:
    a typo must not quietly leave the API open."""
    out: dict[str, tuple[str, str]] = {}
    for entry in (e.strip() for e in raw.split(",")):
        if not entry:
            continue
        token, sep, ident = entry.partition("=")
        actor, sep2, role = ident.partition(":")
        token, actor, role = token.strip(), actor.strip(), role.strip()
        if not (sep and sep2 and token and actor and role):
            raise ValueError(f"{ENV}: each entry must be token=actor:role")
        if len(token) < 16:
            raise ValueError(f"{ENV}: a token must be at least 16 characters")
        out[token] = (actor, role)
    return out


def operators_from_env() -> dict[str, tuple[str, str]]:
    return parse_operators(os.environ.get(ENV, ""))


def local_only_from_env() -> bool:
    return os.environ.get(LOCAL_ONLY_ENV, "").strip().lower() in ("1", "true", "yes")


def _error(status: int, code: str, message: str, detail: str) -> tuple[int, bytes]:
    return status, json.dumps({"error": code, "message": message, "detail": detail}).encode()


class OperatorAuth:
    """ASGI middleware. With no operators configured it does nothing, unless demo mode is set to local only."""

    def __init__(self, app: Any, operators: Optional[dict[str, tuple[str, str]]] = None,
                 local_only: bool = False):
        self.app = app
        self.operators = operators or {}
        self.local_only = local_only

    def identify(self, authorization: str) -> Optional[tuple[str, str]]:
        scheme, _, presented = authorization.partition(" ")
        if scheme.lower() != "bearer" or not presented.strip():
            return None
        presented = presented.strip()
        found = None
        for token, ident in self.operators.items():  # compare against every token: no early exit to time
            if hmac.compare_digest(token.encode(), presented.encode()):
                found = ident
        return found

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        safe = scope["method"] in SAFE_METHODS
        if safe and scope.get("path") in PUBLIC:
            return await self.app(scope, receive, send)
        if not self.operators:
            caller = (scope.get("client") or ("", 0))[0]
            if not self.local_only or caller in LOOPBACK:
                return await self.app(scope, receive, send)
            return await self._refuse(send, *_error(
                401, "UNAUTHENTICATED", "no operator tokens are configured, and this instance accepts an unverified "
                "actor and role only from the machine it runs on",
                f"set {ENV} and send 'Authorization: Bearer <token>'; nothing was read or changed"))

        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        ident = self.identify(headers.get("authorization", ""))
        if ident is None:
            return await self._refuse(send, *_error(
                401, "UNAUTHENTICATED", "this request carries no valid operator token",
                "send 'Authorization: Bearer <token>'; the role comes from the token, not from the request body"))
        if safe:
            return await self.app(scope, receive, send)
        actor, role = ident

        body = b""
        while True:
            message = await receive()
            if message["type"] != "http.request":
                return  # client went away before sending the body
            body += message.get("body", b"")
            if len(body) > MAX_BODY:
                return await self._refuse(send, *_error(413, "INVALID_INPUT", "request body too large",
                                                        "send a smaller body"))
            if not message.get("more_body"):
                break

        try:
            data = json.loads(body) if body.strip() else {}
        except ValueError:
            data = None  # not JSON: leave it to the endpoint's own validation
        if isinstance(data, dict):
            for field, real in (("actor", actor), ("role", role)):
                claimed = data.get(field)
                if claimed is not None and claimed != real:
                    return await self._refuse(send, *_error(
                        403, "FORBIDDEN", f"the request claims {field} '{claimed}' but the token belongs to "
                        f"'{actor}' with role '{role}'",
                        f"omit '{field}' or send the identity bound to your token; nothing was changed"))
            data["actor"], data["role"] = actor, role
            body = json.dumps(data).encode()
            replaced = (b"content-length", b"content-type")
            kept = [(k, v) for k, v in scope.get("headers", []) if k.lower() not in replaced]
            scope = {**scope, "headers": [*kept, (b"content-type", b"application/json"),
                                          (b"content-length", str(len(body)).encode())]}

        sent = False

        async def replay() -> dict:
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, replay, send)

    @staticmethod
    async def _refuse(send: Any, status: int, body: bytes) -> None:
        headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
        if status == 401:
            headers.append((b"www-authenticate", b"Bearer"))
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})
