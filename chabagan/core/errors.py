"""Typed domain errors (statement Section 12).

The three 409 conflicts are different failures with different remedies, so
each has its own type and tells the caller which one it hit. The API adapter
maps them to HTTP status codes; the core knows nothing about HTTP.
"""
from __future__ import annotations

from typing import Optional


class DomainError(Exception):
    code = "DOMAIN_ERROR"
    http_status = 500

    def __init__(self, message: str, detail: str = "", state: Optional[str] = None):
        super().__init__(message)
        self.message = message
        self.detail = detail
        self.state = state  # the state the record is left in

    def body(self) -> dict:
        body = {"error": self.code, "message": self.message, "detail": self.detail}
        if self.state:
            body["state"] = self.state
        return body


class InvalidInput(DomainError):
    code, http_status = "INVALID_INPUT", 422


class NotFound(DomainError):
    code, http_status = "NOT_FOUND", 404


class Forbidden(DomainError):
    code, http_status = "FORBIDDEN", 403


class ApprovalRequired(DomainError):
    code, http_status = "APPROVAL_REQUIRED", 409


class InvalidTransition(DomainError):
    code, http_status = "INVALID_TRANSITION", 409


class RecentHumanChange(DomainError):
    code, http_status = "RECENT_HUMAN_CHANGE", 409


class ActionRefused(DomainError):
    """A guard refused outright (self-heal ownership, kill switch...): no approval makes it safe."""

    code, http_status = "ACTION_REFUSED", 409


class ApprovalExpired(DomainError):
    """The approval window closed before the decision, or before the approved action ran. Never auto-approved."""

    code, http_status = "APPROVAL_EXPIRED", 409


class IdempotencyConflict(DomainError):
    """An idempotency key was sent again with a request that differs from the one it is bound to."""

    code, http_status = "IDEMPOTENCY_CONFLICT", 409


class VerificationRequired(DomainError):
    code, http_status = "VERIFICATION_REQUIRED", 409


class DuplicateKey(DomainError):
    """Raised by a store when an idempotency key already exists (a concurrent replay)."""

    code, http_status = "DUPLICATE_KEY", 200


class Unavailable(DomainError):
    """Fail closed: the state store or audit trail cannot be reached (statement 14C)."""

    code, http_status = "UNAVAILABLE", 503


class VerificationPending(DomainError):
    """The hold has not elapsed, or there is not yet enough traffic to judge a recovery. Nothing is
    wrong with the platform: this is the state of the incident, so it is a 409, not a 5xx."""

    code, http_status = "VERIFICATION_PENDING", 409
