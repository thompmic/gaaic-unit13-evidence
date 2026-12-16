"""Structured security-event logging for the advising/orders stack.

Implements logging-standard.md: the eight required fields, redaction at source, and
correlation-id propagation. Every service in svc/ emits through audit() and nothing else.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import hashlib
import datetime
from typing import Any

# The sink. Append-only by contract (see custody-note.md); the application identity has
# append permission and nothing else.
SINK = os.environ.get("AUDIT_SINK", os.path.join("evidence", "audit.log"))

RESULTS = {"allow", "deny", "success", "failure", "error"}

# A closed action vocabulary. An open one drifts, and a detection written against
# "orders.delete" silently stops matching when someone writes "order.deleted".
ACTIONS = {
    "auth.login", "auth.token.issue", "auth.denied",
    "orders.read", "orders.create", "orders.delete",
    "payment.capture", "payment.refund",
    "db.query", "db.delete",
    "gateway.request",
}

# ---------------------------------------------------------------------------
# Correlation
# ---------------------------------------------------------------------------

def new_id() -> str:
    """A fresh correlation id. Short enough to grep by hand during an incident."""
    return secrets.token_hex(3)


def corr_id_from(headers: dict[str, str] | None) -> str:
    """Generate at the edge if absent; accept an inbound one if present.

    An inbound id is a join key only. It is never treated as identity or as an
    authorisation input - an attacker can set it to collide with someone else's trace.
    """
    if headers:
        for k, v in headers.items():
            if k.lower() == "x-corr-id" and v:
                return re.sub(r"[^A-Za-z0-9_-]", "", v)[:64]
    return new_id()


def propagate(corr_id: str, headers: dict[str, str] | None = None) -> dict[str, str]:
    """Headers for an outbound call. Every hop carries the id forward."""
    out = dict(headers or {})
    out["x-corr-id"] = corr_id
    return out


# ---------------------------------------------------------------------------
# Redaction - at source, before the event is emitted
# ---------------------------------------------------------------------------

_SECRET_KEYS = re.compile(
    r"(password|passwd|secret|token|api[_-]?key|authorization|bearer|cvv|pan|card)",
    re.I,
)
_PAN = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b")


def pseudonym(value: str) -> str:
    """Stable pseudonym for personal data, so sessions correlate without storing the data."""
    return "user:" + hashlib.sha256(value.encode()).hexdigest()[:6]


def redact(value: Any, key: str = "") -> Any:
    """Drop secrets, tokenize personal data. Applied to every extra field."""
    if _SECRET_KEYS.search(key):
        return "[DROPPED]"
    if isinstance(value, dict):
        return {k: redact(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v, key) for v in value]
    if isinstance(value, str):
        if _SECRET_KEYS.search(value[:24]):
            return "[DROPPED]"
        if _PAN.search(value):
            return "[DROPPED:card]"
        if _EMAIL.search(value):
            return _EMAIL.sub(lambda m: pseudonym(m.group(0)), value)
    return value


# ---------------------------------------------------------------------------
# Emit
# ---------------------------------------------------------------------------

def audit(action: str, *, corr_id: str, actor: str, src_ip: str, target: str,
          result: str, auth_kid: str = "-", **extra: Any) -> dict:
    """Emit one security event. All eight required fields or it raises.

    Raising rather than warning is deliberate: a security event that silently drops a
    required field produces a log that looks complete and cannot answer the five
    questions. Better to fail the call in test than to ship a log with holes.
    """
    if action not in ACTIONS:
        raise ValueError(f"action {action!r} is not in the closed vocabulary")
    if result not in RESULTS:
        raise ValueError(f"result {result!r} must be one of {sorted(RESULTS)}")
    if not all([corr_id, actor, src_ip, target]):
        raise ValueError("corr_id, actor, src_ip and target are all required")

    event = {
        "ts": datetime.datetime.now(datetime.timezone.utc)
                .strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "corr_id": corr_id,
        "actor": actor,
        "action": action,
        "src_ip": src_ip,
        "target": target,
        "result": result,
        "auth_kid": auth_kid,
    }
    for k, v in extra.items():
        event[k] = redact(v, k)

    os.makedirs(os.path.dirname(SINK) or ".", exist_ok=True)
    with open(SINK, "a", encoding="utf-8") as fh:   # append only
        fh.write(json.dumps(event, separators=(",", ":")) + "\n")
    return event
