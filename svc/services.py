"""The five hops: gateway -> auth -> orders -> payments -> database.

Each hop logs with the same corr_id and forwards it on the outbound call, so one user
action reads as one story. The hops are in-process functions rather than five containers
because what Station 02 is testing is id propagation and field discipline, not transport.
"""
from __future__ import annotations

from . import log
from .log import audit, corr_id_from, propagate

EDGE_IP = "203.0.113.44"          # the client address as seen at the edge
KID = "kid-2026-12-a"             # key id of the credential authorising the call


def database(headers, actor, src_ip, target, verb="db.query"):
    corr = corr_id_from(headers)
    audit(verb, corr_id=corr, actor=actor, src_ip=src_ip, target=target,
          result="success", auth_kid=KID, hop="database")
    return {"ok": True}


def payments(headers, actor, src_ip, order_id, amount):
    corr = corr_id_from(headers)
    audit("payment.capture", corr_id=corr, actor=actor, src_ip=src_ip,
          target=f"order:{order_id}", result="success", auth_kid=KID,
          hop="payments", amount=amount)
    database(propagate(corr, headers), actor, src_ip, f"payment:{order_id}")
    return {"captured": amount}


def orders(headers, actor, src_ip, order_id, action="orders.create"):
    corr = corr_id_from(headers)
    audit(action, corr_id=corr, actor=actor, src_ip=src_ip,
          target=f"order:{order_id}", result="success", auth_kid=KID, hop="orders")
    if action == "orders.create":
        payments(propagate(corr, headers), actor, src_ip, order_id, amount="42.00")
    else:
        database(propagate(corr, headers), actor, src_ip,
                 f"order:{order_id}", verb="db.delete")
    return {"order": order_id}


def auth(headers, actor, src_ip, credential=None):
    """Authenticate. `credential` is passed deliberately to prove it never reaches the sink."""
    corr = corr_id_from(headers)
    audit("auth.token.issue", corr_id=corr, actor=actor, src_ip=src_ip,
          target=f"session:{corr}", result="allow", auth_kid=KID, hop="auth",
          # both of these are redacted at source by log.redact
          password=credential, authorization=f"Bearer {credential}")
    return {"actor": actor}


def gateway(headers, actor, order_id, action="orders.create", src_ip=EDGE_IP):
    """The edge. Generates corr_id when the request does not carry one."""
    corr = corr_id_from(headers)
    audit("gateway.request", corr_id=corr, actor=actor, src_ip=src_ip,
          target=f"/{action.split('.')[0]}", result="allow", auth_kid=KID, hop="gateway")
    h = propagate(corr, headers)
    auth(h, actor, src_ip, credential="hunter2-not-a-real-password")
    orders(h, actor, src_ip, order_id, action=action)
    return corr
