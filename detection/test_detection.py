"""Replay the labelled stream and assert the rule fires exactly once.

An untested detection is an assumed detection. This asserts three things, and a failure of
any of them is a regression:

  1. the rule fires on the true positive
  2. it fires EXACTLY once - not once per hop of the same request
  3. it does not fire on either labelled benign look-alike

Run: python detection/test_detection.py
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from engine import run, load_rule   # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
RULE = os.path.join(HERE, "orders_delete_by_service.yml")
STREAM = os.path.join(HERE, "stream.jsonl")

TRUE_POSITIVE_CORR = "a1a1a1"   # svc-reporting deleting an order
BENIGN_HUMAN_CORR = "b2b2b2"    # a person deleting an order - action matches, actor does not

failures: list[str] = []


def check(label: str, ok: bool, detail: str = "") -> None:
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}{(' - ' + detail) if detail else ''}")
    if not ok:
        failures.append(label)


print(f"rule:      {os.path.relpath(RULE)}")
print(f"selection: {load_rule(RULE)}")
print(f"stream:    {os.path.relpath(STREAM)}  "
      f"({sum(1 for _ in open(STREAM, encoding='utf-8'))} events)")
print()

hits = run(RULE, STREAM)

check("fires exactly once", len(hits) == 1, f"got {len(hits)}")

if hits:
    h = hits[0]
    check("fires on the true positive",
          h.get("corr_id") == TRUE_POSITIVE_CORR,
          f"corr_id={h.get('corr_id')}")
    check("the matched actor is a service account",
          str(h.get("actor", "")).startswith("svc-"),
          f"actor={h.get('actor')}")
    check("the matched action is the business-level delete",
          h.get("action") == "orders.delete",
          f"action={h.get('action')}")

check("does not fire on a human deleting an order",
      all(x.get("corr_id") != BENIGN_HUMAN_CORR for x in hits))

# The benign look-alikes must actually be present, or the test is vacuous: a stream that
# lost its negatives would pass every assertion above while testing nothing.
events = [json.loads(l) for l in open(STREAM, encoding="utf-8") if l.strip()]
check("the stream still contains the human-delete negative",
      any(e["corr_id"] == BENIGN_HUMAN_CORR and e["action"] == "orders.delete"
          for e in events))
check("the stream still contains a service read/create negative",
      any(str(e["actor"]).startswith("svc-") and e["action"] != "orders.delete"
          for e in events))
check("the stream still contains the db.delete hop of the true positive",
      any(e["corr_id"] == TRUE_POSITIVE_CORR and e["action"] == "db.delete"
          for e in events))

print()
if failures:
    print(f"DETECTION TEST FAILED: {len(failures)} assertion(s): {failures}")
    sys.exit(1)
print("DETECTION TEST PASSED: the rule fires once, on the right event, and on nothing else.")
