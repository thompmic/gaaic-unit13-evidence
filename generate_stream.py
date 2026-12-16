"""Produce the labelled event stream by running the five services for real.

Three requests:
  1. a normal checkout            -> five hops, one corr_id   (benign)
  2. a human deleting their order -> benign LOOK-ALIKE: the action matches, the actor does not
  3. svc-reporting deleting an order -> TRUE POSITIVE: both conditions match

The stream is the services' own output. It is not hand-written, which matters: a
detection tested against a stream somebody typed is tested against their assumptions.
"""
import os, shutil
from svc import log
from svc.services import gateway

OUT = os.path.join("detection", "stream.jsonl")
log.SINK = OUT
if os.path.exists(OUT):
    os.remove(OUT)
os.makedirs("detection", exist_ok=True)

# 1 - benign: a customer checks out. Five hops, one story.
c1 = gateway(None, "user:8f2c1a", "10432", action="orders.create")

# 2 - benign LOOK-ALIKE: a human deletes their own order.
#     action == orders.delete, but actor is a person, so the rule must NOT fire.
c2 = gateway({"x-corr-id": "b2b2b2"}, "user:8f2c1a", "10432", action="orders.delete")

# 3 - TRUE POSITIVE: a service account deletes an order.
#     Nothing in the product calls for this. Both conditions match.
c3 = gateway({"x-corr-id": "a1a1a1"}, "svc-reporting", "10433", action="orders.delete")

print(f"checkout corr_id={c1}  human-delete corr_id={c2}  service-delete corr_id={c3}")
print(f"wrote {OUT}: {sum(1 for _ in open(OUT))} events")
