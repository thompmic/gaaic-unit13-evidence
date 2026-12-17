# Investigation timeline — `orders.delete` by `svc-reporting`

**Michael Thompson** · CPS 5981 Software Assurance · Unit 13
**Incident corr_id:** `a1a1a1`
**Reconstructed from:** `detection/stream.jsonl` and the detection run, not from memory

Every claim below points at a hashed artifact in `evidence-packet/`. Where I could not
reconstruct something, that is recorded as a finding rather than smoothed over.

---

## The trigger

The detection `orders-delete-by-service` fired **exactly once** against the event stream:

```
line 12: corr_id=a1a1a1 actor=svc-reporting action=orders.delete
         target=order:10433 result=success
```

Evidence: CI run
[49680986963](https://github.com/thompmic/gaaic-unit13-evidence/actions/runs/49680986963),
green, 13 assertions.

## Detect → scope → contain → verify

| Phase | Wall clock (UTC) | Action or observation | Evidence |
|---|---|---|---|
| — | `2026-12-16T00:04:18.534Z` | `svc-reporting` request enters at the gateway, `src_ip=203.0.113.44`, carrying inbound `x-corr-id: a1a1a1` | `stream.jsonl` line 10 |
| — | `00:04:18.535Z` | Token issued to `svc-reporting` under `auth_kid=kid-2026-12-a` | line 11 |
| **Detect** | `00:04:18.537Z` | **`orders.delete` on `order:10433`, `result=success`** — the detected event | line 12 |
| — | `00:04:18.538Z` | `db.delete` on `order:10433`, `result=success` — the *effect*, one hop down | line 13 |
| **Scope** |  `00:08:21Z` | Pivoted on `corr_id=a1a1a1`: four events, one request, gateway → auth → orders → database. **No second deletion and no other target** in the captured window | CI run 49680533401 |
| **Scope** |  `00:08:21Z` | Compared against `corr_id=b2b2b2` — a human deleting `order:10432` legitimately. Same action, different actor. **Not part of this incident** | `stream.jsonl` lines 6–9 |
| **Contain** |  `00:07:10Z` | Branch ruleset `29637506` created on `main`: `deletion` and `non_fast_forward` blocked, enforcement `active` | `evidence-packet/ruleset.json` |
| **Contain** |  `00:11:58Z` | **Verified by attempting the thing it forbids.** Rewrote local history and force-pushed: `remote: error: GH013 ... Cannot force-push to this branch`, `! [remote rejected]` | `evidence-packet/force-push-rejection.txt` |
| **Verify** |  `00:11:13Z` | Detection re-run after the rule was deliberately broadened: suite went **red**, as required, then green again once restored | CI run 49680986963, "Mutation check" step |
| **Verify** |  `00:14:11Z` | Raw evidence set hashed at collection; `sha256sum -c` verifies all four files | `evidence-packet/SHA256SUMS` |

**On the wall-clock column.** The four incident events are sub-second apart because they
are one request through five in-process hops. The investigation steps that follow are
minutes apart and are my own actions, timestamped from the CI runs and API calls that
produced them. I have not padded the incident timeline to look like a realistic
multi-hour response.

## What the evidence established

1. **One identity, one order, one request.** `svc-reporting` deleted `order:10433` and
   nothing else in the captured window.
2. **The deletion took effect.** `result=success` at the orders hop is the service's claim;
   the `db.delete` event 1 ms later is the effect. Distinguishing those two is why
   `logging-standard.md` separates `deny` from `failure` and requires `result` on every
   event.
3. **The credential was the expected one.** `auth_kid=kid-2026-12-a` throughout, so this is
   a *grant* problem — the identity holds delete permission it should not — rather than a
   stolen-key problem.
4. **The legitimate path is distinguishable.** A human deleting an order (`b2b2b2`) is in
   the same stream and the rule correctly ignores it.

## Where the investigation FAILED

These are findings, not omissions.

**F-1 · I cannot prove the record was not altered.** `custody-note.md` states this plainly:
the sink is a local file written by the same identity that generated the events. Append-only
is a convention of `svc/log.py`, not a permission. I hashed the set at collection, so a
change *after* that point is detectable — but nothing establishes that the file was intact
*before* I hashed it. **The one thing this station exists to guarantee is the thing I cannot
demonstrate**, because proving the denied delete needs S3 Object Lock or a GCP retention
lock and I have neither account.

**F-2 · I cannot answer "how did `svc-reporting` get delete permission?"** The stream records
that the delete succeeded. Nothing in it records when or by whom that grant was made.
`logging-standard.md` has no action for authorization changes at all — no `iam.grant`, no
`role.bind`. The log answers *what happened* and cannot answer *how it became possible*,
which in a real incident is the question that determines whether this recurs tomorrow.

**F-3 · I cannot bound the blast radius beyond the captured window.** The stream is three
requests. A real investigation asks "what else did this identity do in the last 90 days",
and I have no retention to query — the standard defines 400-day retention for security
events as policy, and the sink is a file created minutes ago. **Policy is not capability.**

**F-4 · Clock skew is unmeasured.** Every `ts` is written by the hop that emitted it. Across
five hops I am trusting five clocks and nothing measures drift. This is why the
reconstruction above orders events by `corr_id` and hop sequence rather than by timestamp —
if the clocks disagreed, a timestamp sort would silently reorder the story.

**F-5 · Two cloud platforms were not tested.** See `detection/two-cloud-compare.md`.

## The one field I would add next

**`auth_decision_by` — the policy or binding that permitted the action.**

F-2 is the gap that costs most, and it is caused by an absence in my own standard. Every
event records *that* the action was allowed; none records *what allowed it*. Adding a field
naming the grant — the IAM policy, the RoleBinding, the row in the permissions table — turns
"svc-reporting deleted an order" into "svc-reporting deleted an order **because binding X
permitted it**", which is the difference between knowing what happened and knowing what to
change.

Second choice would be a `prev_hash` chaining each event to the one before it, so tampering
is detectable from the log's own structure rather than from an external hash file. That
addresses F-1 without needing a cloud account, and I would reach for it precisely *because*
I cannot get a WORM sink here.
