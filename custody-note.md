# Chain-of-custody note

**Michael Thompson** · CPS 5981 Software Assurance · Unit 13
**Collected:** 2026-12-16, 00:04 UTC
**Collector:** Michael Thompson (the only person with access to this repository)

---

## What was collected, and from where

| Artifact | Source | How produced |
|---|---|---|
| `detection/stream.jsonl` | The five services in `svc/` | Emitted by `generate_stream.py`, which runs three real requests through gateway → auth → orders → payments → database |
| `detection/orders_delete_by_service.yml` | Authored | The detection under test |
| `evidence-packet/SHA256SUMS` | `sha256sum` over the collected set | At collection time, before anything was copied |

Nothing in this packet was edited after hashing. The hashes in `SHA256SUMS` are the state
at collection; if a file no longer verifies, the file has changed and the claim attached to
it should not be trusted.

## Verify

```bash
cd evidence-packet && sha256sum -c SHA256SUMS
```

## Integrity of the sink — Station 03

**What the standard requires.** The application identity may **append** to the audit sink.
It may not modify or delete. The account under investigation must not be able to alter the
record of what it did.

**What is actually enforced here, and what is not.** I want to be precise, because this is
the station where it is easiest to claim a control that does not exist.

*Enforced:*

- `svc/log.py` opens the sink with mode `"a"` and never with `"w"`, `"r+"` or `os.remove`.
  There is no code path in the application that can rewrite or truncate an existing event.
  Every write is an append of one line.
- The repository has a **branch ruleset** on `main` (see `evidence-packet/ruleset.json`)
  that blocks force-push and deletion, so the committed evidence and the detection rule
  cannot be rewritten out of history and the audit trail of the evidence itself survives.
- `SHA256SUMS` makes any post-hoc edit detectable even if someone did rewrite a file.

*Not enforced, and this is the honest gap:*

- **The sink is a file on the same host, writable by the same identity.** Opening it in
  append mode is a convention of my own code, not a permission. The process could open it
  `"w"` tomorrow; nothing outside the process prevents that. A real WORM sink is an object
  store with object lock, or a separate account whose IAM policy grants
  `s3:PutObject` and withholds `s3:DeleteObject` and `s3:PutObjectRetention` — so that
  append-only is a property of the *storage*, not of the *writer's good behaviour*.
- **I cannot demonstrate the denied delete.** Station 03 asks me to prove the application
  identity cannot delete a log record — that the attempt is refused. With a local file
  owned by the writing process, the attempt **succeeds**, so there is no refusal to
  capture. Setting that up needs AWS S3 Object Lock or a GCP bucket with retention lock,
  and I have neither account. I am recording this as a gap rather than asserting a control.

  I did capture a genuine denied-action transcript in Unit 04 against a Kubernetes API
  server, with the matching audit event showing `authorization.k8s.io/decision: forbid` and
  HTTP 403, so the technique is one I have performed — just not against a log store.

**Why this matters more than it looks.** The whole value of an audit log during an
investigation is that it was not written by the person you are investigating. Append-only
enforced by the writer is a log that says what the writer wanted it to say. My logs are
*accurate* because I had no reason to tamper with them — which is exactly the assurance
argument that does not survive contact with an adversary.
