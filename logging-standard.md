# Logging standard — security events

**Michael Thompson** · CPS 5981 Software Assurance · Unit 13
**Status:** v1.0 · **Effective:** 2026-12-15
**Owner:** Michael Thompson

This document is written **before** any detection in this repository, deliberately. A
detection written first decides what gets logged, and you end up with a log shaped like
the one alert you thought of. The standard decides what gets logged; the detections then
have to work with it.

---

## 1 · The five questions every security event must answer

A log line that cannot answer all five is not a security event. It is a status message.

| # | Question | Field |
|---|---|---|
| 1 | **Who** did it | `actor` |
| 2 | **What** they did | `action` |
| 3 | **When** | `ts` |
| 4 | **From where** | `src_ip` |
| 5 | **To what effect** | `result` (+ `target`) |

"To what effect" is the one most often missing. `actor=svc-reporting action=orders.delete`
tells me an attempt happened. It does not tell me whether the row is gone. An event that
records the attempt but not the outcome cannot answer "how far did it go?", which is the
only question that matters during an investigation.

## 2 · Required fields

Every security event is a single-line JSON object carrying **all** of:

```
ts, corr_id, actor, action, src_ip, target, result, auth_kid
```

| Field | Type | Meaning |
|---|---|---|
| `ts` | RFC 3339 UTC, millisecond precision | When the service observed the event. UTC always — local time in a log is a defect |
| `corr_id` | string | Correlation id, see §3. Links one user action across every hop |
| `actor` | string | The authenticated principal. `user:<id>` for people, `svc-<name>` for services. **Never** a display name |
| `action` | string | `<noun>.<verb>`, lowercase, from a closed vocabulary — `orders.delete`, `auth.login`, `payment.capture` |
| `src_ip` | string | The client address as seen at the edge, propagated inward. The inner hop's `src_ip` is a peer address and is useless on its own |
| `target` | string | What was acted upon — `order:10432`, not "an order" |
| `result` | enum | `allow`, `deny`, `success`, `failure`, `error`. Distinguish **deny** (policy refused) from **failure** (it broke) |
| `auth_kid` | string | Key id of the credential that authorised the call. Makes "which key did this?" answerable at rotation time |

### Free-text-only logs are banned

```
# BANNED
log.info(f"user {u} deleted order {o}")

# REQUIRED
audit("orders.delete", actor=u, target=f"order:{o}", result="success")
```

A free-text line is unparseable at the moment you most need to parse it. Human-readable
prose may accompany a structured event; it may never replace one. A detection that depends
on a regex over prose breaks the next time someone improves the wording.

## 3 · Correlation

`corr_id` is generated **at the edge** (the gateway) if the inbound request does not carry
one, and accepted if it does. It is propagated on every outbound call as `x-corr-id` and
included in every log line at every hop.

One user action therefore reads as one story across gateway → auth → orders → payments →
database, rather than five unrelated lines that happen to be near each other in time.

**Inbound ids are not trusted as identity.** An attacker can set `x-corr-id` to collide
with someone else's trace. It is a join key for reconstruction, never an authorisation
input and never an assertion about who is calling.

## 4 · Redaction — what never reaches the sink

Redaction happens **at source**, before the event is emitted, not at the sink and not in
the dashboard. A secret that reaches the sink has leaked; deleting it afterwards is a
second copy, not a deletion.

| Class | Rule |
|---|---|
| Secrets, API keys, tokens, passwords | **Dropped.** Never logged, not even truncated. A prefix is still key material |
| Session / bearer tokens | **Dropped.** Log `auth_kid` instead — it identifies the credential without reproducing it |
| Card data (PAN, CVV, expiry) | **Dropped.** Only a tokenised reference may be logged |
| Personal data (email, phone, address, name) | **Tokenised** to a stable pseudonym (`user:8f2c1a`) so sessions can be correlated without the log becoming a personal-data store |
| Request and response bodies | **Not logged by default.** Field-level allowlist only |

The test: *if this log file were posted publicly, what would be compromised?* The answer
has to be "the fact that these actions occurred", not "the data they acted on".

## 5 · Retention, with a reason per class

"Keep everything" is not an answer. It is a decision not to decide, and it makes the log
store a liability that grows.

| Class | Retention | Why that number |
|---|---|---|
| Security audit events (authz decisions, privileged actions) | **400 days** | Must survive an annual review cycle plus the gap before an incident is noticed. Breaches are routinely found months late; 90 days means the evidence is gone before the question is asked |
| Authentication events | **400 days** | Same window — credential-stuffing and slow account takeover are only visible over months |
| Application / debug logs | **14 days** | Useful for the bug being chased now; no evidentiary value and the highest volume. Long retention here buys cost and risk, not answers |
| Request traces (sampled) | **30 days** | Performance work operates on weeks |
| Data-access reads of personal data | **90 days** | Needed to answer "who looked at this record". Capped because the access log is itself a map of sensitive records |

Security events are the long-retention class and the smallest by volume, which is why
separating the classes matters: keeping them 400 days is affordable only because debug
logs are not kept 400 days.

## 6 · Integrity — the account under investigation must not be able to edit the record

The application identity may **append** to the audit sink. It may not modify or delete.
See `custody-note.md`. If the identity that performed the action can also remove the record
of it, the log is a narrative the suspect controls, not evidence.

## 7 · What this standard does not cover, yet

- **Clock skew.** Every `ts` is written by the service that emitted it. Across five
  services I am trusting five clocks, and nothing here measures the drift between them. The
  reconstruction in `investigation-timeline.md` relies on `corr_id` ordering rather than
  timestamp ordering for exactly this reason.
- **Log-volume denial of service.** Nothing specifies behaviour when the sink is
  unreachable. Failing open loses evidence; failing closed turns the logger into an
  availability dependency. Not decided here, and it should be.
- **Field-level allowlist for bodies.** §4 says "allowlist only" and does not define one.
