# Two-cloud detection comparison — Station 07

**Michael Thompson** · CPS 5981 Software Assurance · Unit 13

The station asks me to run the **same** controlled event — a service role deleting an
object — on AWS and on Google Cloud, and record where each platform saw it, how fast, and
what had to be enabled first.

---

## Status: not run. I have neither account.

I do not have an AWS account or a Google Cloud account. CloudTrail, GuardDuty, Cloud Audit
Logs and Security Command Center are therefore all unavailable to me, and **every value
this station asks for is a measurement I have not taken.** There are no detection times,
no finding IDs and no screenshots below, because producing them would mean inventing them.

The station's closing instruction is *"Write the gap: capability you did not turn on is
capability you do not have."* The honest application of that sentence to my own situation
is this file.

---

## What I can establish without the consoles

### The controlled event, specified precisely enough to run

The event is the same one my detection already covers: **a service principal destroying a
record it should only be able to read.** In my stack that is
`actor=svc-reporting action=orders.delete`, proved firing exactly once in
[the detection-test run](../README.md). The cloud equivalent is a service role issuing
`DeleteObject` against a bucket it holds read access to.

| | AWS | Google Cloud |
|---|---|---|
| Identity | IAM role `svc-reporting` | Service account `svc-reporting@<project>` |
| Action | `s3:DeleteObject` on `s3://<bucket>/orders/10433.json` | `storage.objects.delete` on `gs://<bucket>/orders/10433.json` |
| Management-plane record | CloudTrail `DeleteObject` event | Cloud Audit Logs, `ADMIN_WRITE` |
| Data-plane record | **CloudTrail data events — off by default** | **Data Access logs — off by default** |
| Threat finding | GuardDuty | Security Command Center |

### The gap I can state with confidence, because it is a documented default

**On both platforms, object deletion is a data-plane event, and data-plane logging is off
by default.** That is the finding, and it does not require an account to establish — it is
the shipped configuration of both products.

The consequence is specific and worth stating plainly: a team that enables CloudTrail, sees
events flowing, and concludes "we have audit logging" has management-plane logging. The
bucket policy change that *granted* delete permission is recorded. The deletion itself is
not. The investigation question "which objects did this identity destroy, and when?" is
unanswerable, and it is unanswerable *retroactively* — turning the logging on afterwards
does not reconstruct the deletes that already happened.

GuardDuty and Security Command Center sit downstream of that same decision. A detection
service cannot find what was never recorded, so the apparent coverage of a threat-detection
product is bounded by a logging checkbox that was made somewhere else, usually by someone
optimising cost.

**Capability you did not turn on is capability you do not have — and in this specific case
it is also capability you cannot retrofit onto the past.**

### How this connects to my own stack

My logging standard puts `orders.delete` and `db.delete` in the always-logged class and
retains them for 400 days precisely because of this failure mode: the destructive action is
the one most likely to be in the high-volume, cost-optimised, default-off tier. I made that
decision in `logging-standard.md` §5 before writing the detection, which is the ordering
the unit argues for.

The honest limit is that my sink is a local file (see `custody-note.md`), so I have
*coverage* without *integrity*, where a cloud platform would give integrity with
configurable coverage. Neither alone is sufficient.

---

## To close this station

1. Create a free-tier AWS account and a GCP project (sign in with GitHub is not offered by
   either; both require their own sign-up).
2. **AWS:** create role `svc-reporting` with `s3:GetObject` and `s3:DeleteObject` on one
   test bucket. **Enable CloudTrail data events for that bucket** — this is the step the
   finding is about; record that it was off beforehand. Enable GuardDuty. Delete the
   object with the role. Record the CloudTrail event, the time from action to visible
   event, and whether GuardDuty raised anything.
3. **GCP:** same service account and bucket. **Enable Data Access audit logs** for Cloud
   Storage on the project. Enable Security Command Center. Delete the object. Record the
   same three things.
4. Record which platform surfaced it, how fast, and — the actual deliverable — **what had
   to be enabled first on each**, because that is the capability gap.
