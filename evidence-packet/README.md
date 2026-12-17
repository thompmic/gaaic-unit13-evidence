# Evidence packet

**Michael Thompson** · CPS 5981 Software Assurance · Unit 13
**Collected:** 2026-12-16, 00:04–00:14 UTC

Everything someone else needs to decide whether to trust this investigation.

---

## Contents

| File | What it is |
|---|---|
| `SHA256SUMS` | Hashes of the four raw-evidence files, taken at collection |
| `stream.jsonl` | The 13 security events, emitted by the five services in `svc/` |
| `orders_delete_by_service.yml` | The detection under test, as it stood when the stream was replayed |
| `ruleset.json` | GitHub branch ruleset `29637506` as created — `deletion` and `non_fast_forward` blocked on `main`, enforcement `active` |
| `force-push-rejection.txt` | The ruleset **refusing an actual history rewrite** — the negative test |

## Verify

```bash
cd evidence-packet && sha256sum -c SHA256SUMS
```

All four should report `OK`.

**What is and is not hashed.** `SHA256SUMS` covers the four raw-evidence files only. The
narrative documents — `logging-standard.md`, `custody-note.md`,
`investigation-timeline.md` — are **not** in it, deliberately: hashing a document that
quotes its own hash is circular, and those three are versioned in git under a ruleset that
blocks force-push and deletion, which gives them a tamper-evident history rather than a
single checkpoint.

## The hashes failed the first time, and that is worth reading

I hashed the set on the collecting host and assumed that was the end of it. Then I cloned
the repository into a clean directory and ran the verification as a third party would:

```
stream.jsonl: FAILED
orders_delete_by_service.yml: OK
ruleset.json: OK
force-push-rejection.txt: OK
sha256sum: WARNING: 1 computed checksum did NOT match
```

**Cause.** The collecting host is Windows. Git had rewritten `detection/stream.jsonl` to
CRLF in my working tree, I copied that into the packet and hashed it at 2,891 bytes, and
git stores the canonical LF version at 2,878 bytes. The bytes I hashed were not the bytes
anyone else would ever receive.

**Fix.** Two parts. `.gitattributes` marks the hashed set `-text` so git never rewrites
their line endings on checkout, and `SHA256SUMS` was recomputed over the canonical bytes
as distributed. The CI job now runs `sha256sum -c` on a clean checkout on every push, so
this cannot silently return.

**Why I am leaving it in the record.** A chain-of-custody hash that only verifies on the
machine that produced it is not a custody control — it is a note to self. The failure mode
is worse than useless, because `FAILED` reads as *tampering* to whoever runs the check, and
the real cause was a line-ending filter. The first person to verify this packet would have
concluded the evidence had been altered.

## The negative test

`force-push-rejection.txt` is the file I would point at first. A branch protection setting
that has only ever been read in the settings UI is a claim. This is the server refusing the
thing it is supposed to refuse:

```
remote: error: GH013: Repository rule violations found for refs/heads/main.
remote: - Cannot force-push to this branch
 ! [remote rejected] main -> main (push declined due to repository rule violations)
```

I rewrote local history with `git commit --amend` and pushed with `--force`. It was
refused, and local `main` was then reset back to the server's state.

## Not in this packet

| Expected by the lab | Status |
|---|---|
| `shipshield-verdict.pdf` | **Not run.** I have a ShipShield account; the scan has not been executed against this repository |
| `ctoscore-before-after.pdf` | **Not run — no account.** The free tier allows two assessments; I do not have access |

Both are measurements. Writing a score I did not take would make this packet exactly the
kind of evidence it is supposed to be the opposite of.

**What a ShipShield scan would add here specifically:** the station frames it as "prove
your telemetry did not become a new breach surface". That is a real question for this
repository, because `stream.jsonl` is committed log data in a **public** repo. I have
checked it two ways — `svc/log.py` drops secret-keyed fields and tokenises email addresses
at source, and the CI job greps the committed stream for credential patterns and fails the
build on a hit (step "No secret material in the committed stream", green in run
[49680986963](https://github.com/thompmic/gaaic-unit13-evidence/actions/runs/49680986963)).
Those are my own checks finding nothing, which is weaker than an independent tool finding
nothing.

## ShipShield verification — run 2026-12-17 (partial scope)

ShipShield's free plan allows **one connected full-repo scan per day**, and that was used on
the Unit 12 repository the same day, so Unit 13 got **file-scoped paste scans** of the two
files this packet is actually exposed on: `svc/log.py` (+ the service emitters) and a sample
of the committed `detection/stream.jsonl` log data.

**Result: both scans returned 0 findings** — `shipshield-lab13-services.sarif` and
`shipshield-lab13-log.sarif` in this folder, each an empty `results` array from ShipShield
2026.12.2. No secrets written into the logs, no PII in the committed telemetry. That is the
Station 05 verdict: *the telemetry did not become a new breach surface.*

Two honest caveats:

1. **Scope.** This is a file-scoped scan, not a full-repo scan, so it checked the files most
   likely to carry a leak (the logger and a log sample), not every file. A full-repo scan
   needs the daily free slot, which Unit 12 used (see below).
2. **Agreement, not independence of method.** ShipShield finding nothing agrees with my own
   two checks — `svc/log.py` drops secret-keyed fields and tokenises email at source, and
   the CI job greps the committed stream for credential patterns (green in run
   [49680986963](https://github.com/thompmic/gaaic-unit13-evidence/actions/runs/49680986963)).
   Three negatives by related methods is weaker than three by independent ones; I would not
   claim the log is proven clean, only that nothing I or ShipShield looked for is present.

To run the **full-repo** scan instead, the daily slot has to be free (remove the Unit 12
project from ShipShield first) and then connect `thompmic/gaaic-unit13-evidence`.

### To close it

1. Open https://shipshield.io/app, connect `thompmic/gaaic-unit13-evidence`, scan at commit
   `HEAD` of `main`.
2. Read the findings for **secrets written into logs** and **PII exposure** — those are the
   two categories this packet is exposed to.
3. Fix anything flagged at source in `svc/log.py` (not at the sink), regenerate the stream,
   re-scan.
4. Export the verdict as `shipshield-verdict.pdf` here, and add it to `SHA256SUMS`.
